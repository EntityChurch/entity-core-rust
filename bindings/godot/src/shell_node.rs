//! EntityShell — a Godot RefCounted wrapping `entity_shell::Shell`.
//!
//! Godot consumer of the `entity-shell` crate. GDScript-facing surface
//! is a single `dispatch(line)` method that runs the raw command line
//! through the crate's `entity_shell::dispatcher::dispatch` entry
//! point. The crate ships 19 verbs:
//!
//! - Tree / session: pwd, cd, ls, cat, tree, info, help, inspect,
//!   disconnect. `put`, `rm` (+remove alias) and a cold `cat` stream
//!   their outcome.
//! - Async streaming: exec, query, count, compute, bootstrap. Chunks
//!   arrive through `tick()`. `connect` answers *not supported*: Godot
//!   has no connection registry.
//! - Lifecycle (require `AppActionSink`): peer, peers, open, tail,
//!   tails, untail. Godot has no peer-management / window-spawn /
//!   subscription-tail infrastructure today; we pass the no-op
//!   `impl AppActionSink for ()` so these verbs degrade gracefully
//!   per their crate-side defaults. Wire a real `AppActionSink`
//!   when the Godot embedding grows lifecycle ops of its own.
//!
//! Construction: `EntityShell.new_for_peer(peer: EntityPeer)` from
//! GDScript. The shell holds a `Gd<EntityPeer>` handle (Godot's
//! non-owning Node reference). Its binding is Godot's session
//! (`GodotSession`) under `entity_shell_port::ShellBinding`, the data
//! half every host shares, over the peer's port.
//!
//! Rich `VerbOutput` variants (`Listing`, `Entity`, `Tree`, `Info`)
//! are rendered to text by `render_output` so the existing scrollback-
//! style shell panel works uniformly. A future type-aware renderer
//! (entity inspector for `cat`, tree widget for `tree`, etc.) can
//! consume the typed variants directly via a richer FFI surface when
//! we want it.

use godot::prelude::*;
use tokio::sync::mpsc;

use entity_sdk_port::port::{DirectPeer, HostPeer};
use entity_shell::{
    DispatchChunk, EntityView, InfoRow, ListingSection, PeerSession, Shell, ShellError,
    StreamChunk, TreeView, VerbOutput,
};
use entity_shell_port::{HostPeers, ShellBinding};

use crate::peer_node::EntityPeer;

/// An in-flight async verb producing chunks on a receiver. Held by
/// `EntityShell.active_streams` between the dispatch that created it
/// and the eventual `tick()` calls that drain it. Channel-close
/// (`TryRecvError::Disconnected`) signals stream completion; the
/// stream is then dropped from the active list.
enum ActiveStream {
    Lines(mpsc::Receiver<StreamChunk>),
    Dispatch(mpsc::Receiver<DispatchChunk>),
}

/// Godot's **session half** (`-09-h` step 4 C3): one bound peer, no
/// connection registry, no labels. Everything a verb reads, writes or
/// dispatches goes through `entity_shell_port::ShellBinding` over this
/// peer's port, the same data half every host runs — so `put` and `rm`
/// report what happened, a JSON body lands as canonical ECF, a cold `cat`
/// reads, and `exec`, `query` and `count` answer (A10: Godot's own data
/// methods wrote through L0, refused JSON, and had none of the three).
///
/// Constructed fresh per verb dispatch from `EntityShell`, so it does not
/// outlive a single verb call; each port borrows the peer node only long
/// enough to clone its `Arc<PeerContext>`.
struct GodotSession {
    peer_id: String,
    peer_node: Gd<EntityPeer>,
}

impl PeerSession for GodotSession {
    fn peer_id(&self) -> &str {
        &self.peer_id
    }

    fn primary_peer_id(&self) -> String {
        self.peer_id.clone()
    }

    fn peer_ids(&self) -> Vec<String> {
        vec![self.peer_id.clone()]
    }

    fn connected_peers(&self) -> Vec<String> {
        // Godot has no connection registry yet. Empty here means alias
        // resolution can't find connected remotes by label; the four
        // reserved aliases (`@self`/`@primary`/`@system`/`@default`) still
        // resolve to the bound peer.
        Vec::new()
    }

    fn peer_label(&self, _peer_id: &str) -> Option<String> {
        // No peer-label store yet on the Godot side.
        None
    }

    // primary_arm: "local"; remove_connection: no-op (`disconnect` pre-checks
    // `connected_peers`, which is empty); connect_peer: not supported;
    // attempts: no retry — Godot dials nothing on its own, so there is no
    // grant to renew and no connection to redial.
}

impl HostPeers for GodotSession {
    /// The bound peer's port, once it has started. Single-peer scope: any
    /// other id names nothing on this host.
    fn host_peer(&self, peer_id: &str) -> Option<Box<dyn HostPeer + '_>> {
        if peer_id != self.peer_id {
            return None;
        }
        let ctx = self.peer_node.bind().peer_ctx_arc()?;
        Some(Box::new(DirectPeer::new(ctx)))
    }
}

/// Shell session bound to a peer. One per shell panel instance. Holds
/// the `entity_shell::Shell` session state, a `Gd<EntityPeer>` handle
/// for binding-side tree reads, and any active async-verb receivers
/// awaiting drain by the panel's `_process` tick.
#[derive(GodotClass)]
#[class(no_init, base=RefCounted)]
pub struct EntityShell {
    base: Base<RefCounted>,
    shell: Shell,
    peer_node: Gd<EntityPeer>,
    /// Active async-verb streams. Each entry corresponds to one
    /// `connect`/`exec`/`query`/`count` dispatch whose producer task
    /// is running on the peer's tokio runtime. Drained by `tick()`;
    /// removed when the channel closes (verb done).
    active_streams: Vec<ActiveStream>,
}

#[godot_api]
impl EntityShell {
    /// Construct a shell bound to `peer`. wd initializes to
    /// `/{peer_id}/`. The shell holds a reference to the EntityPeer
    /// node so verb dispatch can read its tree state via the
    /// crate-side `PeerBinding` trait.
    #[func]
    fn new_for_peer(peer: Gd<EntityPeer>) -> Gd<Self> {
        // Pull the bound peer_id out via the crate-internal accessor —
        // the `#[func] fn peer_id` exposed to GDScript is not callable
        // from Rust (gdext private-method visibility). Fall back to ""
        // if the peer hasn't been booted yet; the resulting Shell
        // would be near-useless but won't panic.
        let pid = peer
            .bind()
            .peer_ctx()
            .map(|c| c.peer_id().to_string())
            .unwrap_or_default();
        Gd::from_init_fn(|base| Self {
            base,
            shell: Shell::new(pid),
            peer_node: peer,
            active_streams: Vec::new(),
        })
    }

    /// A fresh binding for a single verb call: Godot's session, and the
    /// shell's one data half over the peer's port. Constructed per call to
    /// match the crate's contract and to avoid holding the peer-node bind()
    /// guard across verb execution.
    fn binding(&self) -> ShellBinding<GodotSession> {
        ShellBinding::new(GodotSession {
            peer_id: self.shell.peer_id().to_string(),
            peer_node: self.peer_node.clone(),
        })
    }

    /// Current working directory.
    #[func]
    fn wd(&self) -> GString {
        GString::from(self.shell.wd())
    }

    /// Bound peer id (read-only).
    #[func]
    fn peer_id(&self) -> GString {
        GString::from(self.shell.peer_id())
    }

    /// Dispatch a raw command line through the crate's dispatcher.
    /// Returns the rendered output as a single `GString` (multi-line
    /// for `ls`/`cat`/`tree`/`info`); errors come back prefixed
    /// `error: `. Returns `"unknown verb: <verb>"` for unrecognized
    /// commands. Empty/whitespace input returns an empty string.
    ///
    /// Async verbs (`connect`, `exec`, `query`, `count`) parse and
    /// dispatch immediately, returning the first pre-queued chunk
    /// (e.g., "→ connecting to ws://...") as the result string and
    /// stashing the receiver in `active_streams`. Subsequent chunks
    /// surface via `tick()` — the panel must call that on its
    /// `_process` to drain them.
    #[func]
    fn dispatch(&mut self, line: GString) -> GString {
        let line_str = line.to_string();
        if line_str.trim().is_empty() {
            return GString::new();
        }
        let binding = self.binding();

        // Real spawner backed by the peer's tokio runtime. Async
        // verbs hand us their producer future; we hand it to the
        // runtime which drives it independently of the Godot main
        // thread. The runtime keeps the future alive until completion;
        // the receiver we capture in `active_streams` is what surfaces
        // its chunks back to GDScript via `tick()`.
        //
        // No runtime → the closure is unreachable for the sync verbs
        // we route, AND the async verbs' default-impl `PeerBinding`
        // methods return immediately-resolving error futures whose
        // chunks land in the receiver before the spawner is even
        // called. So a None handle is recoverable; we substitute a
        // no-op that drops the future (same fallback as the old
        // behavior).
        let runtime = self.peer_node.bind().runtime_handle();
        let spawn = |fut: entity_shell::runtime::BoxFuture<'static, ()>| {
            match &runtime {
                Some(handle) => {
                    handle.spawn(fut);
                }
                None => { /* drop unrun — see comment above */ }
            }
        };

        let result = entity_shell::dispatcher::dispatch(
            &line_str,
            &mut self.shell,
            &binding,
            None,
            // No AppActionSink: pass the unit-type default-impl so
            // lifecycle verbs (peer, open, tail/tails/untail) degrade
            // gracefully rather than requiring a Godot-side
            // implementation we don't have today.
            &(),
            spawn,
        );

        match result {
            Some(Ok(VerbOutput::Lines(rx))) => {
                self.active_streams.push(ActiveStream::Lines(rx));
                // Verb pre-queues a Dispatched chunk before spawning.
                // We don't drain here (would race the producer task);
                // the panel's first tick after this returns it.
                GString::from("(stream started — chunks arriving)")
            }
            Some(Ok(VerbOutput::Dispatch(rx))) => {
                self.active_streams.push(ActiveStream::Dispatch(rx));
                GString::from("(dispatch started — result pending)")
            }
            Some(verb_result) => dispatch_render(verb_result),
            None => {
                let verb = line_str.split_whitespace().next().unwrap_or("");
                GString::from(&format!("error: unknown verb: {}", verb))
            }
        }
    }

    /// Drain any pending chunks from active async-verb streams.
    /// Returns a `PackedStringArray` of rendered lines ready for the
    /// scrollback. Each line follows the existing convention: error
    /// chunks are prefixed `error: ` so the GDScript panel can color
    /// them red (matching the `dispatch()` error convention); other
    /// chunks are plain text.
    ///
    /// Call from the shell panel's `_process(delta)`. Cheap when no
    /// streams are active (one `is_empty` check).
    #[func]
    fn tick(&mut self) -> PackedStringArray {
        let mut out = PackedStringArray::new();
        if self.active_streams.is_empty() {
            return out;
        }
        // Iterate manually so we can drop completed streams from the
        // vec in the same pass. `retain_mut` would work but obscures
        // the per-chunk emission.
        let mut i = 0;
        while i < self.active_streams.len() {
            let done = drain_stream(&mut self.active_streams[i], &mut out);
            if done {
                self.active_streams.swap_remove(i);
                // Don't increment i — swap_remove brought a new entry
                // to this slot.
            } else {
                i += 1;
            }
        }
        out
    }

    /// True when at least one async verb's stream is still active.
    /// The panel can use this to decide whether to keep calling
    /// `tick()` aggressively or back off.
    #[func]
    fn has_active_streams(&self) -> bool {
        !self.active_streams.is_empty()
    }
}

/// Drain one stream's chunks into `out`. Returns true when the
/// stream's channel has closed (verb done — drop from active list);
/// false when it's still open but empty (try again next tick).
fn drain_stream(stream: &mut ActiveStream, out: &mut PackedStringArray) -> bool {
    use mpsc::error::TryRecvError;
    loop {
        match stream {
            ActiveStream::Lines(rx) => match rx.try_recv() {
                Ok(chunk) => out.push(&render_stream_chunk(chunk)),
                Err(TryRecvError::Empty) => return false,
                Err(TryRecvError::Disconnected) => return true,
            },
            ActiveStream::Dispatch(rx) => match rx.try_recv() {
                Ok(chunk) => out.push(&render_dispatch_chunk(chunk)),
                Err(TryRecvError::Empty) => return false,
                Err(TryRecvError::Disconnected) => return true,
            },
        }
    }
}

fn render_stream_chunk(chunk: StreamChunk) -> GString {
    match chunk {
        StreamChunk::Dispatched(s) | StreamChunk::Line(s) | StreamChunk::Complete(s) => {
            GString::from(&s)
        }
        StreamChunk::Failed(e) => GString::from(&format!("error: {}", e.message)),
    }
}

fn render_dispatch_chunk(chunk: DispatchChunk) -> GString {
    match chunk {
        DispatchChunk::Dispatched(s) | DispatchChunk::Progress(s) | DispatchChunk::Complete(s) => {
            GString::from(&s)
        }
        DispatchChunk::Failed(e) => GString::from(&format!("error: {}", e.message)),
    }
}

/// Render a verb result into a single display string for the shell
/// panel's scrollback. Errors come back prefixed with `error: ` so the
/// panel can color them red; success results are rendered per
/// variant.
fn dispatch_render(result: Result<VerbOutput, ShellError>) -> GString {
    match result {
        Ok(out) => GString::from(&render_output(&out)),
        Err(e) => GString::from(&format!("error: {}", e.message)),
    }
}

/// Render a `VerbOutput` variant to a multi-line text block suitable
/// for a scrollback-style shell panel. Mirrors the formatting choices
/// in egui's DOM scrollback adapter at a basic level — header lines,
/// indented entries, type/size/hash for entity views.
///
/// Streaming variants (`Lines` / `Dispatch`) are not yet reachable
/// from the synchronous Tier C verbs we adopt here. They're handled
/// with a placeholder message so the dispatcher is total.
fn render_output(out: &VerbOutput) -> String {
    match out {
        VerbOutput::Path(p) => p.clone(),
        VerbOutput::Message(m) => m.clone(),
        VerbOutput::Listing { sections } => render_listing(sections),
        VerbOutput::Entity(view) => render_entity(view),
        VerbOutput::Tree(view) => render_tree(view),
        VerbOutput::Info(rows) => render_info(rows),
        VerbOutput::Lines(_) | VerbOutput::Dispatch(_) => {
            // Async verbs (connect, exec) are deferred from this
            // adoption slice. If we hit this, an async verb got wired
            // without the streaming UI side.
            "(streaming output not yet supported on the Godot side)".to_string()
        }
    }
}

fn render_listing(sections: &[ListingSection]) -> String {
    let mut out = String::new();
    for (i, section) in sections.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        if let Some(header) = &section.header {
            out.push_str(header);
            out.push('\n');
        }
        for entry in &section.entries {
            out.push_str(entry);
            out.push('\n');
        }
    }
    // Drop the trailing newline so the scrollback's own `append + "\n"`
    // doesn't produce a blank line at the end of every listing.
    if out.ends_with('\n') {
        out.pop();
    }
    out
}

fn render_entity(view: &EntityView) -> String {
    format!(
        "{}\n  type: {}\n  size: {} bytes\n\n{}",
        view.path, view.entity_type, view.byte_len, view.body,
    )
}

fn render_tree(view: &TreeView) -> String {
    let mut out = String::new();
    out.push_str(&view.root);
    if let Some(depth) = view.depth_limit {
        out.push_str(&format!(" (depth ≤ {})", depth));
    }
    out.push('\n');
    for entry in &view.entries {
        for _ in 0..entry.depth {
            out.push_str("  ");
        }
        out.push_str(&entry.path);
        out.push('\n');
    }
    if out.ends_with('\n') {
        out.pop();
    }
    out
}

fn render_info(rows: &[InfoRow]) -> String {
    // Right-align labels to the widest label width for readability;
    // rows without a label render as plain values (used by `info` for
    // section separators or trailing free-text lines).
    let label_width = rows
        .iter()
        .filter_map(|r| r.label.as_deref().map(str::len))
        .max()
        .unwrap_or(0);
    let mut out = String::new();
    for (i, row) in rows.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        match &row.label {
            Some(label) => out.push_str(&format!(
                "{:>width$}: {}",
                label,
                row.value,
                width = label_width
            )),
            None => out.push_str(&row.value),
        }
    }
    out
}
