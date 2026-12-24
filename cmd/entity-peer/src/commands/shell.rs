//! ⭐ **`entity shell`: the shell's verbs as lines of text over a native peer, with no window**
//! (`DESIGN-2026-12-14-b` D1; arch `GUIDE-SHELL-FRAMING` §5, the standalone binary).
//!
//! The construction is the one every host makes: a session ([`entity_shell::PeerSession`]), the
//! port of each peer it holds ([`HostPeers`], here one [`DirectPeer`]), and [`ShellBinding`] over
//! both. The verbs are `entity-shell`'s and the work is the SDK's, so a line typed here runs the same
//! code a Godot palette or a browser window runs. **That is what this binary is for**: the
//! every-verb row in `tests/every_shell_verb_runs_headless.rs` drives it, and a verb that works only
//! inside a window fails there.
//!
//! The peer is in process and in memory: a fresh key, or `--identity <name>`'s so a running peer's
//! grants can name it. A served peer is reached with `connect`, never by opening its folder, which
//! would put a second process on its store beside its running engines.

use std::sync::{Arc, Mutex};

use entity_core::crypto::IdentityKeypair;
use entity_core::peer::transport::{
    Connection, Connector, TcpConnector, TransportError, WebSocketConnector,
};
use entity_core::peer::{PeerBuilder, PeerConfig};
use entity_sdk::PeerContext;
use entity_sdk_port::port::{DirectPeer, HostPeer};
use entity_shell::runtime::BoxFuture;
use entity_shell::{DispatchChunk, Shell, ShellError, StreamChunk, VerbOutput};
use entity_shell_port::{HostPeers, ShellBinding};
use tokio::io::AsyncBufReadExt;

use crate::config;

/// `ws://` and `wss://` dial a WebSocket; anything else is TCP, as `peer start` dials.
struct CliConnector;

#[async_trait::async_trait]
impl Connector for CliConnector {
    async fn connect(&self, addr: &str) -> Result<Connection, TransportError> {
        if addr.starts_with("ws://") || addr.starts_with("wss://") {
            WebSocketConnector.connect(addr).await
        } else {
            TcpConnector.connect(addr).await
        }
    }

    fn transport_type(&self) -> &'static str {
        "cli"
    }
}

/// A command line's session: one peer of its own, and the peers `connect` reached.
struct Cli {
    me: Arc<PeerContext>,
    id: String,
    connected: Arc<Mutex<Vec<String>>>,
}

impl entity_shell::PeerSession for Cli {
    fn peer_id(&self) -> &str {
        &self.id
    }
    fn primary_peer_id(&self) -> String {
        self.id.clone()
    }
    fn peer_ids(&self) -> Vec<String> {
        vec![self.id.clone()]
    }
    fn connected_peers(&self) -> Vec<String> {
        self.connected.lock().expect("connections").clone()
    }
    fn peer_label(&self, _: &str) -> Option<String> {
        None
    }
    fn remove_connection(&self, peer_id: &str) {
        self.me.disconnect(peer_id);
        self.connected
            .lock()
            .expect("connections")
            .retain(|p| p != peer_id);
    }
    fn connect_peer(
        &self,
        from_peer: &str,
        address: String,
    ) -> BoxFuture<'static, Result<String, String>> {
        if from_peer != self.id {
            let msg = format!("connect: this shell holds only {}", self.id);
            return Box::pin(async move { Err(msg) });
        }
        let dial = self.me.connect_to(&address);
        let connected = self.connected.clone();
        Box::pin(async move {
            let remote = dial.await.map_err(|e| e.to_string())?;
            let mut list = connected.lock().expect("connections");
            if !list.contains(&remote) {
                list.push(remote.clone());
            }
            Ok(remote)
        })
    }
}

impl HostPeers for Cli {
    fn host_peer(&self, peer_id: &str) -> Option<Box<dyn HostPeer + '_>> {
        (peer_id == self.id)
            .then(|| Box::new(DirectPeer::new(self.me.clone())) as Box<dyn HostPeer>)
    }
}

/// Run `lines` (or stdin's, one per line, when `lines` is empty) and answer whether every one
/// succeeded. Blank lines and `#` comments are skipped.
pub async fn run(identity: Option<&str>, lines: Vec<String>) -> anyhow::Result<bool> {
    let mut builder = PeerBuilder::new()
        .config(PeerConfig::default())
        .connector(Arc::new(CliConnector));
    let keypair = match identity {
        Some(name) => {
            let key_path = config::identity_key_path(name);
            if !key_path.exists() {
                anyhow::bail!(
                    "identity '{name}' not found. Run `entity identity create {name}` first"
                );
            }
            IdentityKeypair::load_from_file(&key_path)?
        }
        None => crate::commands::mint_identity("ed25519")?,
    };
    builder = builder.identity_keypair(keypair);
    let me = Arc::new(
        PeerContext::from_peer(builder.build()?, "memory").map_err(|e| anyhow::anyhow!("{e}"))?,
    );
    me.start_engines();
    let id = me.peer_id().to_string();
    let binding = ShellBinding::new(Cli {
        me,
        id: id.clone(),
        connected: Default::default(),
    });
    let mut shell = Shell::new(id);

    let mut all_ok = true;
    if lines.is_empty() {
        let mut stdin = tokio::io::BufReader::new(tokio::io::stdin()).lines();
        while let Some(text) = stdin.next_line().await? {
            all_ok &= line(&mut shell, &binding, &text).await;
        }
    } else {
        for text in &lines {
            all_ok &= line(&mut shell, &binding, text).await;
        }
    }
    Ok(all_ok)
}

/// One line: dispatch it, drive its task beside its stream, print what it answers.
async fn line(shell: &mut Shell, binding: &ShellBinding<Cli>, text: &str) -> bool {
    let text = text.trim();
    if text.is_empty() || text.starts_with('#') {
        return true;
    }
    let task: Arc<Mutex<Option<BoxFuture<'static, ()>>>> = Default::default();
    let slot = task.clone();
    let dispatched =
        entity_shell::dispatcher::dispatch(text, shell, binding, None, &(), move |t| {
            *slot.lock().expect("task slot") = Some(t);
        });
    let output = match dispatched {
        None => {
            return failed(&ShellError::unknown(format!(
                "{}: not a shell verb (try `help`)",
                verb_of(text)
            )))
        }
        Some(Err(e)) => return failed(&e),
        Some(Ok(output)) => output,
    };
    let running = task.lock().expect("task slot").take();
    let drive = async move {
        if let Some(t) = running {
            t.await;
        }
    };
    let (_, ok) = tokio::join!(drive, render(output));
    ok
}

fn verb_of(text: &str) -> &str {
    text.split_whitespace().next().unwrap_or(text)
}

fn failed(e: &ShellError) -> bool {
    eprintln!("error: {e}");
    false
}

/// The text render adapter: each `VerbOutput` variant as lines on stdout, a failure on stderr.
async fn render(output: VerbOutput) -> bool {
    match output {
        VerbOutput::Path(p) => println!("{p}"),
        VerbOutput::Message(m) => {
            if !m.is_empty() {
                println!("{m}");
            }
        }
        VerbOutput::Listing { sections } => {
            for s in sections {
                let indent = if let Some(h) = &s.header {
                    println!("{h}");
                    "  "
                } else {
                    ""
                };
                for e in s.entries {
                    println!("{indent}{e}");
                }
            }
        }
        VerbOutput::Entity(v) => {
            println!("{}  {}  {} bytes", v.path, v.entity_type, v.byte_len);
            println!("{}", v.body);
        }
        VerbOutput::Tree(t) => {
            println!("{}", t.root);
            for e in t.entries {
                println!("{}{}", "  ".repeat(e.depth + 1), e.path);
            }
        }
        VerbOutput::Info(rows) => {
            for r in rows {
                match r.label {
                    Some(l) => println!("{l}: {}", r.value),
                    None => println!("{}", r.value),
                }
            }
        }
        VerbOutput::Dispatch(mut rx) => {
            let mut ok = true;
            while let Some(chunk) = rx.recv().await {
                match chunk {
                    DispatchChunk::Dispatched(_) => {}
                    DispatchChunk::Progress(s) | DispatchChunk::Complete(s) => println!("{s}"),
                    DispatchChunk::Failed(e) => ok = failed(&e),
                }
            }
            return ok;
        }
        VerbOutput::Lines(mut rx) => {
            let mut ok = true;
            while let Some(chunk) = rx.recv().await {
                match chunk {
                    StreamChunk::Dispatched(_) => {}
                    StreamChunk::Line(s) | StreamChunk::Complete(s) => println!("{s}"),
                    StreamChunk::Failed(e) => ok = failed(&e),
                }
            }
            return ok;
        }
    }
    true
}
