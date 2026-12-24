//! ⭐⭐ **What a package needs from the peer it runs on** — `DESIGN-2026-11-27-j` §6.1 (slice S4.1),
//! widened by `DESIGN-2026-12-08-j` §3: first the folder loop's port, now every package's.
//!
//! Seven calls, measured from the folder scheduler, and on a peer this
//! process owns each is ONE `PeerContext` call: a read, a listing, a local
//! prefix watch, the dispatch handle, `connect:renew`, and a remote subscribe
//! (the doorbell). So B's side of the port is one impl over its own
//! `PeerContext`, here rather than in `backend/` (S4.2). The page's side is
//! the app's, over its `Peers` façade, because only the page has a Worker arm.
//!
//! ⚠ **`renew` is not a dial.** It asks a peer this one is ALREADY connected
//! to for the grant its policy gives us now (core §4.4, `B-104`). Who connects
//! to whom is the host's business and stays out of this trait.
//!
//! ⭐ **Two more since `B-320` (FILES Amendment 13), because WHY a run starts
//! decides whether it may dial**: [`link_open`](HostPeer::link_open), the one
//! question a timer-started run asks before it reaches a member, and
//! [`arm_dial`](HostPeer::arm_dial), which tells a host's own dial limit that a
//! run started by a trigger is about to reach one (A13-1's last sentence).

use entity_sdk::body_copy::HeldRead;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_store::LocationEntry;
use std::future::Future;
use std::pin::Pin;

use crate::fetch::BinSource;

/// A future awaited on the thread that built it — the page's one thread, or
/// B's duty thread.
pub type LocalFuture<T> = Pin<Box<dyn Future<Output = T>>>;

/// `connect:renew`'s answer: the renewed token's hash, hex.
pub type Renewing = LocalFuture<Result<String, String>>;

/// ⭐ **A held remote subscription**: kept to keep it, dropped to unsubscribe, and nothing else. Opaque,
/// because what holds it is the host's: the SDK's `L1SubscriptionHandle` on a peer this process owns,
/// a worker proxy's handle on the page's Worker arm (`entity-browser-rust` `B-294` S4).
pub type Held = Box<dyn std::any::Any>;

/// A remote subscribe's answer: the handle, held to keep it.
pub type Subscribing = LocalFuture<Result<Held, String>>;

/// What a doorbell calls when the remote side changes. The path is `None`
/// when we hold no tree `get` on it (core-rust G-20d-3).
pub type Ring = Box<dyn Fn(Option<String>) + Send + Sync>;

/// What a **payload** doorbell calls: the path, and the entity written there when the remote side
/// bundled it (`include_payload`, `EXTENSION-SUBSCRIPTION` §2.2). The entity is `None` on a delete,
/// on a source-side miss, and wherever the path is withheld; a caller then reads the path.
pub type PayloadRing = Box<dyn Fn(Option<String>, Option<entity_entity::Entity>) + Send + Sync>;

/// A local prefix watch (starts dirty; dropping it unsubscribes): the SDK's, so a duty lifted into it
/// and every host here hold the same one.
pub use entity_sdk::keep::Watch;

/// ⭐ The port. One value per peer: every call is about [`peer_id`](Self::peer_id)'s
/// own tree, or made as that peer.
pub trait HostPeer {
    /// The peer the loop runs as.
    fn peer_id(&self) -> String;
    /// One path in our own tree, saying which of the four answers it is.
    fn read(&self, path: &str) -> HeldRead;
    /// Everything bound under `prefix` in our own tree.
    fn list(&self, prefix: &str) -> Vec<LocationEntry>;
    /// One watch over all of `prefixes`.
    fn watch(&self, prefixes: &[String]) -> Box<dyn Watch>;
    /// The handle every leg of a sync is written against.
    fn dispatch(&self) -> Option<DispatchHandle>;
    /// `connect:renew` with `remote`; resolves to the renewed token's hash, hex.
    fn renew(&self, remote: &str) -> Renewing;
    /// Subscribe to `pattern` at `remote`. **`None` means this peer cannot**
    /// (the page's Worker arm), and the caller stays on its timer.
    /// ⭐ `open_only`: the subscribe opens no connection (`SubscribeOptions::open_connection_only`,
    /// `K-82`); what a run that may not dial asks with (DX §19-4, `B-343`).
    fn subscribe_remote(
        &self,
        remote: &str,
        pattern: String,
        ring: Ring,
        open_only: bool,
    ) -> Option<Subscribing>;
    /// ⭐ **Subscribe to `pattern` at `remote` with the changed entity in each notification**
    /// (`include_payload`): what a watcher whose spec says *"each page reaches the watcher in one
    /// delivery"* takes (`EXTENSION-HOST-PROCESS` §5.2). The caller must hold `tree:get` on the
    /// pattern, or the remote refuses the subscribe (§2.3).
    ///
    /// **`None` means this host cannot**, which is the default, and the caller takes
    /// [`subscribe_remote`](Self::subscribe_remote) and reads each path it is rung with. Measured on
    /// a terminal's echo (`entity-browser-rust` `B-375` T1): ≈ 50 ms saved per keystroke.
    fn subscribe_remote_payload(
        &self,
        _remote: &str,
        _pattern: String,
        _ring: PayloadRing,
        _open_only: bool,
    ) -> Option<Subscribing> {
        None
    }
    /// ⭐ **Is a connection to `remote` open right now** — the kernel's own
    /// liveness record (`system/peer/status`, `EXTENSION-NETWORK` Am. 12 §A3) as
    /// this host reads it. A timer-started run reaches only a member this
    /// answers `true` for (FILES A13-1).
    ///
    /// ⚠ **A check, not a guarantee** (DX §19-4): a link can drop after it, or in
    /// the middle of the run. So a run that may not dial also holds an
    /// [open-only](DispatchHandle::open_only) handle, whose every dispatch carries
    /// the kernel's `open_connection_only` mark (`K-82`, `B-343`); this check is
    /// the fast path that skips building the requests.
    fn link_open(&self, remote: &str) -> bool;
    /// ⭐ **Which connection to `remote` is open now**: a value that changes at every handshake, `None`
    /// when [`link_open`](Self::link_open) says no link is. By default the liveness record's
    /// `connected_at` ([`connected_at`]; 0 when it names none), read only when this host calls the link
    /// open, so a host's own reading of `link_open` (the page demotes a row from before its reload) stands.
    /// The keep loop's connection event is a new one (`entity_sdk::keep::KeepHost::link_epoch`).
    fn link_epoch(&self, remote: &str) -> Option<u64> {
        self.link_open(remote)
            .then(|| connected_at(self, remote).unwrap_or(0))
    }
    /// A run started by a trigger (start-up, a change to what is kept, a
    /// connection event) is about to reach `remote`. **A host whose own limit
    /// would refuse that dial lifts it for the run** (FILES A13-1: *no host limit
    /// refuses one*). The page arms its reach window; B has no limit.
    fn arm_dial(&self, _remote: &str) {}
    /// ⭐ **What this host can fetch over HTTP** (`DESIGN-2026-12-08-j` §3): the browser's `fetch` on
    /// the page, B's HTTP client on B. `None` when the host has none (a native page test, or a B whose
    /// client could not be built): a published tree is then not read, and the live leg still runs.
    fn bytes(&self) -> Option<std::rc::Rc<dyn BinSource>>;
    /// ⭐ **The peer that speaks for `peer` now**, after a re-key (`crate::supersession`): itself when
    /// nothing replaced it. A host's reading of the re-key records in its own tree, as
    /// [`link_open`](Self::link_open) is its reading of the liveness rows: B reads the tree; the page
    /// answers from the map it loaded at boot (its Worker arm's synchronous read of an unwatched prefix
    /// can be empty).
    fn resolve_peer(&self, peer: &str) -> String;
    /// ⭐ **The type and size of the entity bound at `path`, without reading its body** (`-09-h` step
    /// 4 C1): what the shell's `cat` asks before it says *not found*. `None` when no body is held
    /// there.
    ///
    /// ⛔ **No default** (`-09-h` step 4 C5, entity-browser-rust `BR-10q-2`). A default through
    /// [`read`](Self::read) answers `None` for a cold body, which a store that keeps bodies on disk
    /// answers [`HeldRead::Loading`], so `cat` said *not found* again on every host that leaned on it
    /// (A10; browser-rust `B-153`, twice). Read the store's header, as [`DirectPeer`] does, or
    /// delegate to the port you wrap.
    fn header(&self, path: &str) -> Option<entity_store::Header>;
    /// The content hash of the entity bound at `path` in our own tree, **without reading its body**: a
    /// held copy's witness (an app bundle is far over the large-body line, and reading it to learn its
    /// hash answered *nothing held*, `B-153`).
    fn hash_at(&self, path: &str) -> Option<entity_hash::Hash>;
    /// ⭐ **What a read-modify-write may build on** (`B-161`) — ask this, never [`read`](Self::read),
    /// before writing anything derived from what is at `path`. [`WriteBase::NotYet`] means **write
    /// nothing**.
    ///
    /// ⛔ **Not derivable from `read`, and so not defaulted.** A read may answer *nothing held* for a
    /// path it cannot vouch for: the page's Worker arm reads a path no subscription covers as
    /// [`HeldRead::NotHeld`], which a writer would take for *absent* and write a default over a record
    /// it never saw (`D27`). A host whose `read` is its store's own four answers (B) answers
    /// [`WriteBase::of_held`] of it; a host with a mirror answers from the mirror's own record.
    fn read_for_write(&self, path: &str) -> WriteBase;
}

/// [`HostPeer::read_for_write`]'s answer: what a write derived from a read may build on.
#[derive(Debug)]
pub enum WriteBase {
    /// It is here, read.
    Here(entity_entity::Entity),
    /// Nothing is bound there: a default or a create is the right write.
    Absent,
    /// ⛔ Held, and not read yet (or unreadable). **Write nothing.**
    NotYet,
}

impl WriteBase {
    /// A store's own read as a write reads it: only *not held* is absent; *loading* and *unreadable*
    /// are held and not read, so nothing is written over them.
    pub fn of_held(read: HeldRead, path: &str) -> WriteBase {
        match read {
            HeldRead::Ready(e) => WriteBase::Here(e),
            HeldRead::NotHeld => WriteBase::Absent,
            held @ (HeldRead::Loading | HeldRead::Unreadable) => {
                tracing::debug!(
                    path,
                    unreadable = matches!(held, HeldRead::Unreadable),
                    "read for write: held and not read yet; nothing is written over it"
                );
                WriteBase::NotYet
            }
        }
    }
}

/// ⭐ **A host's port that fetches through another byte source**: a test's fixture origin, or a probe's
/// counting source, over the real port of either host. Everything but [`HostPeer::bytes`] is `inner`'s.
pub struct WithBytes<'a> {
    pub inner: &'a dyn HostPeer,
    pub bytes: Option<std::rc::Rc<dyn BinSource>>,
}

impl HostPeer for WithBytes<'_> {
    fn peer_id(&self) -> String {
        self.inner.peer_id()
    }
    fn read(&self, path: &str) -> HeldRead {
        self.inner.read(path)
    }
    fn header(&self, path: &str) -> Option<entity_store::Header> {
        self.inner.header(path)
    }
    fn list(&self, prefix: &str) -> Vec<LocationEntry> {
        self.inner.list(prefix)
    }
    fn watch(&self, prefixes: &[String]) -> Box<dyn Watch> {
        self.inner.watch(prefixes)
    }
    fn dispatch(&self) -> Option<DispatchHandle> {
        self.inner.dispatch()
    }
    fn renew(&self, remote: &str) -> Renewing {
        self.inner.renew(remote)
    }
    fn subscribe_remote(
        &self,
        remote: &str,
        pattern: String,
        ring: Ring,
        open_only: bool,
    ) -> Option<Subscribing> {
        self.inner
            .subscribe_remote(remote, pattern, ring, open_only)
    }
    fn subscribe_remote_payload(
        &self,
        remote: &str,
        pattern: String,
        ring: PayloadRing,
        open_only: bool,
    ) -> Option<Subscribing> {
        self.inner
            .subscribe_remote_payload(remote, pattern, ring, open_only)
    }
    fn link_open(&self, remote: &str) -> bool {
        self.inner.link_open(remote)
    }
    fn link_epoch(&self, remote: &str) -> Option<u64> {
        self.inner.link_epoch(remote)
    }
    fn arm_dial(&self, remote: &str) {
        self.inner.arm_dial(remote)
    }
    fn bytes(&self) -> Option<std::rc::Rc<dyn BinSource>> {
        self.bytes.clone()
    }
    fn resolve_peer(&self, peer: &str) -> String {
        self.inner.resolve_peer(peer)
    }
    fn hash_at(&self, path: &str) -> Option<entity_hash::Hash> {
        self.inner.hash_at(path)
    }
    fn read_for_write(&self, path: &str) -> WriteBase {
        self.inner.read_for_write(path)
    }
}

/// ⭐ **Whether `me`'s tree says a connection to `remote` is open**: a
/// `system/peer/status` record under `me` whose body names `remote` and says
/// `connected`. The kernel writes it on each transition (`connected` at the
/// handshake, `disconnected` on a keepalive miss) and sweeps it to
/// `disconnected` at every start (`K-76`), so after a restart nothing reads open.
/// ⚠ An idle link whose transport ended reads `connected` until the keepalive
/// notices (~88 s, `K-81`) — the same red [`HostPeer::link_open`] declares.
fn link_open_in_tree(port: &dyn HostPeer, remote: &str) -> bool {
    use entity_peer::peer_status::{PeerStatusData, PEER_STATUS_CONNECTED, TYPE_PEER_STATUS};
    let prefix = format!("/{}/{TYPE_PEER_STATUS}/", port.peer_id());
    port.list(&prefix)
        .iter()
        .any(|entry| match port.read(&entry.path) {
            HeldRead::Ready(e) => PeerStatusData::from_entity(&e)
                .is_ok_and(|s| s.peer_id == remote && s.status == PEER_STATUS_CONNECTED),
            _ => false,
        })
}

/// ⭐ **Which connection to `remote` `me`'s tree says is open**: the `connected_at` of a `connected`
/// liveness record for it, stamped at every handshake (and kept across a `suspect` recovery, which is
/// the same connection). `None` when none says `connected` or the kernel stamped none. A doorbell held
/// over a connection asks again on another (`entity-sdk-chat`), and the keep loop's connection event is
/// a new one ([`entity_sdk::keep::KeepHost::link_epoch`]).
pub fn connected_at<P: HostPeer + ?Sized>(port: &P, remote: &str) -> Option<u64> {
    use entity_peer::peer_status::{PeerStatusData, PEER_STATUS_CONNECTED};
    port.list(&liveness_prefix(&port.peer_id()))
        .iter()
        .find_map(|entry| {
            let status = PeerStatusData::from_entity(&port.read(&entry.path).entity()?).ok()?;
            (status.peer_id == remote && status.status == PEER_STATUS_CONNECTED)
                .then_some(status.connected_at)
                .flatten()
        })
}

/// The prefix the kernel writes `me`'s liveness records under (the SDK's: the keep loop watches it).
pub use entity_sdk::keep::liveness_prefix;

/// ⭐ **This port, as the SDK's keep loop names a host's port** (`entity_sdk::keep::PortFamily`): the
/// duty is held for the life of a peer, and each call borrows a port built for it (`PeersPort<'a>`,
/// [`WithBytes`]). Kinds implement `KeptKind<HostPorts>` and get the whole port (`B-345`).
pub struct HostPorts;

impl entity_sdk::keep::PortFamily for HostPorts {
    type Port<'p> = dyn HostPeer + 'p;
}

/// The three calls the keep loop makes, answered by the port.
impl entity_sdk::keep::KeepHost for dyn HostPeer + '_ {
    fn peer_id(&self) -> String {
        HostPeer::peer_id(self)
    }
    fn watch(&self, prefixes: &[String]) -> Box<dyn Watch> {
        HostPeer::watch(self, prefixes)
    }
    fn link_open(&self, remote: &str) -> bool {
        HostPeer::link_open(self, remote)
    }
    fn link_epoch(&self, remote: &str) -> Option<u64> {
        HostPeer::link_epoch(self, remote)
    }
}

/// A [`Watch`] over the peer's own store: a flag its prefix subscriptions set.
struct StoreWatch {
    dirty: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Held to keep the subscriptions; dropping them unsubscribes.
    _handles: Vec<entity_sdk::sdk::SubscriptionHandle>,
}

impl Watch for StoreWatch {
    fn take_dirty(&self) -> bool {
        self.dirty.swap(false, std::sync::atomic::Ordering::AcqRel)
    }
}

/// ⭐ **B's side of the port: a peer this process owns** (`DESIGN-2026-11-27-j`
/// §6.1, S4.2). Each method is the one `PeerContext` call the app's Direct arm
/// makes for the same question, so a loop over this and a loop over the
/// page's `Peers` on the Direct arm ask the store the same things.
pub struct DirectPeer {
    ctx: std::sync::Arc<entity_sdk::PeerContext>,
    bytes: Option<std::rc::Rc<dyn BinSource>>,
}

impl DirectPeer {
    /// A port with no byte source: a published tree is not read through it.
    pub fn new(ctx: std::sync::Arc<entity_sdk::PeerContext>) -> Self {
        DirectPeer { ctx, bytes: None }
    }

    /// The same port, fetching over HTTP through `bytes` (B's `HttpBinSource`).
    pub fn with_bytes(mut self, bytes: Option<std::rc::Rc<dyn BinSource>>) -> Self {
        self.bytes = bytes;
        self
    }
}

impl HostPeer for DirectPeer {
    fn peer_id(&self) -> String {
        self.ctx.peer_id().to_string()
    }

    fn read(&self, path: &str) -> HeldRead {
        self.ctx.store().read(path)
    }

    /// The store's own header, so a body kept on disk is never loaded to answer it.
    fn header(&self, path: &str) -> Option<entity_store::Header> {
        self.ctx.store().header(path)
    }

    fn list(&self, prefix: &str) -> Vec<LocationEntry> {
        self.ctx.store().list(prefix)
    }

    fn watch(&self, prefixes: &[String]) -> Box<dyn Watch> {
        // Starts dirty, as the trait says: the first look is a boot pass.
        let dirty = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let handles = prefixes
            .iter()
            .map(|p| {
                let d = dirty.clone();
                self.ctx.store().on_prefix_change(p.clone(), move |_| {
                    d.store(true, std::sync::atomic::Ordering::Release)
                })
            })
            .collect();
        Box::new(StoreWatch {
            dirty,
            _handles: handles,
        })
    }

    fn dispatch(&self) -> Option<DispatchHandle> {
        Some(DispatchHandle::Direct(self.ctx.clone()))
    }

    fn renew(&self, remote: &str) -> Renewing {
        let renew = self.ctx.renew(remote);
        Box::pin(async move { renew.await.map(|h| h.to_hex()).map_err(|e| e.to_string()) })
    }

    fn subscribe_remote(
        &self,
        remote: &str,
        pattern: String,
        ring: Ring,
        open_only: bool,
    ) -> Option<Subscribing> {
        let options = entity_sdk::subscription::SubscribeOptions {
            open_connection_only: open_only,
            ..Default::default()
        };
        let fut =
            self.ctx
                .subscribe_at_with_options(remote.to_string(), pattern, options, move |ev| {
                    ring(ev.path)
                });
        Some(Box::pin(async move {
            fut.await
                .map(|handle| Box::new(handle) as Held)
                .map_err(|e| e.to_string())
        }))
    }

    fn subscribe_remote_payload(
        &self,
        remote: &str,
        pattern: String,
        ring: PayloadRing,
        open_only: bool,
    ) -> Option<Subscribing> {
        let options = entity_sdk::subscription::SubscribeOptions {
            include_payload: true,
            open_connection_only: open_only,
            ..Default::default()
        };
        let fut =
            self.ctx
                .subscribe_at_with_options(remote.to_string(), pattern, options, move |ev| {
                    ring(ev.path, ev.included)
                });
        Some(Box::pin(async move {
            fut.await
                .map(|handle| Box::new(handle) as Held)
                .map_err(|e| e.to_string())
        }))
    }

    fn link_open(&self, remote: &str) -> bool {
        link_open_in_tree(self, remote)
    }

    fn bytes(&self) -> Option<std::rc::Rc<dyn BinSource>> {
        self.bytes.clone()
    }

    fn resolve_peer(&self, peer: &str) -> String {
        crate::supersession::resolve_in(&crate::supersession::in_tree(self), peer)
    }

    fn hash_at(&self, path: &str) -> Option<entity_hash::Hash> {
        self.ctx.store().hash_at(path)
    }

    /// The store's own read, with one answer split: its *not held* is absent only when **nothing
    /// is bound** at `path`. ⛔ A path bound to a hash whose body this store does not hold (a body
    /// another unbind took, a binding ahead of its fetch) is *not held* to `read` as well, and a
    /// write over it would be built on a record nobody read: [`WriteBase::NotYet`].
    /// `StoreAccess::hash_at` cannot tell the two apart (it is `None` for both); `bound_hash` can.
    fn read_for_write(&self, path: &str) -> WriteBase {
        let store = self.ctx.store();
        let Some(hash) = store.bound_hash(path) else {
            return WriteBase::Absent;
        };
        match store.read(path) {
            HeldRead::NotHeld => {
                tracing::debug!(path, %hash, "read for write: bound, body not held; nothing is written over it");
                WriteBase::NotYet
            }
            held => WriteBase::of_held(held, path),
        }
    }
}
