//! **B15** — consume a signed published root in the browser.
//!
//! B14 made a published tree self-authenticating; this is the half that
//! *believes* it. A consumer pins the publisher's key, fetches the signed root,
//! verifies it, and walks the HAMT from the **signed** hash — re-hashing every
//! blob the origin hands back. The origin becomes untrusted: a page swapped for
//! another *validly authored* page is refused on the recompute, which is exactly
//! what the plain two-hop pointer path (`crate::http`) cannot do, because
//! there the host chooses which hash answers a path.
//!
//! ## The structural problem, and the pump that answers it
//!
//! `PublishedRootClient::resolve` is **sync**; a browser `fetch()` is **async**,
//! and there is no async twin upstream. The answer is not to fork the walk — it
//! is to drive it:
//!
//! ```text
//! resolve  →  collect misses  →  await the fetches  →  resolve again
//! ```
//!
//! It terminates because each round either resolves or **strictly grows the
//! cache**, and the walk is HAMT-depth deep. One async hop per level, plus the
//! leaf. Validated before a line of this was written —
//! `tests/published_root_walk.rs::the_sync_walk_can_be_driven_to_completion_over_an_async_transport`.
//!
//! ## Three traps, all of them silent
//!
//! 1. **A cache miss surfaces two different ways, oppositely.** Inside the walk
//!    `VerifyingFetchStore::get` swallows the fetch error to `Ok(None)` — the
//!    same value as a key that genuinely is not in the tree. On the **final leaf
//!    fetch** it propagates `Err(Fetch)` — the same value as a real transport
//!    failure. In both directions the miss is indistinguishable from a
//!    legitimate outcome, so **the miss log is the termination condition, not an
//!    optimisation**. An implementation that handles only `Ok(None)` fails on
//!    every page.
//! 2. **`signature_for` must return `Err` on a miss, never `Ok(None)`.**
//!    `Ok(None)` reaches `verify_signed_root` as *"this origin serves no
//!    signature"* → `SignatureMissing`, which is **terminal** — so a pump built
//!    on `Ok(None)` would report an unsigned origin the first time the signature
//!    simply had not been fetched yet. `Err` maps to `Fetch`, which is
//!    retryable, and that is the difference between "not yet" and "never".
//! 3. **A verification failure is terminal and must never be retried.** Retrying
//!    it hands a hostile origin an unbounded number of attempts to be believed.
//!    Only [`PublishedRootError::Fetch`] re-enters the pump.
//!
//! `PublishedRootClient` owns its fetcher and exposes no accessor, so the cache
//! and the miss logs are `Arc` handles held by the caller — that is not a style
//! choice, it is the only way to see inside.
//!
//! ## The layout this undoes
//!
//! Three shape mismatches between our projection and upstream's `content_url`
//! publisher, all of them the fetcher's business (the trait is ours to
//! implement) and none of them needing an upstream change:
//!
//! | | ours | upstream |
//! |---|---|---|
//! | manifest | 3-key wire entity at `{peer}/system/peer/published-root.bin` | `manifest_url` |
//! | content | sharded `content/{aa}/{bb}/{hex}` | flat `content_url` |
//! | signature | **two-hop** — a `system/hash` pointer at `{peer}/system/signature/{hex}.bin` | direct leaf at `signature_url` |

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use entity_crypto::KeyType;
use entity_entity::Entity;
use entity_hash::Hash;
use entity_peer::published_root::{ContentFetcher, PublishedRootClient, PublishedRootError};

use crate::http::{crack_pointer, BinSource, Freshness, PollError};
use crate::publish_layout::PublishLayout;

/// How many pump rounds before we give up. The walk is HAMT-depth deep and the
/// measured projection resolves a page in **3 fetches**, so this is a runaway
/// guard, not a budget anyone should reach.
const MAX_ROUNDS: usize = 32;

/// A publisher we hold the key for. **The pin is the key, not the origin** —
/// which is what lets the same tree be served from anywhere, and what makes a
/// registry binding survive a republish (it names a peer-id, never a root).
#[derive(Clone)]
pub struct PinnedPublisher {
    /// HTTP origin the files are served from (`""` = same-origin).
    ///
    /// **Nothing on the signed path derives a URL from this any more** — that is
    /// [`layout`](Self::layout)'s job, per §6.5.3 v1.8. It is kept because it is
    /// *where we pinned this publisher*, which the first-origin-wins note in
    /// `session_cache` is about, and because the transport-trusted `.list`
    /// convenience surfaces still take an origin.
    #[cfg_attr(not(test), allow(dead_code))]
    // kept as where we pinned this publisher (see above); only tests read it
    pub origin: String,
    pub peer_id: String,
    pub pubkey: Vec<u8>,
    pub key_type: KeyType,
    /// **Where this publisher's artifacts actually are**, as *they* advertised —
    /// not as we would have laid them out. See
    /// [`PublishLayout`](crate::publish_layout::PublishLayout): deriving the
    /// manifest by convention is the hop-0 defect the cross-implementation run
    /// found, and the reason this field exists rather than a second `format!`.
    pub layout: PublishLayout,
}

impl PinnedPublisher {
    /// **Pin a publisher at an origin the user typed, with no profile to read.**
    ///
    /// Falls back to our own layout convention — legitimate *here and nowhere
    /// else*, because it is the absence of an endpoint document rather than a
    /// shortcut past one (`name pin <peer-id> <origin>` gives us a URL, not an
    /// endpoint). A publisher reached through a registry binding **has**
    /// advertised transports, and that path goes through [`Self::with_layout`];
    /// deriving there is the §6.5.3 v1.8 violation.
    pub fn from_peer_id(origin: impl Into<String>, peer_id: &str) -> Option<Self> {
        let origin = origin.into();
        let layout = PublishLayout::conventional(&origin, peer_id);
        Self::with_layout(peer_id, layout).map(|p| Self { origin, ..p })
    }

    /// **Pin a publisher at the layout it advertised** — the path every
    /// binding-resolved consumer takes.
    ///
    /// **Derives the key from the peer-id alone**, which is what makes the whole
    /// chain work from one pinned string. A registry binding names a *peer-id*,
    /// not a public key, and there is no key distribution problem to solve:
    /// for Ed25519 in canonical form the peer-id **embeds** the public key —
    /// `bs58(varint(key_type) || varint(hash_type) || digest)` with
    /// `hash_type = identity`, so the digest **is** the 32 key bytes
    /// (`PeerId::derive_public_key`). Decode it and you hold the pin.
    ///
    /// Returns `None` for a peer-id whose form does not carry its key — the
    /// SHA-256 legacy form (`derive_public_key` refuses any non-identity
    /// `hash_type`), or a key type we cannot verify with. Those need an
    /// out-of-band key, and saying so beats guessing one.
    pub fn with_layout(peer_id: &str, layout: PublishLayout) -> Option<Self> {
        let pid = entity_crypto::PeerId::from(peer_id.to_string());
        let (pubkey, key_type_byte) = pid.derive_public_key()?;
        let key_type = KeyType::from_byte(key_type_byte).ok()?;
        Some(Self {
            origin: layout.origin_for(peer_id),
            peer_id: peer_id.to_string(),
            pubkey,
            key_type,
            layout,
        })
    }

    fn manifest_url(&self) -> String {
        self.layout.manifest_url.clone()
    }

    fn signature_pointer_url(&self, target: &Hash) -> String {
        self.layout.signature_pointer_url(&self.peer_id, target)
    }
}

/// Why a verified fetch did not produce bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedFetchError {
    /// The origin could not be reached, or served nothing at a URL we need.
    /// Retryable.
    Transport(String),
    /// ⭐ **The origin answered, and it has no signed root for this publisher** (the manifest is a
    /// 404/410). An answer, not an outage: until B-324 4d it was folded into `Transport`, so no
    /// caller could tell *this origin does not carry them* from *the network failed*. Callers that
    /// do not need the difference handle it as they handle `Transport`.
    NoRoot(String),
    /// The chain does not hold: bad signature, wrong key, or a body that does
    /// not hash to its address. **Terminal** — never retry.
    ///
    /// **This is the PUBLISHER's defect**, and the line above used to end
    /// *"…, `seq` rollback, …"*, which is a different party's — see
    /// [`Declined`](Self::Declined).
    Verify(String),
    /// ⭐ **We refused it, and everything about it was fine.**
    ///
    /// The signature verified, the bytes hash to their address, the chain
    /// holds — and this reader declined the root on **its own** policy. Today
    /// there is exactly one such policy and it is the anti-rollback floor: a
    /// published root whose `seq` went backwards is a correctly-signed root
    /// being replayed, so the refusal is deliberately made *after* verification
    /// and cannot be made before it.
    ///
    /// **Split out of [`Verify`](Self::Verify) on 2026-09-11**, which had been
    /// enumerating the collapse in its own doc comment. The cost was not the
    /// merged value, it was the sentence: a reader told *"verification failed:
    /// seq rollback"* has been handed **the publisher's defect** for something
    /// the publisher did nothing wrong in — and the case that produces it is
    /// the publisher's **own second machine** (`multi_device_sequence`, measured
    /// 2026-09-09: two out-dirs under one keypair are two independent sequences,
    /// and a consumer that read one refuses the other). *Their laptop is not an
    /// attack, and the report said it was.*
    ///
    /// **Terminal like `Verify`, and terminal for the opposite reason.** There
    /// the origin failed to prove itself; here it proved itself and we said no.
    /// Retrying changes neither, and it is the destination that differs: a
    /// verification failure sends a person to the publisher, this sends them to
    /// their own reader's floor.
    Declined(String),
    /// The key is genuinely not in the signed tree. Not a failure of the
    /// origin; a fabricated binding cannot appear here, which is the point.
    Absent,
    /// The origin did not produce a blob **its own signed root declares** —
    /// `tree/incomplete-walk`. **Terminal**, per `EXTENSION-TREE` §3.3a as
    /// ruled in arch `ROUTING-2026-08-18-l` §5: an origin failing to serve its
    /// committed closure is not a transient fault, and retrying grants a
    /// hostile origin unbounded attempts to be believed while turning a
    /// withholding into a hang.
    ///
    /// **This is the discriminator [`Transport`] used to swallow.** A withheld
    /// blob and an unreachable origin both arrived as `Transport`, which is the
    /// fourth appearance in this arc of *"absent" and "withheld" reaching the
    /// caller as the same value* (B14's `Ok(None)`; `--verify` over an
    /// incomplete closure; the structural fix for that one). The signal exists
    /// at the fetcher — an origin that answers 404 has *chosen* — and it was
    /// simply being discarded one layer down.
    ///
    /// **Not reachable from the manifest fetch, deliberately.** Incompleteness
    /// is only definable against a root you already hold; a 404 on the manifest
    /// means this origin serves no published root for this publisher at all,
    /// which is an unreachable publisher, not a short walk.
    ///
    /// ⭐ **DX §20-1's `incomplete`** (arch `-08-m` `A-08g-4`): terminal at this
    /// origin, and it does not end a walk over other sources. It carries the
    /// cut point ([`Withheld`]).
    ///
    /// [`Transport`]: Self::Transport
    IncompleteWalk(Withheld),
    /// The pump did not converge. A structural bug or a pathological tree —
    /// reported rather than spun on.
    Budget,
}

/// Where an origin's committed closure was cut (DX §20-1, `EXTENSION-TREE` §3.8
/// R3): what its signed root names and it did not serve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Withheld {
    /// R3's `missing_hash` (hex); for a signature, which one.
    pub missing: String,
    /// R3's `declared_by` (hex): the node that named [`Self::missing`]. **Required**
    /// (arch `-08-t` BR-08t-1: R3 binds every producer, and a consumer holding
    /// only the child cannot locate the cut). A walk miss names the node the
    /// kernel decoded to learn it (`ContentFetcher::content_declared`, `B-340`);
    /// a referenced entity, the entity that referenced it; a signature, the root
    /// it signs: there the root is the cut point.
    pub declared_by: String,
    /// What the origin answered.
    pub detail: String,
}

impl std::fmt::Display for Withheld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} (declared by {}): {}",
            self.missing, self.declared_by, self.detail
        )
    }
}

/// Whose defect a terminal published-root failure is.
///
/// **One expression, because there are two call sites** and they had the
/// identical `SignedFetchError::Verify(e.to_string())` — the shape where one of
/// them grows a case and the other does not (C15). It is also the only place
/// the kernel's error taxonomy is read for *attribution* rather than for
/// control flow, so a new kernel variant lands here and nowhere else.
pub fn classify_root_error(e: PublishedRootError) -> SignedFetchError {
    match e {
        // ⭐ **The reader-owned one.** Everything verified and we said no.
        PublishedRootError::SeqRollback { .. } => SignedFetchError::Declined(e.to_string()),
        other => SignedFetchError::Verify(other.to_string()),
    }
}

impl std::fmt::Display for SignedFetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "transport: {e}"),
            Self::NoRoot(e) => write!(f, "no signed root: {e}"),
            Self::Verify(e) => write!(f, "verification failed: {e}"),
            Self::Declined(e) => write!(
                f,
                "this reader declined a root that verified correctly: {e} — \
                 a policy of ours, not a fault of theirs"
            ),
            Self::Absent => write!(f, "not in the signed tree"),
            Self::IncompleteWalk(e) => {
                write!(
                    f,
                    "the origin withheld an entity its signed root declares: {e}"
                )
            }
            Self::Budget => write!(f, "the walk did not converge"),
        }
    }
}

/// The caller's view inside the client's fetcher.
#[derive(Clone, Default)]
struct PumpState {
    content: Arc<Mutex<BTreeMap<Hash, Vec<u8>>>>,
    signatures: Arc<Mutex<BTreeMap<Hash, Vec<u8>>>>,
    /// Each missed hash, with the node that declared it (R3's `declared_by`).
    content_misses: Arc<Mutex<BTreeMap<Hash, Hash>>>,
    signature_misses: Arc<Mutex<BTreeSet<Hash>>>,
    /// The signed root the kernel last asked a signature over: the declarer of
    /// a fetch the kernel names none for (see `PumpFetcher::content_declared`).
    signed_root: Arc<Mutex<Option<Hash>>>,
}

#[derive(Clone)]
struct PumpFetcher {
    /// Shared, because the manifest is the one MUTABLE artifact — it advances
    /// with `seq` on every republish — and it is refreshed per resolve while the
    /// client that reads it lives for the whole session.
    manifest: Arc<Mutex<Vec<u8>>>,
    state: PumpState,
}

impl ContentFetcher for PumpFetcher {
    fn manifest(&self) -> Result<Vec<u8>, String> {
        self.manifest
            .lock()
            .map(|m| m.clone())
            .map_err(|_| "manifest slot poisoned".to_string())
    }

    fn content(&self, hash: &Hash) -> Result<Vec<u8>, String> {
        self.content_declared(hash, None)
    }

    /// ⭐ **The miss log keeps who declared each miss** (`B-340`), so a 404 on it
    /// reports R3's `declared_by`. The kernel's walk names it for every fetch
    /// (core-rust); where nothing is named, the signed root the walk
    /// began from is the cut point. Every walk asks for that root's signature
    /// first, so it is in hand.
    fn content_declared(&self, hash: &Hash, declared_by: Option<&Hash>) -> Result<Vec<u8>, String> {
        let cached = self
            .state
            .content
            .lock()
            .ok()
            .and_then(|c| c.get(hash).cloned());
        match cached {
            Some(b) => Ok(b),
            None => {
                let declarer = declared_by
                    .copied()
                    .or_else(|| self.state.signed_root.lock().ok().and_then(|r| *r));
                if let (Ok(mut m), Some(d)) = (self.state.content_misses.lock(), declarer) {
                    m.insert(*hash, d);
                }
                Err(format!("not cached: {}", hash.to_hex()))
            }
        }
    }

    fn signature_for(&self, target: &Hash) -> Result<Option<Vec<u8>>, String> {
        if let Ok(mut r) = self.state.signed_root.lock() {
            *r = Some(*target);
        }
        let cached = self
            .state
            .signatures
            .lock()
            .ok()
            .and_then(|c| c.get(target).cloned());
        match cached {
            Some(b) => Ok(Some(b)),
            // `Err`, NOT `Ok(None)` — see trap 2 in the module docs. `Ok(None)`
            // means "this origin serves no signature" and is terminal.
            None => {
                if let Ok(mut m) = self.state.signature_misses.lock() {
                    m.insert(*target);
                }
                Err(format!("signature not cached: {}", target.to_hex()))
            }
        }
    }
}

/// A live consumer of one pinned publisher.
///
/// **Hold this across page loads — do not build one per fetch.** Two things live
/// in it, and both are lost by a per-call client:
///
/// 1. **The `seq` floor.** `PublishedRootClient` enforces monotonicity against
///    the highest `seq` it has seen *in its own lifetime*. A fresh client per
///    page means an origin can serve root `seq 5` for one page and `seq 3` for
///    the next — a rollback to a previous publish, page by page — and nothing
///    notices. That is the whole point of `SeqRollback`, and a short-lived
///    client silently discards it.
/// 2. **The content cache.** Trie interior nodes are shared by every key in the
///    tree, so the second page of a site costs the leaf and little else.
///    Measured: **5 fetches for the first page, 2 for the next** on the same
///    site.
/// 3. **Whether this publisher has proved it signs, and over what** (`B-326`,
///    DX §20-3): [`Self::verified_prefix`]. Once it has, a root that later
///    fails to arrive is not a reason to read anything weaker for a key under
///    that prefix. This tab's half only: the durable half is the reader's
///    persisted floor (`cache::PublishedRootFloor`).
pub struct SignedSession {
    pin: PinnedPublisher,
    state: PumpState,
    manifest: Arc<Mutex<Vec<u8>>>,
    /// In a cell so a persisted floor can be seeded into it
    /// ([`Self::seed_floor`]): the kernel's `with_floor` consumes the client.
    /// Borrowed only around synchronous kernel calls, never across an await.
    client: std::cell::RefCell<PublishedRootClient<PumpFetcher>>,
    /// The declared prefix of the last root that verified: what *seen signing*
    /// covers (DX §20-3's scope). `None` before one has.
    verified_prefix: std::cell::RefCell<Option<String>>,
    /// [`Self::for_one_walk`]: the manifest is read once.
    one_walk: bool,
    manifest_read: std::cell::Cell<bool>,
}

/// A root that verified, and what it binds at one key — **with no floor
/// applied** ([`SignedSession::resolve_unfloored`]): ordering `seq` is the
/// reader's (DX §20-3, arch `-08-m` `A-08g-2`).
#[derive(Debug, Clone)]
pub struct RootAnswer {
    pub seq: u64,
    /// The root's declared prefix (`EXTENSION-TREE` §3.3a).
    pub prefix: String,
    /// Whether the key is under [`Self::prefix`]. A root does not speak for a
    /// key outside it, so it is no stronger witness there (§20-3's scope).
    pub covered: bool,
    /// The verified leaf; `None` = the root does not bind the key (or does not
    /// cover it).
    pub entity: Option<Entity>,
}

/// ⭐ **The trie key a root declaring `prefix` binds `publisher`'s
/// `peer_relative_key` under, or `None` if the root does not cover it**
/// (`EXTENSION-TREE` §3.3's three shapes, §3.3a):
///
/// | `prefix` | absolute form | key for `apps/x` |
/// |---|---|---|
/// | `"system/"` (peer-relative) | `/{peer}/system/` | not covered |
/// | `"/{peer}/"` (ours) | `/{peer}/` | `apps/x` |
/// | `"/"` (universal) | empty: the trim is a no-op | `/{peer}/apps/x` |
pub fn key_in_root(prefix: &str, publisher: &str, peer_relative_key: &str) -> Option<String> {
    let full = format!("/{publisher}/{}", peer_relative_key.trim_start_matches('/'));
    let absolute = if prefix == "/" {
        String::new()
    } else if prefix.starts_with('/') {
        prefix.to_string()
    } else {
        format!("/{publisher}/{prefix}")
    };
    let absolute = if absolute.is_empty() || absolute.ends_with('/') {
        absolute
    } else {
        format!("{absolute}/")
    };
    full.strip_prefix(&absolute).map(str::to_string)
}

/// Whether a root declaring `prefix` covers `publisher`'s `peer_relative_key`.
pub fn prefix_covers(prefix: &str, publisher: &str, peer_relative_key: &str) -> bool {
    key_in_root(prefix, publisher, peer_relative_key).is_some()
}

impl SignedSession {
    pub fn new(pin: PinnedPublisher) -> Self {
        let state = PumpState::default();
        let manifest = Arc::new(Mutex::new(Vec::new()));
        let client = PublishedRootClient::new(
            PumpFetcher {
                manifest: Arc::clone(&manifest),
                state: state.clone(),
            },
            pin.pubkey.clone(),
            pin.key_type,
            Some(pin.peer_id.clone()),
        );
        Self {
            pin,
            state,
            manifest,
            client: std::cell::RefCell::new(client),
            verified_prefix: std::cell::RefCell::new(None),
            one_walk: false,
            manifest_read: std::cell::Cell::new(false),
        }
    }

    /// ⭐ **Seed the floor with one the reader persisted** (DX §20-3, `B-326`):
    /// the floor this session's floored calls enforce becomes the higher of the
    /// two. Never lowers it.
    pub fn seed_floor(&self, seq: u64) {
        let mut client = self.client.borrow_mut();
        if client.floor().is_some_and(|f| f >= seq) {
            return;
        }
        let fresh = PublishedRootClient::new(
            PumpFetcher {
                manifest: Arc::clone(&self.manifest),
                state: self.state.clone(),
            },
            self.pin.pubkey.clone(),
            self.pin.key_type,
            Some(self.pin.peer_id.clone()),
        );
        *client = fresh.with_floor(seq);
    }

    /// The floor this session enforces: the highest `seq` accepted, or seeded.
    pub fn floor(&self) -> Option<u64> {
        self.client.borrow().floor()
    }

    /// The declared prefix of the last root that verified in this session.
    pub fn verified_prefix(&self) -> Option<String> {
        self.verified_prefix.borrow().clone()
    }

    /// ⭐ **A session for ONE walk: the manifest is read once, on its first call** (operator 12-15 (d):
    /// a followed feed took 20–30 s to open). A [`Self::new`] session re-reads it on every call, which
    /// is right for one held across page loads and is one request per key in a walk: 117 of the 255 a
    /// 50-post feed pass made. One read also means one root for the whole walk, never a walk that
    /// crosses a republish. ⛔ Not for a session that outlives the walk: it would never see a new root.
    pub fn for_one_walk(pin: PinnedPublisher) -> Self {
        Self {
            one_walk: true,
            ..Self::new(pin)
        }
    }

    /// Read the manifest into the slot: on every call, or once in [`Self::for_one_walk`].
    async fn refresh_manifest<S: BinSource + ?Sized>(
        &self,
        src: &S,
    ) -> Result<(), SignedFetchError> {
        if self.one_walk && self.manifest_read.get() {
            return Ok(());
        }
        let bytes = src
            .get(self.pin.manifest_url(), Freshness::Mutable)
            .await
            .map_err(manifest_error)?;
        match self.manifest.lock() {
            Ok(mut m) => *m = bytes,
            Err(_) => return Err(SignedFetchError::Transport("manifest slot poisoned".into())),
        }
        self.manifest_read.set(true);
        Ok(())
    }

    /// ⭐ **Prove the root, then walk it, and apply no floor** (DX §20-3; the
    /// kernel's two halves, core-rust). The caller orders
    /// [`RootAnswer::seq`] against the floor it keeps, so an older root is an
    /// answer (*behind*), not a refusal, and a floor kept in the reader's own
    /// state governs. A key the root does not cover is not walked.
    ///
    /// Errors as [`Self::resolve`]'s, except that `SeqRollback` cannot arise
    /// and an absent key is `Ok` with no entity.
    pub async fn resolve_unfloored<S: BinSource + ?Sized>(
        &self,
        src: &S,
        peer_relative_key: &str,
    ) -> Result<RootAnswer, SignedFetchError> {
        self.refresh_manifest(src).await?;
        for _ in 0..MAX_ROUNDS {
            // One synchronous borrow per round: the proof, then the walk under it.
            let round = {
                let client = self.client.borrow();
                match client.fetch_verified_root() {
                    Err(PublishedRootError::Fetch(_)) => None,
                    Err(e) => return Err(classify_root_error(e)),
                    Ok(root) => {
                        let prefix = root.data().prefix.clone();
                        self.note_prefix(&prefix);
                        let seq = root.seq();
                        let Some(key) = key_in_root(&prefix, &self.pin.peer_id, peer_relative_key)
                        else {
                            return Ok(RootAnswer {
                                seq,
                                prefix,
                                covered: false,
                                entity: None,
                            });
                        };
                        match client.resolve_in(&root, &key) {
                            Ok(Some(entity)) => {
                                return Ok(RootAnswer {
                                    seq,
                                    prefix,
                                    covered: true,
                                    entity: Some(entity),
                                })
                            }
                            Err(e) if !matches!(e, PublishedRootError::Fetch(_)) => {
                                return Err(classify_root_error(e))
                            }
                            // A miss inside the walk, or a genuine absence: the
                            // miss log separates them, as in `resolve`.
                            _ => Some((seq, prefix)),
                        }
                    }
                }
            };
            let content_wanted = drain_declared(&self.state.content_misses);
            let signature_wanted = drain(&self.state.signature_misses);
            if content_wanted.is_empty() && signature_wanted.is_empty() {
                return match round {
                    Some((seq, prefix)) => Ok(RootAnswer {
                        seq,
                        prefix,
                        covered: true,
                        entity: None,
                    }),
                    None => Err(SignedFetchError::Transport(
                        "the root could not be read and nothing was outstanding".into(),
                    )),
                };
            }
            self.pump_signatures(src, signature_wanted).await?;
            for (want, by) in content_wanted {
                let bytes = src
                    .get(self.pin.layout.content_url(&want), Freshness::Immutable)
                    .await
                    .map_err(|e| declared_fetch_error(want.to_hex(), by.to_hex(), e))?;
                // Verified before caching, for `resolve`'s reason.
                if let Err(e) = crate::http::verify_and_decode(&bytes, &want) {
                    return Err(SignedFetchError::Verify(format!(
                        "content {}: {e:?} — the origin served bytes that do not hash to the \
                         address its own signed root committed to",
                        want.to_hex()
                    )));
                }
                if let Ok(mut c) = self.state.content.lock() {
                    c.insert(want, bytes);
                }
            }
        }
        Err(SignedFetchError::Budget)
    }

    pub fn pin(&self) -> &PinnedPublisher {
        &self.pin
    }

    /// Note what the kernel's answer proves: any `Ok` came from a verified root,
    /// and a rollback is refused only against a floor a verified root set. The
    /// prefix is re-read from the proof (manifest and signature are cached by
    /// then, so it fetches nothing).
    fn note_root(&self, r: &Result<Option<Entity>, PublishedRootError>) {
        if matches!(r, Ok(_) | Err(PublishedRootError::SeqRollback { .. })) {
            let proved = self.client.borrow().fetch_verified_root();
            if let Ok(root) = proved {
                self.note_prefix(&root.data().prefix);
            }
        }
    }

    fn note_prefix(&self, prefix: &str) {
        *self.verified_prefix.borrow_mut() = Some(prefix.to_string());
    }

    /// **The prefix this publisher's signed root DECLARES** (§3.3a) — the thing
    /// [`Self::resolve`]'s keys are relative to.
    ///
    /// ## ⚠ Why a caller ever needs this, and it is a live cross-impl trap
    ///
    /// [`Self::resolve`] takes a key **relative to the declared prefix**, and
    /// several conventions pin their addresses as **absolute peer-relative
    /// paths**: `APP-CONVENTION-FEED` §4.2 pins `{peer}/app/feed/index` by hand.
    /// The two agree exactly while a publisher declares `/{its peer}/`, and
    /// **our own emitter always does**, so nothing in this repo could notice
    /// they are different questions. (The universal tree, `"/"`, does NOT
    /// agree: its keys are fully qualified. [`key_in_root`] maps all three of
    /// §3.3's shapes; `B-334` was a mapper that read `"/"` as *no prefix*.)
    ///
    /// Against a publisher who declared `app/feed/`, the committed key is
    /// `index` and a reader asking for the pinned `app/feed/index` misses every
    /// time. `entity-workbench-go` filed this as a reader's-mistakes entry and
    /// arch has taken it into `GUIDE-APPLICATION-DEVELOPMENT`; their framing is
    /// the part that transfers — *getting it wrong yields an empty feed with a
    /// valid signature over it, which is the most confident wrong answer
    /// available.* Measured here 2026-09-15 against their corridor fixture.
    ///
    /// ⭐ **It is the source's job, not the reader's.** A convention pins one
    /// address; what varies is the transport the bytes arrived over, and a live
    /// peer has no declared prefix at all. Putting the strip here keeps
    /// `domain::feed::feed_read` (the app) spelling §4.2's address the way §4.2 spells it.
    ///
    /// Costs one manifest fetch. Callers that resolve many keys should ask once
    /// and hold it for the walk — the prefix is a property of the root they are
    /// already pinned to, not of the key.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))] // native-only: feed_gather walks under the declared prefix
    pub async fn declared_prefix<S: BinSource + ?Sized>(
        &self,
        src: &S,
    ) -> Result<String, SignedFetchError> {
        self.refresh_manifest(src).await?;
        // The root carries its own detached signature, so reading it needs the
        // same async hop `resolve` makes — `fetch_root` is sync and reports the
        // miss rather than fetching it. One round is enough in practice (there
        // is exactly one signature to want); the bound is `resolve`'s, for the
        // same reason.
        for _ in 0..MAX_ROUNDS {
            let fetched = self.client.borrow().fetch_root();
            match fetched {
                Ok(root) => {
                    self.note_prefix(&root.prefix);
                    return Ok(root.prefix);
                }
                Err(e) if !matches!(e, PublishedRootError::Fetch(_)) => {
                    return Err(classify_root_error(e))
                }
                _ => {}
            }
            let wanted = drain(&self.state.signature_misses);
            if wanted.is_empty() {
                // A fetch error with nothing outstanding is the origin failing
                // to serve its own manifest, not a key that is absent.
                return Err(SignedFetchError::Transport(
                    "the root could not be read and nothing was outstanding".into(),
                ));
            }
            self.pump_signatures(src, wanted).await?;
        }
        Err(SignedFetchError::Transport(
            "the root did not settle".into(),
        ))
    }

    /// The signature half of the pump's async hop, shared by
    /// [`Self::declared_prefix`] and [`Self::resolve`] so there is one of it.
    async fn pump_signatures<S: BinSource + ?Sized>(
        &self,
        src: &S,
        wanted: Vec<Hash>,
    ) -> Result<(), SignedFetchError> {
        for target in wanted {
            let bytes = fetch_signature(src, &self.pin, &target).await?;
            if let Ok(mut c) = self.state.signatures.lock() {
                c.insert(target, bytes);
            }
        }
        Ok(())
    }

    /// Resolve `relative_key` from the signed tree.
    ///
    /// `relative_key` is peer-relative — `sites/{site}/pages/{slug}`, the same
    /// key space the projection's trie was built over.
    ///
    /// ⚠ **Relative to the publisher's DECLARED PREFIX**, which is the same
    /// thing only while that prefix is the universal tree. If your key came
    /// from a convention that pins an absolute address, put it through
    /// [`key_in_root`] first — see [`Self::declared_prefix`].
    pub async fn resolve<S: BinSource + ?Sized>(
        &self,
        src: &S,
        relative_key: &str,
    ) -> Result<Entity, SignedFetchError> {
        // The manifest needs no hash and is MUTABLE, so it is re-fetched
        // `no-store` on every resolve rather than cached with the content. That
        // refresh is also what makes the `seq` floor meaningful: a stale
        // manifest can never roll back, because we never look at it twice.
        self.refresh_manifest(src).await?;

        for _ in 0..MAX_ROUNDS {
            let resolved = self.client.borrow().resolve(relative_key);
            self.note_root(&resolved);
            match resolved {
                Ok(Some(entity)) => return Ok(entity),
                // A verification failure is TERMINAL. Only a fetch error
                // re-enters the pump; anything else is the origin failing to
                // prove itself, and retrying gives it unbounded attempts.
                Err(e) if !matches!(e, PublishedRootError::Fetch(_)) => {
                    return Err(classify_root_error(e))
                }
                // `Ok(None)` (a miss inside the walk, or a genuine absence) and
                // `Err(Fetch)` (a miss on the leaf, or a genuine transport
                // failure) are BOTH ambiguous. Only the miss log separates them.
                _ => {}
            }

            let content_wanted = drain_declared(&self.state.content_misses);
            let signature_wanted = drain(&self.state.signature_misses);
            if content_wanted.is_empty() && signature_wanted.is_empty() {
                // Nothing outstanding and no result ⇒ that was a real answer.
                return Err(SignedFetchError::Absent);
            }

            // ⟵ the async hop.
            self.pump_signatures(src, signature_wanted).await?;
            for (want, by) in content_wanted {
                // `want` came out of the miss log, which means a trie node the
                // signed root commits to NAMED this hash. So a 404 here is the
                // origin refusing its own committed closure — terminal — while
                // a 5xx or a dead socket is not. See
                // `SignedFetchError::IncompleteWalk`.
                let bytes = src
                    .get(self.pin.layout.content_url(&want), Freshness::Immutable)
                    .await
                    .map_err(|e| declared_fetch_error(want.to_hex(), by.to_hex(), e))?;
                // **Verify before caching, or a corrupted INTERIOR node reads
                // as "that name is not bound".**
                //
                // The leaf is safe without this: upstream hashes it and returns
                // `ContentHashMismatch`, which is terminal here. An interior
                // node is not. `VerifyingFetchStore::get` (core/peer) does
                // `verify_content(..).ok()?` — a mismatch becomes `None`, the
                // trie walk reads that as "no such branch", `resolve` returns
                // `Ok(None)`, and with the bad bytes sitting happily in our
                // cache there is no outstanding miss to re-drive the pump. The
                // walk therefore ends as `Absent` → `NameError::NotBound`:
                // *nobody has claimed that name*, said about an origin that
                // just served bytes matching no hash it committed to.
                //
                // Measured on the shipped chain by S3
                // (`a_single_flipped_byte_in_a_served_body_is_refused_as_a_
                // verification_failure`), which is why the check is here rather
                // than assumed.
                //
                // **Fixed upstream too** (`core/peer`): the store
                // latches the mismatch and `resolve` checks it before believing
                // a `None`, so every consumer of a signed root gets the honest
                // answer, not just us. This check stays as the nearer half —
                // it refuses the bytes at the moment we would cache them, and
                // names the hash the origin failed to produce.
                //
                // Fifth appearance of one seam: "absent" and "corrupt/withheld"
                // keep arriving as the same value.
                if let Err(e) = crate::http::verify_and_decode(&bytes, &want) {
                    return Err(SignedFetchError::Verify(format!(
                        "content {}: {e:?} — the origin served bytes that do not hash to the \
                         address its own signed root committed to",
                        want.to_hex()
                    )));
                }
                if let Ok(mut c) = self.state.content.lock() {
                    c.insert(want, bytes);
                }
            }
        }
        Err(SignedFetchError::Budget)
    }

    /// **Resolve a hash this publisher's own signed data REFERENCED** — the
    /// by-hash counterpart to [`Self::resolve`]'s by-key walk.
    ///
    /// `EXTENSION-REGISTRY` v1.21 D8 makes a binding's `transports` a list of
    /// bare `system/hash` naming `system/peer/transport/*` entities, and D8a
    /// makes serving them a **MUST** on the publishing registry. So a consumer
    /// needs a way to follow a reference *out of* a verified body, which the
    /// trie walk cannot express — the hash is in the binding, not in the trie.
    ///
    /// Three properties, and each of them is a rule this repo has already paid
    /// for at least once:
    ///
    /// 1. **Verify before believing.** The bytes must hash to the address we
    ///    asked for, or an origin can answer any reference with anything. Same
    ///    check, same reason, same place in the sequence as [`Self::resolve`]'s.
    /// 2. **A missing referent is `IncompleteWalk`, not `Transport`.** The
    ///    reference came out of a body the signed root commits to, so a 404 is
    ///    the origin refusing its own declared closure — terminal, because
    ///    retrying grants a withholding origin unbounded attempts. Arch's own
    ///    reason for making D8a a MUST is that *"a missing referent and a
    ///    withheld one are byte-identical at the consumer"*; `declared_fetch_error`
    ///    is the single place that decision lives, so this call site cannot
    ///    re-collapse it by reaching for `Transport` out of habit.
    /// 3. **It shares the session cache**, so a profile referenced by several
    ///    bindings is fetched once and the `seq` floor still governs the session
    ///    it was fetched under.
    ///
    /// It deliberately does **not** consult the trie: a reference is not a key,
    /// and pretending otherwise would make an unreferenced-but-published entity
    /// resolvable, which is a different (looser) claim than the one D8a makes.
    ///
    /// `declared_by` is the entity whose body named `hash`: R3's cut point when
    /// the origin withholds it (`B-340`).
    pub async fn content<S: BinSource + ?Sized>(
        &self,
        src: &S,
        hash: &Hash,
        declared_by: &Hash,
    ) -> Result<Entity, SignedFetchError> {
        if let Ok(c) = self.state.content.lock() {
            if let Some(bytes) = c.get(hash) {
                return crate::http::verify_and_decode(bytes, hash).map_err(|e| {
                    SignedFetchError::Verify(format!("cached content {}: {e:?}", hash.to_hex()))
                });
            }
        }
        let bytes = src
            .get(self.pin.layout.content_url(hash), Freshness::Immutable)
            .await
            .map_err(|e| declared_fetch_error(hash.to_hex(), declared_by.to_hex(), e))?;
        let entity = crate::http::verify_and_decode(&bytes, hash).map_err(|e| {
            SignedFetchError::Verify(format!(
                "referenced content {}: {e:?} — the origin served bytes that do not hash to \
                     the address its own published binding named",
                hash.to_hex()
            ))
        })?;
        if let Ok(mut c) = self.state.content.lock() {
            c.insert(*hash, bytes);
        }
        Ok(entity)
    }

    /// **Enumerate the keys the signed root commits to — and fail rather than
    /// return a short list.**
    ///
    /// The keys are *in* the nodes: `EXTENSION-TREE` §3.1's leaf is
    /// `[key, value_hash]`, so a HAMT walk from the verified `root_hash`
    /// recovers the whole reachable key set with no new mechanism and nothing
    /// host-served. Passing `prefix: "system/registry/binding/by-name/"` makes
    /// the trie's key set *be* the name set.
    ///
    /// **Why this is written here instead of calling upstream.**
    /// `entity_tree::trie::collect_all_bindings` (§3.5) is the obvious reach and
    /// is *silently short*: it skips a missing `Entry::Link` with a bare
    /// `if let Some(..)` and returns a `BTreeMap`, not a `Result`. Measured on a
    /// 24-name registry, withholding one interior node hid **1 name of 24** with
    /// no error and a root hash that still verified — so a browse surface built
    /// on it makes a shortened list indistinguishable from a small registry,
    /// while the hidden name stays resolvable for anyone who already knows it.
    /// Arch's D9 says a walk MUST NOT be shortened without failing; this is that
    /// walk.
    ///
    /// Three properties it holds, each of which is the difference between an
    /// enumeration and a rumour:
    ///
    /// 1. **A declared child that does not resolve is `IncompleteWalk`**, never
    ///    the end of a branch. A trie node *declares* its children, so absence is
    ///    structural and checkable — the same reasoning that closed the
    ///    publisher's F8, applied to the consumer.
    /// 2. **Every node is hash-verified before it is believed** (`verify_and_decode`
    ///    on the way into the cache, exactly as [`Self::resolve`] does), so a
    ///    tampered interior node is a verification failure and not a shorter
    ///    answer.
    /// 3. **A node that does not decode is a failure**, not an empty node. A
    ///    corrupted body that happens to hash correctly cannot occur, but a body
    ///    of the wrong *type* can, and treating it as childless is how a walk
    ///    silently shortens.
    ///
    /// This does **not** make the listing authoritative about what the publisher
    /// *knows* — only about what this root commits to. That is the honest bound,
    /// and it is strictly stronger than the host-served `.list` artifacts, which
    /// commit to nothing at all.
    ///
    /// **Bounded** — see [`Self::enumerate_bounded`], which this calls with
    /// [`DEFAULT_ENUMERATION_BUDGET`]. A registry is not obliged to be small, and
    /// walking one is O(the whole trie): every interior node is a fetch.
    #[cfg_attr(not(test), allow(dead_code))] // the default-budget form; only tests call it, product code passes a budget
    pub async fn enumerate<S: BinSource + ?Sized>(
        &self,
        src: &S,
        prefix: &str,
    ) -> Result<Vec<String>, SignedFetchError> {
        self.enumerate_bounded(src, prefix, DEFAULT_ENUMERATION_BUDGET)
            .await
            .map(|e| e.keys)
    }

    /// [`Self::enumerate`] with an explicit budget, reporting **whether it
    /// finished**.
    ///
    /// **A registry is allowed to be big, and a browser must not download one to
    /// find that out.** Walking a signed root costs a fetch per interior node, so
    /// enumeration is bounded on both axes a hostile *or merely large* origin can
    /// grow: nodes fetched and keys collected.
    ///
    /// **The bound reports itself, and that is the whole design.** A truncated
    /// list returned as a plain `Vec` is the same defect as the silently-short
    /// walk this function exists to prevent — the caller cannot tell "this
    /// registry has 40 names" from "this registry has 40,000 and I stopped".
    /// [`Enumeration::complete`] is `false` in the second case and a surface
    /// **must** say so rather than render a list that looks whole.
    ///
    /// Truncation is deliberately **not** an error: a partial listing is useful
    /// (it is a real prefix of a real key set, every key of it verified), where a
    /// failure would leave a large registry entirely unbrowsable. An error is
    /// reserved for the origin failing to produce what its root declares.
    ///
    /// The real answer for large registries is paged/prefix-scoped navigation —
    /// descend by trie position rather than collecting the whole key set. That is
    /// not built; this bound is what keeps its absence honest instead of slow.
    pub async fn enumerate_bounded<S: BinSource + ?Sized>(
        &self,
        src: &S,
        prefix: &str,
        budget: EnumerationBudget,
    ) -> Result<Enumeration, SignedFetchError> {
        // Same refresh-per-call contract as `resolve`: the manifest is the one
        // mutable artifact, and re-fetching it is what keeps the `seq` floor
        // meaningful.
        self.refresh_manifest(src).await?;

        for _ in 0..MAX_ROUNDS {
            // `fetch_root` verifies the signature and enforces the `seq` floor,
            // so enumeration inherits the rollback defence rather than opening a
            // second door around it.
            let fetched = self.client.borrow().fetch_root();
            let root = match fetched {
                Ok(r) => {
                    self.note_prefix(&r.prefix);
                    r
                }
                Err(PublishedRootError::Fetch(_)) => {
                    // The manifest or its signature is not cached yet — drive the
                    // pump and come back.
                    self.pump_once(src).await?;
                    continue;
                }
                Err(e) => return Err(classify_root_error(e)),
            };

            match self.walk_keys(root.root_hash, prefix, budget)? {
                WalkOutcome::Complete(e) => return Ok(e),
                WalkOutcome::NeedsFetch => self.pump_once(src).await?,
            }
        }
        Err(SignedFetchError::Budget)
    }

    /// One structural pass over the trie against whatever is cached.
    ///
    /// Returns [`WalkOutcome::NeedsFetch`] the moment a declared child is not in
    /// hand (its hash is already in the miss log, put there by `PumpFetcher`),
    /// and only reports `Complete` when **every** declared child was reached.
    fn walk_keys(
        &self,
        root: Hash,
        prefix: &str,
        budget: EnumerationBudget,
    ) -> Result<WalkOutcome, SignedFetchError> {
        let mut keys: Vec<String> = Vec::new();
        // Each node with the one that declared it (R3's `declared_by`, `B-340`):
        // the trie root's is the signed root, whose signature `fetch_root` asked.
        let signed_root = self
            .state
            .signed_root
            .lock()
            .ok()
            .and_then(|r| *r)
            .unwrap_or(root);
        let mut queue = vec![(root, signed_root)];
        let mut seen: BTreeSet<Hash> = BTreeSet::new();
        let mut needs_fetch = false;
        let mut truncated = false;
        // **Nodes actually DECODED this pass** — what `max_nodes` bounds, and
        // deliberately not `seen.len()`. See the miss arm below.
        let mut read = 0usize;
        // Nodes this pass asked the pump for. Bounded separately so one round
        // cannot queue the whole trie for fetching.
        let mut wanted = 0usize;

        while let Some((h, declared_by)) = queue.pop() {
            // **Stop before the fetch, not after.** Checking the bound after
            // draining the queue would still have walked the whole trie; the
            // point is to not download a large registry, so an over-budget walk
            // must stop *asking*. `truncated` then rides out on the result and
            // the surface says so — a shorter list that does not announce itself
            // is the defect this whole module is built against.
            if read >= budget.max_nodes || keys.len() >= budget.max_keys {
                truncated = true;
                break;
            }
            if !seen.insert(h) {
                continue;
            }
            let Some(bytes) = self
                .state
                .content
                .lock()
                .ok()
                .and_then(|c| c.get(&h).cloned())
            else {
                // ⭐ **A miss is a fetch that has NOT happened yet, not a node we
                // walked — and counting it against `max_nodes` is what broke the
                // publication probe.**
                //
                // `seen` resets every round while the cache only grows, so the
                // walk converges by re-descending and reading one more level
                // each pass. Charging the read budget for a miss meant a cold
                // round spent the entire budget on nodes it had not read: the
                // root decodes, its ~32 children all miss, `seen` hits the cap,
                // and `truncated` is set — which then **short-circuits
                // `needs_fetch` below**, so the walk reports itself DONE having
                // decoded exactly one node. Measured on a 46-node trie whose
                // every key was under the prefix: `max_nodes: 32` returned
                // `walked=32, keys=0`, while `max_nodes: 64` returned
                // `walked=4, keys=64`. The budget was not too small; it was
                // being spent on nodes nobody read.
                //
                // Bounding `wanted` separately is what keeps the fetch cost
                // honest: the queue holds the children of nodes we read, so an
                // unbounded miss log would be up to 32×`max_nodes` fetches to
                // read `max_nodes` nodes. Hitting this cap is **not** truncation
                // — it is *come back next round*, and `needs_fetch` carries that,
                // so the walk never reports `complete` over a subtree it silently
                // declined to ask about.
                if wanted < budget.max_nodes {
                    wanted += 1;
                    // Record the miss the same way the client's fetcher would, so
                    // the pump has something to fetch on the next round.
                    if let Ok(mut m) = self.state.content_misses.lock() {
                        m.insert(h, declared_by);
                    }
                    needs_fetch = true;
                }
                continue;
            };
            read += 1;
            // Already hash-verified on the way into the cache; decoding here is
            // about STRUCTURE.
            let entity = crate::http::verify_and_decode(&bytes, &h)
                .map_err(|e| SignedFetchError::Verify(format!("node {}: {e:?}", h.to_hex())))?;
            if entity.entity_type != entity_tree::trie::TYPE_TREE_SNAPSHOT_NODE {
                // A leaf VALUE, not a node. Reached only when a bucket's value
                // hash was enqueued, which this walk does not do — so this is a
                // malformed tree rather than a normal terminus.
                return Err(SignedFetchError::Verify(format!(
                    "node {} is {}, not a trie node — this tree does not have the shape its \
                     root claims",
                    h.to_hex(),
                    entity.entity_type
                )));
            }
            let Some(node) = entity_tree::trie::SnapshotNodeData::from_cbor(&entity.data) else {
                // **Not "an empty node".** Treating an undecodable node as
                // childless is precisely how a walk shortens without failing.
                return Err(SignedFetchError::Verify(format!(
                    "trie node {} does not decode — a walk that treated this as childless would \
                     silently drop every key beneath it",
                    h.to_hex()
                )));
            };
            for entry in &node.data {
                match entry {
                    entity_tree::trie::Entry::Bucket(b) => {
                        for (k, _value_hash) in b {
                            // **The key bound applies INSIDE a bucket too.** Checked
                            // only between nodes, it does not bind at all on a trie
                            // whose keys live in one fat bucket — every key lands in
                            // a single visit and the walk reports `complete`. That
                            // is what the first version did, and the gate caught it:
                            // a bound that a common shape slips past is worse than
                            // none, because it reads as enforced.
                            if keys.len() >= budget.max_keys {
                                truncated = true;
                                break;
                            }
                            if k.starts_with(prefix) {
                                keys.push(k.clone());
                            }
                        }
                    }
                    // A link is a DECLARED child. If it is not fetchable the walk
                    // is incomplete — that is `IncompleteWalk`, raised by the pump
                    // when the fetch 404s, never a shorter list here.
                    entity_tree::trie::Entry::Link(sub) => queue.push((*sub, h)),
                }
            }
        }

        // A truncated walk is DONE, not waiting: outstanding misses below the
        // cutoff are ours to abandon, not the origin's to answer. Returning
        // `NeedsFetch` here would fetch exactly what the bound exists to avoid.
        if needs_fetch && !truncated {
            return Ok(WalkOutcome::NeedsFetch);
        }
        keys.sort();
        keys.dedup();
        Ok(WalkOutcome::Complete(Enumeration {
            keys,
            complete: !truncated,
            // **Nodes read, not nodes touched.** A surface renders this as how
            // much of the tree we saw; a miss is a node we did not see.
            nodes_walked: read,
        }))
    }

    /// Drain the miss logs and fetch what they name.
    ///
    /// Shared by `enumerate`'s two pump sites. A content miss came out of a
    /// structure the signed root commits to, so a 404 is the origin refusing its
    /// own committed closure — [`declared_fetch_error`] is what keeps that
    /// terminal while a 5xx stays retryable.
    async fn pump_once<S: BinSource + ?Sized>(&self, src: &S) -> Result<(), SignedFetchError> {
        for target in drain(&self.state.signature_misses) {
            let bytes = fetch_signature(src, &self.pin, &target).await?;
            if let Ok(mut c) = self.state.signatures.lock() {
                c.insert(target, bytes);
            }
        }
        for (want, by) in drain_declared(&self.state.content_misses) {
            let bytes = src
                .get(self.pin.layout.content_url(&want), Freshness::Immutable)
                .await
                .map_err(|e| declared_fetch_error(want.to_hex(), by.to_hex(), e))?;
            if let Err(e) = crate::http::verify_and_decode(&bytes, &want) {
                return Err(SignedFetchError::Verify(format!(
                    "content {}: {e:?} — the origin served bytes that do not hash to the address \
                     its own signed root committed to",
                    want.to_hex()
                )));
            }
            if let Ok(mut c) = self.state.content.lock() {
                c.insert(want, bytes);
            }
        }
        Ok(())
    }
}

/// Whether a structural pass finished or is waiting on bytes.
enum WalkOutcome {
    Complete(Enumeration),
    NeedsFetch,
}

/// How much of a signed root an enumeration may walk.
///
/// Both axes matter and they bound different things: `max_nodes` bounds the
/// **fetches** (one per interior node — the cost a large registry imposes on a
/// browser), `max_keys` bounds the **result** (the cost it imposes on a surface
/// that is about to render it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnumerationBudget {
    pub max_nodes: usize,
    pub max_keys: usize,
}

/// Enough for the registries we publish today, small enough that pointing the
/// browser at a large one is slow-and-honest rather than a download.
///
/// Deliberately not tuned to a measurement: there is no defensible constant, and
/// the number is a stopgap for paged navigation rather than a claim about how
/// big a registry should be. Raise it when a surface has a reason, and prefer
/// giving that surface its own budget over moving everyone's.
pub const DEFAULT_ENUMERATION_BUDGET: EnumerationBudget = EnumerationBudget {
    max_nodes: 256,
    max_keys: 2048,
};

/// The result of a bounded enumeration.
///
/// **Read `complete` before you render `keys`.** A partial list is a real prefix
/// of a real key set — every key in it was recovered from the signed root and
/// nothing host-served — but it is *not* the answer to "what does this registry
/// carry", and presenting it as one rebuilds the exact confusion this module
/// exists to prevent: a short list that cannot be told from a small registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enumeration {
    /// Keys under the requested prefix, sorted and deduped.
    pub keys: Vec<String>,
    /// `true` when the walk visited every node the root declares. `false` means
    /// the budget stopped it and there are more keys than these.
    pub complete: bool,
    /// Interior nodes visited — the fetch cost, and the useful thing to show an
    /// operator wondering why a big registry is slow.
    pub nodes_walked: usize,
}

/// One-shot convenience. **Prefer [`SignedSession`]** for anything that fetches
/// more than once from the same publisher — see its docs for what a per-call
/// client throws away.
#[cfg_attr(not(test), allow(dead_code))] // one-shot convenience; only tests call it today
pub async fn resolve_signed<S: BinSource + ?Sized>(
    src: &S,
    pin: &PinnedPublisher,
    relative_key: &str,
) -> Result<Entity, SignedFetchError> {
    SignedSession::new(pin.clone())
        .resolve(src, relative_key)
        .await
}

/// The signature is a **two-hop** in our layout: a `system/hash` pointer names
/// the signature entity's blob. Both hops happen here so the sync fetcher sees
/// one cached answer.
async fn fetch_signature<S: BinSource + ?Sized>(
    src: &S,
    pin: &PinnedPublisher,
    target: &Hash,
) -> Result<Vec<u8>, SignedFetchError> {
    let ptr = src
        .get(pin.signature_pointer_url(target), Freshness::Immutable)
        .await
        .map_err(|e| {
            declared_fetch_error(
                format!("the signature pointer over {}", target.to_hex()),
                target.to_hex(),
                e,
            )
        })?;
    // A malformed pointer is the ORIGIN's failure to serve a chain, not a
    // transport hiccup — retrying it would spin.
    let hash = crack_pointer(&ptr)
        .map_err(|e| SignedFetchError::Verify(format!("signature pointer: {e}")))?;
    src.get(pin.layout.content_url(&hash), Freshness::Immutable)
        .await
        .map_err(|e| declared_fetch_error(hash.to_hex(), target.to_hex(), e))
}

/// Classify a fetch failure for an entity the signed root **declares**.
///
/// The one place the terminal/retryable split is decided, so a new call site
/// cannot re-collapse it by reaching for `Transport` out of habit. Only reach
/// for this where the hash or path came from inside the committed chain — for
/// anything the root has not named yet (the manifest), a failure is plain
/// transport.
fn declared_fetch_error(missing: String, declared_by: String, e: PollError) -> SignedFetchError {
    match e {
        PollError::NotFound(_) => SignedFetchError::IncompleteWalk(Withheld {
            missing,
            declared_by,
            detail: e.to_string(),
        }),
        _ => SignedFetchError::Transport(format!("{missing}: {e}")),
    }
}

fn drain_declared(map: &Arc<Mutex<BTreeMap<Hash, Hash>>>) -> Vec<(Hash, Hash)> {
    match map.lock() {
        Ok(mut m) => std::mem::take(&mut *m).into_iter().collect(),
        Err(_) => Vec::new(),
    }
}

fn drain(set: &Arc<Mutex<BTreeSet<Hash>>>) -> Vec<Hash> {
    match set.lock() {
        Ok(mut s) => {
            let took: Vec<Hash> = s.iter().copied().collect();
            s.clear();
            took
        }
        Err(_) => Vec::new(),
    }
}

/// A manifest fetch that failed: a 404/410 is the origin's answer that it carries no root for this
/// publisher ([`SignedFetchError::NoRoot`]); anything else is the transport's.
fn manifest_error(e: PollError) -> SignedFetchError {
    match e {
        PollError::NotFound(_) => SignedFetchError::NoRoot(format!("manifest: {e}")),
        e => SignedFetchError::Transport(format!("manifest: {e}")),
    }
}
