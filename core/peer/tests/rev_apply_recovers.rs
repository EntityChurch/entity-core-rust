//! ⛔ `REV-APPLY-RECOVERS` and `H11-AUTH-1…4` (KEPT §3e.3 H-11 item 3; §3f.3,
//! §3j, §3l, §3n.1, §3o.2): **an apply that does not finish is completed
//! under the capability it ran under before the prefix is served, and never
//! captured as a version; only a record the apply itself wrote completes
//! anything.**
//!
//! Driven through `PeerBuilder` over one content store and one index, so a
//! "restart" is a second `Peer` over the same Arcs (its retentions, locks and
//! transcribing set new, as after a process exit). The stop is a
//! [`StallsLookup`] gate at one binding's read, and the apply's future is
//! dropped there: the record is bound, half the bindings landed, head is
//! `from`. No production seam (go's `applyStopHook` is not copied).
#![cfg(all(not(target_arch = "wasm32"), feature = "revision"))]
// The copy's state is set with the raw index, which runs no hook.
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;
use std::time::Duration;

use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_handler::ExecuteOptions;
use entity_hash::Hash;
use entity_peer::{Peer, PeerBuilder};
use entity_store::testing::StallsLookup;
use entity_store::{ContentStore as _, LocationIndex, MemoryContentStore};

const N: usize = 40;
const SEED: [u8; 32] = [0x5b; 32];

/// One store, one index: what survives a restart.
struct Disk {
    cs: Arc<MemoryContentStore>,
    li: Arc<StallsLookup>,
}

impl Disk {
    fn new() -> Self {
        Self {
            cs: Arc::new(MemoryContentStore::new()),
            li: Arc::new(StallsLookup::new()),
        }
    }
    async fn boot(&self) -> Copy {
        Copy {
            peer: PeerBuilder::new()
                .keypair(Keypair::from_seed(SEED))
                .content_store(self.cs.clone())
                .location_index(self.li.clone())
                .build()
                .unwrap(),
            li: self.li.clone(),
        }
    }
}

fn map(ty: &str, fields: Vec<(&str, entity_ecf::Value)>) -> Entity {
    let fields: Vec<_> = fields
        .into_iter()
        .map(|(k, v)| (entity_ecf::text(k), v))
        .collect();
    Entity::new(ty, entity_ecf::to_ecf(&entity_ecf::Value::Map(fields))).unwrap()
}

fn doc(body: &str) -> Entity {
    Entity::new("app/h11/doc", entity_ecf::to_ecf(&entity_ecf::text(body))).unwrap()
}

fn field(v: &ciborium::Value, k: &str) -> Option<ciborium::Value> {
    v.as_map()?
        .iter()
        .find(|(key, _)| key.as_text() == Some(k))
        .map(|(_, v)| v.clone())
}

async fn until(what: &str, ready: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never reached: {what}"));
}

struct Copy {
    peer: Peer,
    li: Arc<StallsLookup>,
}

impl Copy {
    fn pid(&self) -> String {
        self.peer.peer_id().to_string()
    }
    fn p(&self, rel: &str) -> String {
        format!("/{}/data/{rel}", self.pid())
    }
    fn ph(&self) -> String {
        entity_revision::prefix_hash(&entity_revision::resolve_prefix("data/", &self.pid()))
    }
    fn head_path(&self) -> String {
        format!("/{}/system/revision/{}/head", self.pid(), self.ph())
    }
    fn applying_path(&self) -> String {
        format!("/{}/system/revision/{}/applying", self.pid(), self.ph())
    }
    fn get(&self, path: &str) -> Option<Hash> {
        self.li.get(path)
    }
    fn raw_bind(&self, path: &str, e: &Entity) -> Hash {
        let h = self.peer.shared().content_store.put(e.clone()).unwrap();
        self.li.set(path, h);
        h
    }
    async fn op(&self, operation: &str, params: Entity) -> ciborium::Value {
        let r = self
            .peer
            .execute_with_options(
                "system/revision",
                operation,
                params,
                ExecuteOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            r.status,
            200,
            "{operation}: {:?}",
            entity_handler::decode_error_entity(&r.result)
        );
        ciborium::from_reader(r.result.data.as_slice()).unwrap()
    }
    async fn auto_version_on(&self) {
        self.op(
            "config",
            map(
                "system/revision/config-params",
                vec![
                    ("action", entity_ecf::text("set")),
                    ("name", entity_ecf::text("h11")),
                    (
                        "config",
                        entity_ecf::Value::Map(vec![
                            (entity_ecf::text("auto_version"), entity_ecf::bool_val(true)),
                            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
                        ]),
                    ),
                ],
            ),
        )
        .await;
    }
    async fn commit(&self) -> Hash {
        let v = self
            .op(
                "commit",
                map(
                    "system/revision/commit-params",
                    vec![("prefix", entity_ecf::text("data/"))],
                ),
            )
            .await;
        Hash::from_bytes(field(&v, "version").unwrap().as_bytes().unwrap()).unwrap()
    }
    fn merge_params(&self, remote: Hash) -> Entity {
        map(
            "system/revision/merge-params",
            vec![
                ("prefix", entity_ecf::text("data/")),
                (
                    "remote_version",
                    entity_ecf::Value::Bytes(remote.to_bytes()),
                ),
            ],
        )
    }
    async fn status(&self) -> ciborium::Value {
        self.op(
            "status",
            map(
                "system/revision/status-params",
                vec![("prefix", entity_ecf::text("data/"))],
            ),
        )
        .await
    }

    /// `from` = head now; `target` = a version binding `f00…f39` on top of
    /// it, built without auto-version firing and then taken back out of
    /// the live tree: a fast-forward of N paths, ready to apply.
    async fn stage(&self) -> (Option<Hash>, Hash) {
        let from = self.get(&self.head_path());
        for i in 0..N {
            self.raw_bind(&self.p(&format!("f{i:02}")), &doc(&format!("v{i}")));
        }
        let target = self.commit().await;
        for i in 0..N {
            self.li.remove(&self.p(&format!("f{i:02}")));
        }
        match from {
            Some(h) => self.li.set(&self.head_path(), h),
            None => {
                self.li.remove(&self.head_path());
            }
        }
        (from, target)
    }

    /// The peer-root merge of `target`, STOPPED at its half-way binding:
    /// the future is dropped where it waits.
    async fn merge_stopped_half_way(&self, target: Hash) {
        self.stopped_half_way("system/revision", "merge", target)
            .await
    }

    /// `pattern:operation` (a merge, or a handler that dispatches one) of
    /// `target`, stopped at its half-way binding.
    async fn stopped_half_way(&self, pattern: &str, operation: &str, target: Hash) {
        let half = self.p(&format!("f{:02}", N / 2));
        self.li.arm(half.clone());
        // Boxed, so the drop below really ends the apply's future there.
        let mut merge = Box::pin(self.peer.execute_with_options(
            pattern,
            operation,
            self.merge_params(target),
            ExecuteOptions::default(),
        ));
        tokio::select! {
            r = &mut merge => panic!(
                "the merge finished: {:?}",
                r.map(|r| (r.status, entity_handler::decode_error_entity(&r.result)))
            ),
            _ = until("the half-way binding", || self.li.reached(&half) >= 1) => {}
        }
        drop(merge);
        self.li.release(&half);
        assert!(
            self.get(&self.p("f00")).is_some(),
            "stopped INSIDE the apply"
        );
        assert!(self.get(&self.p("f39")).is_none(), "stopped before its end");
        assert!(
            self.get(&self.applying_path()).is_some(),
            "the record is bound"
        );
    }

    fn landed(&self) -> usize {
        (0..N)
            .filter(|i| self.get(&self.p(&format!("f{i:02}"))).is_some())
            .count()
    }
}

/// `REV-APPLY-RECOVERS` + `H11-AUTH-4` (a peer-root apply): stopped half
/// way, then a restart — before the new peer answers anything, the apply is
/// complete and head is the version applied.
///
/// Mutation: the boot completion removed → RED (head is `from`, 20 landed).
#[tokio::test]
async fn a_peer_root_apply_stopped_half_way_completes_at_restart() {
    let disk = Disk::new();
    let c = disk.boot().await;
    c.auto_version_on().await;
    let (_from, target) = c.stage().await;
    c.merge_stopped_half_way(target).await;
    drop(c);

    let c = disk.boot().await;
    assert_eq!(
        c.get(&c.head_path()),
        Some(target),
        "head is the version applied"
    );
    assert_eq!(c.landed(), N, "every binding landed");
    assert_eq!(c.get(&c.applying_path()), None, "the record is gone");
}

/// `REV-APPLY-RECOVERS` on a running peer: the next revision operation on
/// the prefix completes the apply first; a live write before it versions
/// nothing (the half-applied tree is never captured).
///
/// Mutation: the engine's pending-record skip removed → RED (head moved to
/// a version of the half-applied tree, and the completion's head CAS loses).
#[tokio::test]
async fn a_stopped_apply_completes_at_the_next_operation_and_nothing_versions_it_first() {
    let disk = Disk::new();
    let c = disk.boot().await;
    c.auto_version_on().await;
    let (from, target) = c.stage().await;
    c.merge_stopped_half_way(target).await;

    // A live write under the prefix, through the pipeline (hooks run).
    let shared = c.peer.shared();
    let h = shared.content_store.put(doc("live")).unwrap();
    let _ = shared
        .pipeline
        .set_async(&c.p("live"), h, Default::default())
        .await;
    assert_eq!(
        c.get(&c.head_path()),
        from,
        "a write while the apply is pending versioned the half-applied tree (H-11 item 3)"
    );

    c.status().await;
    assert_eq!(c.get(&c.head_path()), Some(target));
    assert_eq!(c.landed(), N);
    assert_eq!(c.get(&c.applying_path()), None);
    assert!(c.get(&c.p("live")).is_some(), "the live write is kept");
}

/// `H11-AUTH-4`'s control: the peer revokes the root it armed for its apply
/// before the restart — the completion binds nothing more, what landed
/// stays, head stays at `from`, and the record is gone (§3j.2).
#[tokio::test]
async fn a_peer_root_apply_whose_armed_root_is_revoked_completes_nothing() {
    let disk = Disk::new();
    let c = disk.boot().await;
    c.auto_version_on().await;
    let (from, target) = c.stage().await;
    c.merge_stopped_half_way(target).await;
    let record = c
        .peer
        .shared()
        .content_store
        .load(&c.get(&c.applying_path()).unwrap())
        .await
        .unwrap()
        .unwrap();
    let rec: ciborium::Value = ciborium::from_reader(record.data.as_slice()).unwrap();
    let armed = Hash::from_bytes(
        field(&rec, "capability")
            .expect("armed")
            .as_bytes()
            .unwrap(),
    )
    .unwrap();
    entity_handler::write_revocation_marker_async(
        &c.pid(),
        &armed,
        1,
        c.peer.shared().content_store.as_ref(),
        c.peer.shared().pipeline.as_ref(),
    )
    .await
    .unwrap();
    let landed = c.landed();
    drop(c);

    let c = disk.boot().await;
    assert_eq!(c.get(&c.head_path()), from, "head stays at from");
    assert_eq!(c.landed(), landed, "nothing more bound; what landed stays");
    assert_eq!(c.get(&c.applying_path()), None, "the record is removed");
}

/// `H11-AUTH-1` / `H11-AUTH-3`: a record a `put`-holder bound — unsigned,
/// naming the capability this peer armed for a real stopped apply and a
/// version of its own choosing that binds `y` — completes nothing: `y` is
/// not bound, the record is removed.
///
/// Mutation: the signature check removed → RED (`y` bound).
#[tokio::test]
async fn a_record_this_peer_did_not_sign_completes_nothing() {
    let disk = Disk::new();
    let c = disk.boot().await;
    c.auto_version_on().await;
    let (from, target) = c.stage().await;
    c.merge_stopped_half_way(target).await;
    let genuine = c
        .peer
        .shared()
        .content_store
        .load(&c.get(&c.applying_path()).unwrap())
        .await
        .unwrap()
        .unwrap();
    let rec: ciborium::Value = ciborium::from_reader(genuine.data.as_slice()).unwrap();

    // M's version: from plus `y`.
    let y = c.p("y");
    c.raw_bind(&y, &doc("planted"));
    let planted = c.commit().await;
    c.li.remove(&y);
    match from {
        Some(h) => c.li.set(&c.head_path(), h),
        None => {
            c.li.remove(&c.head_path());
        }
    }
    let mut fields: Vec<(&str, entity_ecf::Value)> = vec![
        ("prefix", field(&rec, "prefix").unwrap()),
        ("version", entity_ecf::Value::Bytes(planted.to_bytes())),
        ("capability", field(&rec, "capability").unwrap()),
    ];
    if let Some(f) = field(&rec, "from") {
        fields.push(("from", f));
    }
    let forged = map("system/revision/applying", fields);
    c.raw_bind(&c.applying_path(), &forged);
    drop(c);

    let c = disk.boot().await;
    assert_eq!(
        c.get(&y),
        None,
        "a version named by a record this peer did not write was bound"
    );
    assert_eq!(c.get(&c.applying_path()), None, "the record is removed");
    assert_eq!(c.get(&c.head_path()), from, "head stays");
}

/// ⛔ `REV-APPLY-FORGED-NO-SUPPRESS` (KEPT §3r.3, R-11g-3): a well-formed
/// `applying` record for this very prefix, bound by a `put` and not signed by
/// this peer, arms nothing (§3l) — so it suppresses nothing: a live write
/// under the prefix is versioned as any live write is. Control: the armed
/// record of a real stopped apply suppresses
/// (`a_stopped_apply_completes_at_the_next_operation_and_nothing_versions_it_first`).
///
/// Mutation: the engine reading any bound record as pending → RED (head
/// stays: a planted record stopped the prefix's versioning).
#[tokio::test]
async fn a_record_this_peer_did_not_sign_stops_no_version() {
    let disk = Disk::new();
    let c = disk.boot().await;
    c.auto_version_on().await;
    c.raw_bind(&c.p("a"), &doc("a"));
    let before = c.commit().await;
    let prefix = entity_revision::resolve_prefix("data/", &c.pid());
    let forged = map(
        "system/revision/applying",
        vec![
            ("prefix", entity_ecf::text(&prefix)),
            ("version", entity_ecf::Value::Bytes(before.to_bytes())),
            ("from", entity_ecf::Value::Bytes(before.to_bytes())),
        ],
    );
    c.raw_bind(&c.applying_path(), &forged);

    let shared = c.peer.shared();
    let h = shared.content_store.put(doc("live")).unwrap();
    let _ = shared
        .pipeline
        .set_async(&c.p("live"), h, Default::default())
        .await;
    let after = c.get(&c.head_path());
    assert_ne!(
        after,
        Some(before),
        "a record this peer did not sign stopped the prefix's versioning (§3r.3)"
    );
    assert!(after.is_some(), "a version was taken");
}

/// A genuine record replayed: bound again after its apply finished and head
/// moved on — removed, nothing bound.
#[tokio::test]
async fn a_finished_apply_s_record_replayed_binds_nothing() {
    let disk = Disk::new();
    let c = disk.boot().await;
    c.auto_version_on().await;
    let (_from, target) = c.stage().await;
    c.merge_stopped_half_way(target).await;
    let old = c.get(&c.applying_path()).unwrap();
    c.status().await; // completes it
    assert_eq!(c.get(&c.head_path()), Some(target));
    // Head moves on; a path is removed by a later version.
    c.li.remove(&c.p("f00"));
    let later = c.commit().await;
    assert_ne!(later, target);
    c.li.set(&c.applying_path(), old);
    c.status().await;
    assert_eq!(c.get(&c.p("f00")), None, "the replay re-bound a path");
    assert_eq!(c.get(&c.head_path()), Some(later), "head stays");
    assert_eq!(
        c.get(&c.applying_path()),
        None,
        "the replayed record is removed"
    );
}

/// `REV-APPLY-FOREIGN-HEAD` (`EXTENSION-REVISION` 3.18 §11.2a): an apply
/// stopped half way, then head moved by another act — the record is
/// removed, nothing more is bound, head is unchanged, and the next operation
/// succeeds.
///
/// Mutation: `complete_pending`'s `head != rec.from` withdraw removed → RED
/// (the rest binds, then the completion's head CAS loses).
#[tokio::test]
async fn an_apply_stopped_half_way_under_a_head_another_act_moved_binds_nothing_more() {
    let disk = Disk::new();
    let c = disk.boot().await;
    c.auto_version_on().await;
    let (from, target) = c.stage().await;
    c.merge_stopped_half_way(target).await;
    let landed = c.landed();
    assert!(landed > 0 && landed < N, "control: stopped half way");

    // Another act: head moves to a held version that is neither `from` nor
    // the version applied (a descendant of it, over the same root).
    let entry = c
        .peer
        .shared()
        .content_store
        .load(&target)
        .await
        .unwrap()
        .unwrap();
    let root = field(
        &ciborium::from_reader(entry.data.as_slice()).unwrap(),
        "root",
    )
    .unwrap();
    let other = c.raw_bind(
        &c.head_path(),
        &map(
            "system/revision/entry",
            vec![
                ("root", root),
                (
                    "parents",
                    entity_ecf::Value::Array(vec![entity_ecf::Value::Bytes(target.to_bytes())]),
                ),
            ],
        ),
    );
    assert_ne!(Some(other), from);
    assert_ne!(other, target);

    c.status().await;
    assert_eq!(c.landed(), landed, "nothing more is bound");
    assert_eq!(c.get(&c.head_path()), Some(other), "head unchanged");
    assert_eq!(c.get(&c.applying_path()), None, "the record is removed");
    c.commit().await; // the next operation succeeds (`op` asserts `200`)
}

/// ⛔ **An ended record is DISARMED, so its replay completes nothing even
/// where the head check would let it** (binding-admission §20.1's replay;
/// G-10g-3 step 6): the record's apply finished, head is moved back to
/// `from` by a raw write (here: unbound, as before the first version), and
/// the record's bytes are bound again. Head is
/// `from`, so only the proof stands between the replay and a re-application
/// of `version` over the tree: it is withdrawn, and head stays. Without the
/// disarm the old signature re-armed it.
#[tokio::test]
async fn a_finished_apply_s_record_replayed_at_its_from_binds_nothing() {
    let disk = Disk::new();
    let c = disk.boot().await;
    c.auto_version_on().await;
    let (from, target) = c.stage().await;
    c.merge_stopped_half_way(target).await;
    let old = c.get(&c.applying_path()).unwrap();
    c.status().await; // completes it
    assert_eq!(c.get(&c.head_path()), Some(target), "control: completed");
    assert_eq!(c.get(&c.applying_path()), None, "control: ended");

    match from {
        Some(h) => c.li.set(&c.head_path(), h),
        None => {
            c.li.remove(&c.head_path());
        }
    }
    c.li.set(&c.applying_path(), old);
    c.status().await;
    assert_eq!(
        c.get(&c.head_path()),
        from,
        "the replayed record re-applied its version"
    );
    assert_eq!(
        c.get(&c.applying_path()),
        None,
        "the replayed record is removed"
    );
}

// ---------------------------------------------------------------------------
// H11-AUTH-2: an apply under a PRINCIPAL's capability
// ---------------------------------------------------------------------------

const APPLIER: &str = "app/h11/applier";

/// A handler that runs `system/revision:merge` for a principal: a
/// sub-dispatch presenting the principal's capability (row 1), as a
/// principal's request reaches REVISION in process. The capability is read
/// from the store at the hash the test leaves at `PRINCIPAL_AT`.
struct Applier {
    cs: Arc<MemoryContentStore>,
    li: Arc<StallsLookup>,
}

const PRINCIPAL_AT: &str = "/test/h11/principal";

#[async_trait::async_trait]
impl entity_handler::Handler for Applier {
    async fn handle(
        &self,
        ctx: &entity_handler::HandlerContext,
    ) -> Result<entity_handler::HandlerResult, entity_handler::HandlerError> {
        use entity_handler::Dispatcher as _;
        let h = self.li.get(PRINCIPAL_AT).expect("the principal is staged");
        let cap = self.cs.load(&h).await.unwrap().expect("held");
        let params = Entity::new("system/revision/merge-params", ctx.params.data.clone()).unwrap();
        entity_handler::HandlerContextDispatcher::new(ctx)
            .expect("a dispatcher")
            .execute(
                "system/revision",
                "merge",
                params,
                ExecuteOptions {
                    capability: Some(cap),
                    ..Default::default()
                },
            )
            .await
    }
    fn pattern(&self) -> &str {
        APPLIER
    }
    fn name(&self) -> &str {
        "applier"
    }
    fn operations(&self) -> &[&str] {
        &["apply"]
    }
    fn internal_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        Some(vec![entity_capability::GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(vec!["system/revision".into()]),
            resources: entity_capability::PathScope::new(vec!["/*/*".into()]),
            operations: entity_capability::IdScope::new(vec!["merge".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }])
    }
}

impl Disk {
    async fn boot_with_applier(&self) -> Copy {
        Copy {
            peer: PeerBuilder::new()
                .keypair(Keypair::from_seed(SEED))
                .content_store(self.cs.clone())
                .location_index(self.li.clone())
                .handler(Arc::new(Applier {
                    cs: self.cs.clone(),
                    li: self.li.clone(),
                }))
                .build()
                .unwrap(),
            li: self.li.clone(),
        }
    }
}

impl Copy {
    /// `target` under a branch: a principal may name only a version it can
    /// read (-L), and a version no reference reaches is not one.
    fn offer(&self, target: Hash) {
        self.li.set(
            &format!(
                "/{}/system/revision/{}/branches/incoming",
                self.pid(),
                self.ph()
            ),
            target,
        );
    }

    /// A principal's capability, as this peer would issue one to a person:
    /// `merge` and the tree's `get`/`put` under `data/`, signed, its issuance
    /// recorded, its signature at the pointer. Staged for [`Applier`].
    async fn stage_principal(&self) -> Hash {
        let kp = Keypair::from_seed(SEED);
        let identity = kp.peer_entity().unwrap().content_hash;
        let shared = self.peer.shared();
        let data = format!("/{}/data/*", self.pid());
        let grant =
            |handler: &str, ops: &[&str], resources: Vec<String>| entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec![handler.into()]),
                resources: entity_capability::PathScope::new(resources),
                operations: entity_capability::IdScope::new(
                    ops.iter().map(|o| o.to_string()).collect(),
                ),
                peers: None,
                constraints: None,
                allowances: None,
            };
        let cap = entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![
                grant("system/revision", &["merge"], vec!["/*/*".into()]),
                // -L: the version a merge names must be readable to it.
                grant("system/tree", &["get"], vec!["/*/*".into()]),
                grant("system/tree", &["put"], vec![data]),
            ],
            granter: entity_capability::Granter::Single(identity),
            grantee: identity,
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: Some(entity_capability::Nonce::fresh()),
        }
        .to_entity()
        .unwrap();
        shared.content_store.put(cap.clone()).unwrap();
        entity_handler::record_issuance_async(
            &self.pid(),
            &cap,
            shared.content_store.as_ref(),
            shared.pipeline.as_ref(),
        )
        .await
        .unwrap();
        let sig = entity_types::SignatureData {
            target: cap.content_hash,
            signer: identity,
            signature: kp.sign(&cap.content_hash.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();
        let sh = shared.content_store.put(sig).unwrap();
        self.li.set(
            &entity_hash::invariant_signature_path(&self.pid(), &cap.content_hash),
            sh,
        );
        self.li.set(PRINCIPAL_AT, cap.content_hash);
        cap.content_hash
    }
}

/// `H11-AUTH-2`'s control: a principal's apply stopped half way completes
/// at restart under the principal's capability (§3j.2) — and the record
/// names THAT capability, not one the peer armed.
#[tokio::test]
async fn a_principals_apply_stopped_half_way_completes_under_its_capability() {
    let disk = Disk::new();
    let c = disk.boot_with_applier().await;
    c.auto_version_on().await;
    let principal = c.stage_principal().await;
    let (_from, target) = c.stage().await;
    c.offer(target);
    c.stopped_half_way(APPLIER, "apply", target).await;
    let record = {
        disk.cs
            .load(&c.get(&c.applying_path()).unwrap())
            .await
            .unwrap()
            .unwrap()
    };
    let rec: ciborium::Value = ciborium::from_reader(record.data.as_slice()).unwrap();
    assert_eq!(
        field(&rec, "capability").and_then(|v| v.as_bytes().cloned()),
        Some(principal.to_bytes().to_vec()),
        "the record names the principal's capability (§3j.2)"
    );
    drop(c);

    let c = disk.boot_with_applier().await;
    assert_eq!(c.get(&c.head_path()), Some(target));
    assert_eq!(c.landed(), N);
    assert_eq!(c.get(&c.applying_path()), None);
}

/// `H11-AUTH-2`: the principal's capability is revoked after the stop —
/// the remaining bindings are not written, the landed ones stay, head is
/// `from`, the record is gone.
#[tokio::test]
async fn a_principals_apply_whose_capability_is_revoked_completes_nothing() {
    let disk = Disk::new();
    let c = disk.boot_with_applier().await;
    c.auto_version_on().await;
    let principal = c.stage_principal().await;
    let (from, target) = c.stage().await;
    c.offer(target);
    c.stopped_half_way(APPLIER, "apply", target).await;
    entity_handler::write_revocation_marker_async(
        &c.pid(),
        &principal,
        1,
        c.peer.shared().content_store.as_ref(),
        c.peer.shared().pipeline.as_ref(),
    )
    .await
    .unwrap();
    let landed = c.landed();
    assert!(landed > 0 && landed < N);
    drop(c);

    let c = disk.boot_with_applier().await;
    assert_eq!(c.get(&c.head_path()), from, "head stays at from");
    assert_eq!(c.landed(), landed, "nothing more bound; what landed stays");
    assert_eq!(c.get(&c.applying_path()), None, "the record is removed");
}
