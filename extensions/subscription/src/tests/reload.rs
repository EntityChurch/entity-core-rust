//! ⛔ **A stored subscription record is not authority: the load re-decides it**
//! (A-67 DRAFT 3 Amendment 2 §14.1; arch `ROUTING-2026-11-21-r` §4).
//!
//! Every row drives the real roads: a record is written by `subscribe`
//! ([`SubscriptionHandler::handle`]) or planted by a direct store + tree write,
//! a FRESH [`Engine`] over the same store runs [`Engine::load_async`] (the boot
//! road), and a change is then written through a pipeline the reloaded engine
//! is hooked into, with a real delivery function behind [`Engine::start`]. What
//! is asserted is what leaves: a delivery, and its `included`.
//!
//! The planted rows name a capability that otherwise VERIFIES — signed by this
//! peer, its issuance recorded, its signature kept — so each fails exactly the
//! one check it is named for, and its mutation (that check deleted) re-arms it.

#![allow(clippy::disallowed_methods)]

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, STATUS_FORBIDDEN, STATUS_OK};
use entity_hash::Hash;
use entity_store::{
    ContentStore, ExecutionContext, LocationIndex, MemoryContentStore, MemoryLocationIndex,
    WritePipeline,
};

use crate::engine::{DeliveryRequest, Disclosure, Engine, SubscriptionData};
use crate::SubscriptionHandler;

/// One peer's durable state, and the identities a row names.
pub(crate) struct Fixture {
    pub(crate) store: Arc<dyn ContentStore>,
    pub(crate) index: Arc<dyn LocationIndex>,
    pub(crate) pid: String,
    local_kp: entity_crypto::Keypair,
    pub(crate) local_identity: Entity,
    sub_kp: entity_crypto::Keypair,
    pub(crate) sub_identity: Entity,
    retentions: Arc<entity_store::Retentions>,
}

fn now_ms() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn grant(handler: &str, operations: &[&str]) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![handler.into()]),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::new(operations.iter().map(|o| (*o).to_string()).collect()),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

impl Fixture {
    pub(crate) fn new() -> Self {
        Self::over(Arc::new(MemoryContentStore::new()))
    }

    pub(crate) fn over(store: Arc<dyn ContentStore>) -> Self {
        let local_kp = entity_crypto::Keypair::from_seed([0x51; 32]);
        let sub_kp = entity_crypto::Keypair::from_seed([0x52; 32]);
        let index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let local_identity = local_kp.peer_entity().unwrap();
        let sub_identity = sub_kp.peer_entity().unwrap();
        store.put(local_identity.clone()).unwrap();
        store.put(sub_identity.clone()).unwrap();
        Self {
            store,
            index,
            pid: local_kp.peer_id().to_string(),
            local_kp,
            local_identity,
            sub_kp,
            sub_identity,
            retentions: Arc::new(entity_store::Retentions::new()),
        }
    }

    pub(crate) fn writer(&self) -> Arc<dyn WritePipeline> {
        entity_store::Unhooked::over(self.index.clone())
    }

    /// An engine over this peer's state, as the peer builder makes one.
    pub(crate) fn engine_over(&self, pipeline: Arc<dyn WritePipeline>) -> Engine {
        Engine::new(self.store.clone(), pipeline, self.pid.clone())
            .with_retentions(self.retentions.clone())
            .with_identity(self.local_identity.content_hash)
            .with_arm_signer(Arc::new(
                entity_handler::ArmSigner::new(entity_crypto::IdentityKeypair::Ed25519(
                    self.local_kp.clone_inner(),
                ))
                .unwrap(),
            ))
    }

    fn sign(&self, kp: &entity_crypto::Keypair, signer: &Entity, target: &Entity) -> Entity {
        entity_types::SignatureData {
            target: target.content_hash,
            signer: signer.content_hash,
            signature: kp.sign(&target.content_hash.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap()
    }

    /// A root capability THIS peer signs and records (-K), granted to
    /// `grantee`, and its signature — a capability that verifies here.
    pub(crate) async fn capability(
        &self,
        grantee: Hash,
        grants: Vec<GrantEntry>,
    ) -> (Entity, Entity) {
        let cap = CapabilityToken {
            minted_under: None,
            grants,
            granter: Granter::Single(self.local_identity.content_hash),
            grantee,
            parent: None,
            created_at: now_ms().saturating_sub(1_000),
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        }
        .to_entity()
        .unwrap();
        let sig = self.sign(&self.local_kp, &self.local_identity, &cap);
        entity_handler::record_issuance_async(
            &self.pid,
            &cap,
            self.store.as_ref(),
            self.writer().as_ref(),
        )
        .await
        .unwrap();
        (cap, sig)
    }

    /// A subscriber capability granting `subscribe` (and `get` when asked).
    pub(crate) async fn subscriber_cap(&self, with_get: bool) -> (Entity, Entity) {
        let mut grants = vec![grant("system/subscription", &["subscribe", "unsubscribe"])];
        if with_get {
            grants.push(grant("system/tree", &["get"]));
        }
        self.capability(self.sub_identity.content_hash, grants)
            .await
    }

    /// Hold `cap` the way `subscribe` keeps one: retained, its signature kept
    /// through `keep`. For the planted rows, so only the check under test fails.
    pub(crate) async fn hold(&self, cap: &Entity, sig: &Entity) {
        let included: HashMap<Hash, Entity> = [
            (sig.content_hash, sig.clone()),
            (
                self.local_identity.content_hash,
                self.local_identity.clone(),
            ),
        ]
        .into();
        entity_handler::keep_chain_async(
            std::slice::from_ref(cap),
            &included,
            "fixture:planted",
            self.store.as_ref(),
            self.writer().as_ref(),
            &self.retentions,
        )
        .await
        .unwrap();
    }

    /// The subscriber's deliver token for an inbox on THIS peer (DRAFT 2 §2):
    /// the leaf, its signature, and the root this peer signed under it. The
    /// root grants the subscriber; the leaf grants this peer back.
    fn deliver_token(&self) -> (Entity, Entity, [Entity; 2]) {
        let link = |granter: &Entity, grantee: Hash, parent: Option<Hash>| {
            CapabilityToken {
                minted_under: None,
                grants: vec![GrantEntry {
                    readable: true,
                    handlers: PathScope::new(vec!["*".into()]),
                    // `/*/*`, not `*`: a bare `*` canonicalizes in each link's own
                    // granter frame (§5.5a), and the leaf would not attenuate.
                    resources: PathScope::new(vec!["/*/*".into()]),
                    operations: IdScope::new(vec!["*".into()]),
                    peers: None,
                    constraints: None,
                    allowances: None,
                }],
                granter: Granter::Single(granter.content_hash),
                grantee,
                parent,
                created_at: now_ms().saturating_sub(1_000),
                expires_at: None,
                not_before: None,
                delegation_caveats: None,
                nonce: None,
            }
            .to_entity()
            .unwrap()
        };
        let root = link(&self.local_identity, self.sub_identity.content_hash, None);
        let root_sig = self.sign(&self.local_kp, &self.local_identity, &root);
        let token = link(
            &self.sub_identity,
            self.local_identity.content_hash,
            Some(root.content_hash),
        );
        let sig = self.sign(&self.sub_kp, &self.sub_identity, &token);
        (token, sig, [root, root_sig])
    }

    /// `subscribe` as the inbound wire dispatch hands it to the handler: the
    /// verified capability as principal AND `capability_hash`, the serve bound
    /// the handler declares, every entity the envelope carried in `included`.
    pub(crate) async fn subscribe(
        &self,
        handler: &SubscriptionHandler,
        cap: &Entity,
        cap_sig: &Entity,
        include_payload: bool,
    ) -> entity_handler::HandlerResult {
        self.subscribe_with(handler, cap, cap_sig, include_payload, "app/*")
            .await
    }

    /// `subscribe` on `target`, no payload.
    async fn subscribe_at(
        &self,
        handler: &SubscriptionHandler,
        cap: &Entity,
        cap_sig: &Entity,
        target: &str,
    ) -> entity_handler::HandlerResult {
        self.subscribe_with(handler, cap, cap_sig, false, target)
            .await
    }

    async fn subscribe_with(
        &self,
        handler: &SubscriptionHandler,
        cap: &Entity,
        cap_sig: &Entity,
        include_payload: bool,
        target: &str,
    ) -> entity_handler::HandlerResult {
        self.subscribe_limited(handler, cap, cap_sig, include_payload, target, None)
            .await
    }

    /// `subscribe` on `target`, its params carrying `limits` when given.
    async fn subscribe_limited(
        &self,
        handler: &SubscriptionHandler,
        cap: &Entity,
        cap_sig: &Entity,
        include_payload: bool,
        target: &str,
        limits: Option<entity_ecf::Value>,
    ) -> entity_handler::HandlerResult {
        let (token, token_sig, [root, root_sig]) = self.deliver_token();
        let mut fields = vec![
            (
                entity_ecf::text("deliver_to"),
                entity_ecf::Value::Map(vec![
                    (entity_ecf::text("operation"), entity_ecf::text("receive")),
                    (entity_ecf::text("uri"), entity_ecf::text("user/inbox")),
                ]),
            ),
            (
                entity_ecf::text("deliver_token"),
                entity_ecf::Value::Bytes(token.content_hash.to_bytes().to_vec()),
            ),
        ];
        if include_payload {
            fields.push((
                entity_ecf::text("include_payload"),
                entity_ecf::bool_val(true),
            ));
        }
        if let Some(limits) = limits {
            fields.push((entity_ecf::text("limits"), limits));
        }
        let params = Entity::new(
            "system/subscription/params",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
        )
        .unwrap();
        let execute = Entity::new(
            "system/protocol/execute",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        )
        .unwrap();
        let included: HashMap<Hash, Entity> = [
            cap.clone(),
            cap_sig.clone(),
            token.clone(),
            token_sig,
            root,
            root_sig,
            self.local_identity.clone(),
            self.sub_identity.clone(),
        ]
        .into_iter()
        .map(|e| (e.content_hash, e))
        .collect();
        let principal = CapabilityToken::from_entity(cap).unwrap();
        let own = CapabilityToken {
            minted_under: None,
            grants: entity_capability::unrestricted_handler_scope(),
            granter: Granter::Single(self.local_identity.content_hash),
            grantee: self.local_identity.content_hash,
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let ctx = HandlerContext::builder(execute, params)
            .principal_capability(principal.clone())
            .caller_capability(principal)
            .capability_hash(cap.content_hash)
            .serve_bound(entity_capability::ServeBound::for_handler(
                Some(crate::subscription_max_scope()),
                &own,
            ))
            .handler_grant(own)
            .pattern(format!("/{}/system/subscription", self.pid))
            .author(self.sub_identity.content_hash)
            .request_id("r-reload".to_string())
            .operation("subscribe".to_string())
            .included(included)
            .resource_target(entity_capability::ResourceTarget {
                targets: vec![target.into()],
                exclude: vec![],
            })
            .is_external(true)
            .build();
        handler.handle(&ctx).await.unwrap()
    }

    /// `unsubscribe` of `id` by the subscriber.
    pub(crate) async fn unsubscribe(
        &self,
        handler: &SubscriptionHandler,
        id: &str,
    ) -> entity_handler::HandlerResult {
        let params = Entity::new(
            "system/subscription/unsubscribe-request",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("subscription_id"),
                entity_ecf::text(id),
            )])),
        )
        .unwrap();
        let execute = Entity::new(
            "system/protocol/execute",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        )
        .unwrap();
        let ctx = HandlerContext::builder(execute, params)
            .pattern(format!("/{}/system/subscription", self.pid))
            .author(self.sub_identity.content_hash)
            .request_id("r-unsubscribe".to_string())
            .operation("unsubscribe".to_string())
            .build();
        handler.handle(&ctx).await.unwrap()
    }

    /// A record bound at `system/subscription/{id}` AND armed, as if
    /// `subscribe` had stored it (binding-admission §20.1): for rows about the
    /// load's re-decision, which runs only on an armed record. A record bound
    /// by a direct put alone is [`Self::plant_by_put`].
    pub(crate) async fn plant(&self, id: &str, mutate: impl FnOnce(&mut SubscriptionData)) {
        let (path, entity) = self.plant_by_put(id, mutate).await;
        let signer = entity_handler::ArmSigner::new(entity_crypto::IdentityKeypair::Ed25519(
            self.local_kp.clone_inner(),
        ))
        .unwrap();
        entity_handler::arm_record_async(
            &signer,
            &self.pid,
            &path,
            &entity,
            self.store.as_ref(),
            self.writer().as_ref(),
        )
        .await
        .expect("arm the planted record");
    }

    /// A record bound at `system/subscription/{id}` by a direct put — what a
    /// principal holding `tree:put` there can write. Returns its path and
    /// entity.
    pub(crate) async fn plant_by_put(
        &self,
        id: &str,
        mutate: impl FnOnce(&mut SubscriptionData),
    ) -> (String, Entity) {
        let (token, _, _) = self.deliver_token();
        self.store.put(token.clone()).unwrap();
        let mut sub = SubscriptionData {
            subscription_id: id.to_string(),
            pattern: format!("/{}/app/*", self.pid),
            events: vec!["created".into(), "updated".into(), "deleted".into()],
            deliver_uri: format!("/{}/user/inbox", self.pid),
            deliver_operation: "receive".into(),
            subscriber_identity: self.sub_identity.content_hash,
            deliver_token: token.content_hash,
            created_at: now_ms(),
            limits: None,
            include_payload: false,
            subscriber_capability: None,
            // The widest verdict a plant could claim, so a row fails only the
            // check it is named for; the load re-derives it regardless.
            disclosure: Some(Disclosure::Hashes),
        };
        mutate(&mut sub);
        let entity = crate::encode_subscription_entity(&sub).unwrap();
        let h = self.store.put(entity.clone()).unwrap();
        let path = format!("/{}/system/subscription/{id}", self.pid);
        self.index.set(&path, h);
        (path, entity)
    }

    /// Restart: a FRESH engine over the same store runs the boot load, hooked
    /// into a pipeline over the same tree, with a delivery function behind
    /// `start`. Returns how many it armed, and the deliveries a write under
    /// `app/` then produced.
    pub(crate) async fn reload_and_write(&self) -> (usize, Vec<DeliveryRequest>) {
        let notifying = Arc::new(entity_store::NotifyingLocationIndex::new(
            self.index.clone(),
            Arc::new(|_| {}),
        ));
        let engine = Arc::new(self.engine_over(notifying.clone()));
        let armed = engine.load_async().await.expect("the boot load reads");
        (
            armed,
            Self::write_through(engine, notifying, &self.store, &self.pid).await,
        )
    }

    /// The LIVE road: `subscribe` through a handler whose engine is hooked
    /// into the tree, then one write under `app/` — no restart. Returns the
    /// subscribe answer and the deliveries the write produced.
    async fn subscribe_and_write(
        &self,
        cap: &Entity,
        cap_sig: &Entity,
    ) -> (entity_handler::HandlerResult, Vec<DeliveryRequest>) {
        self.subscribe_limited_and_write(cap, cap_sig, None).await
    }

    /// [`Self::subscribe_and_write`], `subscribe`'s params carrying `limits`.
    async fn subscribe_limited_and_write(
        &self,
        cap: &Entity,
        cap_sig: &Entity,
        limits: Option<entity_ecf::Value>,
    ) -> (entity_handler::HandlerResult, Vec<DeliveryRequest>) {
        let notifying = Arc::new(entity_store::NotifyingLocationIndex::new(
            self.index.clone(),
            Arc::new(|_| {}),
        ));
        let engine = Arc::new(self.engine_over(notifying.clone()));
        let handler = SubscriptionHandler::new(
            engine.clone(),
            self.store.clone(),
            self.index.clone(),
            self.pid.clone(),
        )
        .with_local_identity(self.local_identity.content_hash);
        let r = self
            .subscribe_limited(&handler, cap, cap_sig, false, "app/*", limits)
            .await;
        (
            r,
            Self::write_through(engine, notifying, &self.store, &self.pid).await,
        )
    }

    async fn write_through(
        engine: Arc<Engine>,
        notifying: Arc<entity_store::NotifyingLocationIndex>,
        store: &Arc<dyn ContentStore>,
        pid: &str,
    ) -> Vec<DeliveryRequest> {
        notifying.register_hook(engine.clone());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let deliver: crate::engine::DeliverFn = Arc::new(move |req: DeliveryRequest| {
            let tx = tx.clone();
            Box::pin(async move {
                let _ = tx.send(req);
                Ok(())
            })
        });
        *engine.deliver.write().unwrap() = Some(deliver);
        let _workers = engine.start();

        let changed = Entity::new("app/data", b"the changed bytes".to_vec()).unwrap();
        let h = store.put(changed).unwrap();
        let cascade = notifying
            .set_async(&format!("/{pid}/app/x"), h, ExecutionContext::default())
            .await;
        assert!(cascade.binding_committed, "{cascade:?}");
        let mut out = Vec::new();
        while let Ok(Some(req)) = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await
        {
            out.push(req);
        }
        out
    }

    pub(crate) fn handler(&self) -> SubscriptionHandler {
        let engine = Arc::new(self.engine_over(self.writer()));
        SubscriptionHandler::new(
            engine,
            self.store.clone(),
            self.index.clone(),
            self.pid.clone(),
        )
        .with_local_identity(self.local_identity.content_hash)
    }
}

fn changed_hash_in(req: &DeliveryRequest) -> bool {
    req.included
        .values()
        .any(|e| e.entity_type == "app/data" && e.data == b"the changed bytes")
}

/// Row 4, the CONTROL: a subscription `subscribe` wrote re-arms after a
/// restart and delivers — so the refusals below are the checks, not a load
/// that arms nothing. Mutation: `subscribe` stores no `subscriber_capability`
/// → nothing re-arms.
#[tokio::test]
async fn a_subscription_subscribe_wrote_re_arms_after_a_restart_and_delivers() {
    let f = Fixture::new();
    let (cap, sig) = f.subscriber_cap(true).await;
    let r = f.subscribe(&f.handler(), &cap, &sig, true).await;
    assert_eq!(
        r.status,
        STATUS_OK,
        "subscribe: {:?}",
        ciborium::from_reader::<ciborium::Value, _>(r.result.data.as_slice())
    );
    let (armed, delivered) = f.reload_and_write().await;
    assert_eq!(armed, 1, "the honest subscription was not re-armed");
    assert_eq!(delivered.len(), 1, "it re-armed and delivered nothing");
    assert!(
        changed_hash_in(&delivered[0]),
        "a subscriber holding `get` lost its payload across the restart"
    );
}

/// Row 1: a record planted by a direct put, naming a capability that verifies
/// and is the subscriber's own but grants no `subscribe` — arms nothing.
/// Mutation: the `subscribe`-over-the-pattern check deleted → it arms.
#[tokio::test]
async fn a_planted_record_whose_capability_grants_no_subscribe_arms_nothing() {
    let f = Fixture::new();
    let (cap, sig) = f
        .capability(
            f.sub_identity.content_hash,
            vec![grant("system/tree", &["get", "put"])],
        )
        .await;
    f.hold(&cap, &sig).await;
    f.plant("sub-planted", |s| {
        s.subscriber_capability = Some(cap.content_hash);
        s.include_payload = true;
    })
    .await;
    let (armed, delivered) = f.reload_and_write().await;
    assert_eq!(armed, 0, "a capability with no `subscribe` armed a record");
    assert!(delivered.is_empty(), "the plant became a change feed");
}

/// Row 2: a non-absolute pattern (bare `*`) arms nothing, under a capability
/// that grants `subscribe` everywhere. Mutation: the absolute check deleted →
/// it arms (a grant check reads `*` peer-relative and admits it).
#[tokio::test]
async fn a_planted_record_with_a_bare_star_pattern_arms_nothing() {
    let f = Fixture::new();
    let (cap, sig) = f.subscriber_cap(true).await;
    f.hold(&cap, &sig).await;
    f.plant("sub-star", |s| {
        s.pattern = "*".into();
        s.subscriber_capability = Some(cap.content_hash);
    })
    .await;
    let (armed, delivered) = f.reload_and_write().await;
    assert_eq!(armed, 0, "a bare `*` pattern was armed");
    assert!(delivered.is_empty());
}

/// Row 3: the capability's leaf grantee is not the record's
/// `subscriber_identity` — someone else's capability, named by hash. Arms
/// nothing. Mutation: the grantee check deleted → it arms.
#[tokio::test]
async fn a_planted_record_naming_another_grantees_capability_arms_nothing() {
    let f = Fixture::new();
    let other = entity_crypto::Keypair::from_seed([0x53; 32])
        .peer_entity()
        .unwrap();
    f.store.put(other.clone()).unwrap();
    let (cap, sig) = f
        .capability(
            other.content_hash,
            vec![
                grant("system/subscription", &["subscribe"]),
                grant("system/tree", &["get"]),
            ],
        )
        .await;
    f.hold(&cap, &sig).await;
    f.plant("sub-borrowed", |s| {
        s.subscriber_capability = Some(cap.content_hash);
        s.include_payload = true;
    })
    .await;
    let (armed, delivered) = f.reload_and_write().await;
    assert_eq!(armed, 0, "another grantee's capability armed a record");
    assert!(delivered.is_empty());
}

/// A record naming no `subscriber_capability` at all — written before the
/// member, or planted bare — arms nothing.
#[tokio::test]
async fn a_planted_record_naming_no_capability_arms_nothing() {
    let f = Fixture::new();
    f.plant("sub-bare", |s| s.include_payload = true).await;
    let (armed, delivered) = f.reload_and_write().await;
    assert_eq!(armed, 0);
    assert!(delivered.is_empty());
}

/// ⛔ **A record `subscribe` did not write re-arms nothing** (binding-
/// admission §20.1, §22.2): bound by tree `put`, naming the subscriber's own
/// capability (which re-derives cleanly) and a `deliver_uri` of the planter's
/// choosing, it arms nothing and nothing is delivered there. Control: the
/// same record armed, as `subscribe` stores it, re-arms and delivers.
#[tokio::test]
async fn a_planted_subscription_naming_a_real_capability_re_arms_nothing() {
    let f = Fixture::new();
    let (cap, sig) = f.subscriber_cap(true).await;
    f.hold(&cap, &sig).await;
    let chosen = format!("/{}/planter/inbox", f.pid);
    f.plant_by_put("sub-planted", |s| {
        s.subscriber_capability = Some(cap.content_hash);
        s.deliver_uri = chosen.clone();
    })
    .await;
    let (armed, delivered) = f.reload_and_write().await;
    assert_eq!(armed, 0, "a planted record re-armed");
    assert!(
        delivered.iter().all(|d| d.deliver_uri != chosen),
        "delivered to the planter's deliver_uri"
    );

    let f = Fixture::new();
    let (cap, sig) = f.subscriber_cap(true).await;
    f.hold(&cap, &sig).await;
    f.plant("sub-planted", |s| {
        s.subscriber_capability = Some(cap.content_hash);
        s.deliver_uri = chosen.clone();
    })
    .await;
    let (armed, delivered) = f.reload_and_write().await;
    assert_eq!(armed, 1, "control: the armed record re-arms");
    assert_eq!(delivered.len(), 1, "control: and delivers");
}

/// ⛔ **`unsubscribe` disarms what it unbinds** (§20.1's replay): a
/// subscription `subscribe` wrote, unsubscribed, then its bytes bound again
/// by `put` — the boot load re-arms nothing. Without the disarm the bytes
/// re-arm, and deliver again.
#[tokio::test]
async fn an_unsubscribed_record_bound_again_re_arms_nothing() {
    let f = Fixture::new();
    let (cap, sig) = f.subscriber_cap(true).await;
    let handler = f.handler();
    let r = f.subscribe(&handler, &cap, &sig, true).await;
    assert_eq!(r.status, STATUS_OK, "control: subscribe");
    let prefix = format!("/{}/system/subscription/", f.pid);
    let entry = f.index.list(&prefix).into_iter().next().expect("bound");
    let id = entry.path.strip_prefix(&prefix).unwrap().to_string();

    let r = f.unsubscribe(&handler, &id).await;
    assert_eq!(r.status, STATUS_OK, "control: unsubscribe");
    assert!(f.index.get(&entry.path).is_none(), "control: unbound");
    f.index.set(&entry.path, entry.hash);
    let (armed, delivered) = f.reload_and_write().await;
    assert_eq!(armed, 0, "an unsubscribed record, bound again, re-armed");
    assert!(delivered.is_empty());
}

/// ⛔ **A limit end disarms what it unbinds** (§20.1's replay, through
/// `terminate_subscription_async`): an armed subscription whose duration is
/// spent ends on the next write; its bytes bound again re-arm nothing at the
/// next load, though its capability still verifies.
#[tokio::test]
async fn a_subscription_a_limit_ended_bound_again_re_arms_nothing() {
    let f = Fixture::new();
    let (cap, sig) = f.subscriber_cap(true).await;
    f.hold(&cap, &sig).await;
    f.plant("sub-spent", |s| {
        s.subscriber_capability = Some(cap.content_hash);
        s.limits = Some(crate::engine::SubscriptionLimits {
            max_events: None,
            max_duration_ms: Some(0),
            rate_limit: None,
        });
    })
    .await;
    let path = format!("/{}/system/subscription/sub-spent", f.pid);
    let bytes = f.index.get(&path).expect("planted");
    let (armed, delivered) = f.reload_and_write().await;
    assert_eq!(armed, 1, "control: the armed record re-arms");
    assert!(delivered.is_empty(), "control: its duration is spent");
    assert!(f.index.get(&path).is_none(), "control: the limit ended it");

    f.index.set(&path, bytes);
    let (armed, _) = f.reload_and_write().await;
    assert_eq!(armed, 0, "a limit-ended record, bound again, re-armed");
}

/// ⛔ **A renewal disarms the record it replaces** (§20.1's replay): the
/// first record's bytes, bound again over the renewed one, re-arm nothing.
#[tokio::test]
async fn a_renewed_records_old_bytes_bound_again_re_arm_nothing() {
    let f = Fixture::new();
    let (cap, sig) = f.subscriber_cap(true).await;
    let handler = f.handler();
    let prefix = format!("/{}/system/subscription/", f.pid);
    let r = f.subscribe(&handler, &cap, &sig, true).await;
    assert_eq!(r.status, STATUS_OK, "control: subscribe");
    let first = f.index.list(&prefix).into_iter().next().expect("bound");
    std::thread::sleep(std::time::Duration::from_millis(2));
    let r = f.subscribe(&handler, &cap, &sig, true).await;
    assert_eq!(r.status, STATUS_OK, "control: the renewal");
    let renewed = f.index.list(&prefix);
    assert_eq!(
        renewed.len(),
        1,
        "control: one subscription, renewed in place"
    );
    assert_ne!(
        renewed[0].hash, first.hash,
        "control: the renewal rebound it"
    );

    f.index.set(&first.path, first.hash);
    let (armed, _) = f.reload_and_write().await;
    assert_eq!(armed, 0, "a replaced record, bound again, re-armed");
}

// ---------------------------------------------------------------------------
// ARM-REPLAY-1 — the proof ends with the record (binding-admission §24.1)
// ---------------------------------------------------------------------------

impl Fixture {
    /// Unbind what the last [`Self::reload_and_write`] wrote, so the next one's
    /// write is a change: the same bytes bound again at the same path are no
    /// change, notify nobody, and a `delivered` of zero would then measure
    /// nothing.
    fn unwrite(&self) {
        self.index.remove(&format!("/{}/app/x", self.pid));
    }
}

/// `subscribe`'s `limits` param: `{max_events}`.
fn max_events(n: i64) -> entity_ecf::Value {
    entity_ecf::Value::Map(vec![(
        entity_ecf::text("max_events"),
        entity_ecf::integer(n),
    )])
}

/// ⛔ **ARM-REPLAY-1, a renewal** (binding-admission §24.1: *"the proof ends
/// with the record. An operation that consumes, replaces or removes the record
/// withdraws its proof, so the same bytes bound again arm nothing"*). A
/// renewal with other `limits` REPLACES the subscription record. The FIRST
/// record's bytes then bound again by a raw `put` over the renewed one: the
/// restart re-arms nothing, and the write after it delivers nothing. Control:
/// before the renewal, the unrenewed subscription re-arms at a restart and
/// delivers; after it, the renewed one does.
///
/// go's case (its kernel re-armed the earlier record at the next restart).
///
/// Mutation (executed 2026-12-12): `bind_subscription`'s
/// `self.engine.disarm(sub_path, &old)` (what the renewal replaced) deleted →
/// RED (the restart re-armed 1 and delivered 1).
#[tokio::test]
async fn arm_replay_1_a_renewal_with_other_limits_replaces_the_record_and_its_old_bytes_re_arm_nothing(
) {
    let f = Fixture::new();
    let (cap, sig) = f.subscriber_cap(true).await;
    let handler = f.handler();
    let prefix = format!("/{}/system/subscription/", f.pid);
    let r = f.subscribe(&handler, &cap, &sig, true).await;
    assert_eq!(r.status, STATUS_OK, "control: subscribe");
    let first = f.index.list(&prefix).into_iter().next().expect("bound");

    // Control: unrenewed, it re-arms at a restart and delivers.
    let (armed, delivered) = f.reload_and_write().await;
    assert_eq!(
        (armed, delivered.len()),
        (1, 1),
        "control: an unrenewed subscription re-arms at a restart"
    );

    // The validating operation replaces the record: a renewal, other limits.
    let r = f
        .subscribe_limited(&handler, &cap, &sig, true, "app/*", Some(max_events(1000)))
        .await;
    assert_eq!(r.status, STATUS_OK, "control: the renewal");
    let renewed = f.index.list(&prefix);
    assert_eq!(renewed.len(), 1, "control: renewed in place");
    assert_ne!(
        renewed[0].hash, first.hash,
        "control: the renewal rebound it"
    );
    let body = f.store.load(&renewed[0].hash).await.unwrap().unwrap();
    assert_eq!(
        crate::decode_subscription_entity(&body)
            .and_then(|s| s.limits)
            .and_then(|l| l.max_events),
        Some(1000),
        "control: the renewed record carries the other limits"
    );
    f.unwrite();
    let (armed, delivered) = f.reload_and_write().await;
    assert_eq!(
        (armed, delivered.len()),
        (1, 1),
        "control: the renewed record re-arms at a restart"
    );

    // The replay: the first record's bytes, bound again by a raw put.
    f.index.set(&first.path, first.hash);
    f.unwrite();
    let (armed, delivered) = f.reload_and_write().await;
    assert_eq!(
        (armed, delivered.len()),
        (0, 0),
        "⛔ ARM-REPLAY-1: a record a renewal replaced, bound again, re-armed at the restart"
    );
}

/// ⛔ **ARM-REPLAY-1, `unsubscribe`** (binding-admission §24.1).
/// `unsubscribe` consumes the record. Its bytes bound again by a raw `put`:
/// the restart re-arms nothing, and the write after it delivers nothing.
/// Control: before the `unsubscribe`, the same record re-arms at a restart
/// and delivers.
///
/// Mutation (executed 2026-12-12): `handle_unsubscribe`'s
/// `self.engine.disarm(&sub_path, &removed)` deleted → RED (the restart
/// re-armed 1 and delivered 1).
#[tokio::test]
async fn arm_replay_1_unsubscribe_consumes_the_record_and_its_bytes_re_arm_nothing() {
    let f = Fixture::new();
    let (cap, sig) = f.subscriber_cap(true).await;
    let handler = f.handler();
    let r = f.subscribe(&handler, &cap, &sig, true).await;
    assert_eq!(r.status, STATUS_OK, "control: subscribe");
    let prefix = format!("/{}/system/subscription/", f.pid);
    let entry = f.index.list(&prefix).into_iter().next().expect("bound");
    let id = entry.path.strip_prefix(&prefix).unwrap().to_string();

    // Control: before it is consumed, it re-arms at a restart and delivers.
    let (armed, delivered) = f.reload_and_write().await;
    assert_eq!(
        (armed, delivered.len()),
        (1, 1),
        "control: the record re-arms at a restart"
    );

    // The validating operation consumes the record; the replay binds it again.
    let r = f.unsubscribe(&handler, &id).await;
    assert_eq!(r.status, STATUS_OK, "control: unsubscribe");
    assert!(f.index.get(&entry.path).is_none(), "control: unbound");
    f.index.set(&entry.path, entry.hash);
    f.unwrite();
    let (armed, delivered) = f.reload_and_write().await;
    assert_eq!(
        (armed, delivered.len()),
        (0, 0),
        "⛔ ARM-REPLAY-1: an unsubscribed record, bound again, re-armed at the restart"
    );
}

/// ⛔ **ARM-REPLAY-1, a limit end** (binding-admission §24.1, through
/// `terminate_subscription_async`). A subscription `subscribe` wrote with
/// `max_events: 0`, on the live road: the first matching write ends it and
/// unbinds the record. Its bytes bound again by a raw `put`: the restart
/// re-arms nothing. Control: the same subscription with a limit not reached
/// (`max_events: 1000`) delivers on the live road, stays bound, and re-arms at
/// a restart.
///
/// Mutation (executed 2026-12-12): `terminate_subscription_async`'s
/// `self.disarm(&path, &removed)` deleted → RED (the restart re-armed 1).
#[tokio::test]
async fn arm_replay_1_a_limit_end_consumes_the_record_and_its_bytes_re_arm_nothing() {
    let prefix = |f: &Fixture| format!("/{}/system/subscription/", f.pid);

    // Control: a limit not reached.
    let f = Fixture::new();
    let (cap, sig) = f.subscriber_cap(false).await;
    let (r, delivered) = f
        .subscribe_limited_and_write(&cap, &sig, Some(max_events(1000)))
        .await;
    assert_eq!(r.status, STATUS_OK, "control: subscribe");
    assert_eq!(delivered.len(), 1, "control: it delivers");
    assert_eq!(f.index.list(&prefix(&f)).len(), 1, "control: still bound");
    f.unwrite();
    let (armed, _) = f.reload_and_write().await;
    assert_eq!(armed, 1, "control: it re-arms at a restart");

    // The validating road consumes the record: the limit ends it.
    let f = Fixture::new();
    let (cap, sig) = f.subscriber_cap(false).await;
    let notifying = Arc::new(entity_store::NotifyingLocationIndex::new(
        f.index.clone(),
        Arc::new(|_| {}),
    ));
    let engine = Arc::new(f.engine_over(notifying.clone()));
    let handler = SubscriptionHandler::new(
        engine.clone(),
        f.store.clone(),
        f.index.clone(),
        f.pid.clone(),
    )
    .with_local_identity(f.local_identity.content_hash);
    let r = f
        .subscribe_limited(&handler, &cap, &sig, false, "app/*", Some(max_events(0)))
        .await;
    assert_eq!(r.status, STATUS_OK, "control: subscribe");
    let entry = f.index.list(&prefix(&f)).into_iter().next().expect("bound");
    let delivered = Fixture::write_through(engine, notifying, &f.store, &f.pid).await;
    assert!(delivered.is_empty(), "control: its limit is reached");
    assert!(
        f.index.get(&entry.path).is_none(),
        "control: the limit ended it"
    );

    // The replay: its bytes, bound again by a raw put.
    f.index.set(&entry.path, entry.hash);
    f.unwrite();
    let (armed, _) = f.reload_and_write().await;
    assert_eq!(
        armed, 0,
        "⛔ ARM-REPLAY-1: a record a limit ended, bound again, re-armed at the restart"
    );
}

/// Row 5: `include_payload` under a capability that grants `subscribe` and
/// not tree `get`. `subscribe` refuses it on the wire `(403,
/// payload_unauthorized)`; a record that claims it anyway and arms (stored
/// under an earlier rule) re-arms WITHOUT the payload — the narrower of
/// stored and re-derived (§14.1). Mutation: the re-derivation deleted → the
/// body is delivered.
#[tokio::test]
async fn an_armed_include_payload_without_get_is_re_armed_without_its_payload() {
    let f = Fixture::new();
    let (cap, sig) = f.subscriber_cap(false).await;

    // The subscribe road refuses the same request, pair asserted.
    let r = f.subscribe(&f.handler(), &cap, &sig, true).await;
    assert_eq!(r.status, STATUS_FORBIDDEN);
    let code = ciborium::from_reader::<ciborium::Value, _>(r.result.data.as_slice())
        .ok()
        .and_then(|v| {
            v.as_map()?
                .iter()
                .find(|(k, _)| k.as_text() == Some("code"))
                .and_then(|(_, v)| v.as_text().map(String::from))
        });
    assert_eq!(code.as_deref(), Some("payload_unauthorized"));

    f.hold(&cap, &sig).await;
    f.plant("sub-payload", |s| {
        s.subscriber_capability = Some(cap.content_hash);
        s.include_payload = true;
    })
    .await;
    let (armed, delivered) = f.reload_and_write().await;
    assert_eq!(armed, 1, "the record is the subscriber's: it re-arms");
    assert_eq!(delivered.len(), 1);
    assert!(
        !changed_hash_in(&delivered[0]),
        "a capability with no `get` was delivered the changed entity's bytes"
    );
}

/// A capability that does not VERIFY here — the same shape, signed by a key
/// that is not this peer's — arms nothing, though every scope check passes.
#[tokio::test]
async fn a_planted_record_whose_capability_does_not_verify_arms_nothing() {
    let f = Fixture::new();
    let (cap, _) = f.subscriber_cap(true).await;
    // A signature by the subscriber, not the granter: never this peer's.
    let forged = f.sign(&f.sub_kp, &f.local_identity, &cap);
    f.hold(&cap, &forged).await;
    f.plant("sub-forged", |s| {
        s.subscriber_capability = Some(cap.content_hash)
    })
    .await;
    let (armed, delivered) = f.reload_and_write().await;
    assert_eq!(armed, 0, "an unverified capability armed a record");
    assert!(delivered.is_empty());
}

/// One refused record does not refuse the boot: the honest one beside it
/// re-arms.
#[tokio::test]
async fn a_refused_record_is_skipped_and_the_boot_goes_on() {
    let f = Fixture::new();
    let (cap, sig) = f.subscriber_cap(true).await;
    let r = f.subscribe(&f.handler(), &cap, &sig, false).await;
    assert_eq!(r.status, STATUS_OK);
    f.plant("sub-bare", |_| {}).await;
    let (armed, delivered) = f.reload_and_write().await;
    assert_eq!(armed, 1, "the honest subscription beside a plant");
    assert_eq!(delivered.len(), 1);
}

/// Two records the load re-arms, over a store whose bodies can be made
/// unreadable: the fixture, the capability's hash, the second record's hash.
async fn two_records() -> (
    Fixture,
    Arc<entity_store::testing::ColdBodiesStore>,
    Hash,
    Hash,
) {
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    let f = Fixture::over(cold.clone());
    let (cap, sig) = f.subscriber_cap(true).await;
    f.hold(&cap, &sig).await;
    for id in ["sub-1", "sub-2"] {
        f.plant(id, |s| s.subscriber_capability = Some(cap.content_hash))
            .await;
    }
    let sub2 = f
        .index
        .get(&format!("/{}/system/subscription/sub-2", f.pid))
        .unwrap();
    (f, cold, cap.content_hash, sub2)
}

/// ⛔ **The boot load refuses over a subscription it could not READ, and
/// registers nothing** (step 4) — a failed read is not a verdict about the
/// record, so it is never a record skipped. Both reads: the record's body, and
/// the capability the re-decision reads. Control: the same two records,
/// readable, re-arm as two.
#[tokio::test]
async fn the_awaited_load_refuses_over_an_unreadable_subscription() {
    let (f, _, _, _) = two_records().await;
    let control = f.engine_over(entity_store::Unhooked::over(f.index.clone()));
    assert_eq!(control.load_async().await.unwrap(), 2, "control");

    for which in ["the record", "its capability"] {
        let (f, cold, cap, sub2) = two_records().await;
        cold.make_unreadable(if which == "the record" { sub2 } else { cap });
        let booting = f.engine_over(entity_store::Unhooked::over(f.index.clone()));
        let loaded = booting.load_async().await;
        assert!(
            loaded.is_err(),
            "{which} unreadable was skipped: {loaded:?}"
        );
        assert!(
            booting
                .find_renewal(
                    f.sub_identity.content_hash,
                    &format!("/{}/app/*", f.pid),
                    &format!("/{}/user/inbox", f.pid),
                )
                .is_none(),
            "{which} unreadable: a refused load registered part of the index"
        );
    }
}

/// go's S-3 at the load road: a record that names a slot other than its own
/// (one slot arming a second id) arms nothing, under a capability that
/// otherwise re-arms it. Mutation: the slot check deleted → it arms.
#[tokio::test]
async fn a_planted_record_naming_another_slot_arms_nothing() {
    let f = Fixture::new();
    let (cap, sig) = f.subscriber_cap(true).await;
    f.hold(&cap, &sig).await;
    f.plant("sub-a", |s| {
        s.subscription_id = "sub-b".into();
        s.subscriber_capability = Some(cap.content_hash);
    })
    .await;
    let (armed, delivered) = f.reload_and_write().await;
    assert_eq!(armed, 0, "a record naming another slot was armed");
    assert!(delivered.is_empty());
}

// ---------------------------------------------------------------------------
// Disclosure (A-67 DRAFT 3 Amendment 2 §14.1, G-20d-3): `hashes` or `event`
// ---------------------------------------------------------------------------

/// The notification's members, sorted, and its raw bytes.
fn notification_members(req: &DeliveryRequest) -> Vec<String> {
    assert_eq!(
        req.params.entity_type,
        entity_types::TYPE_SUBSCRIPTION_NOTIFICATION
    );
    let v: ciborium::Value = ciborium::from_reader(req.params.data.as_slice()).unwrap();
    let mut keys: Vec<String> = v
        .as_map()
        .unwrap()
        .iter()
        .filter_map(|(k, _)| k.as_text().map(String::from))
        .collect();
    keys.sort();
    keys
}

/// The changed entity's hash as it would appear in a notification's bytes.
fn changed_hash() -> Hash {
    Entity::new("app/data", b"the changed bytes".to_vec())
        .unwrap()
        .content_hash
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// The stored record's `disclosure` member, read off the bytes `subscribe`
/// bound.
async fn stored_disclosure(f: &Fixture) -> Option<String> {
    let entries = f.index.list(&format!("/{}/system/subscription/", f.pid));
    assert_eq!(entries.len(), 1, "one subscription bound");
    let entity = f.store.load(&entries[0].hash).await.unwrap().unwrap();
    let v: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).unwrap();
    v.as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some("disclosure"))
        .and_then(|(_, v)| v.as_text().map(String::from))
}

/// ⛔ **(a) A subscriber holding `subscribe` and NOT tree `get` is accepted at
/// `event`, and its notification carries `subscription_id` and `event` and
/// nothing else** — no `hash`, no `previous_hash`, no `uri` (go's hole row
/// `subscribe_lean_without_get`). Asserted on the bytes: the changed entity's
/// hash and its path appear nowhere in them. Mutation: `subscribe` decides
/// `hashes` regardless → the hash and the uri are delivered.
#[tokio::test]
async fn a_subscriber_without_get_is_delivered_the_event_only() {
    let f = Fixture::new();
    let (cap, sig) = f.subscriber_cap(false).await;
    let (r, delivered) = f.subscribe_and_write(&cap, &sig).await;
    assert_eq!(
        r.status, STATUS_OK,
        "a lean subscribe without get is accepted"
    );
    assert_eq!(stored_disclosure(&f).await.as_deref(), Some("event"));
    assert_eq!(delivered.len(), 1, "the write delivered nothing");
    assert_eq!(
        notification_members(&delivered[0]),
        ["event", "subscription_id"],
        "an `event` notification carries subscription_id and event only"
    );
    let bytes = &delivered[0].params.data;
    assert!(
        !contains(bytes, &changed_hash().to_bytes()),
        "the changed entity's hash is in the notification's bytes"
    );
    assert!(
        !contains(bytes, b"app/x"),
        "the changed path is in the notification's bytes"
    );
    assert!(delivered[0].included.is_empty(), "a body was bundled");
}

/// ⛔ **(b) With tree `get` over the pattern: `hashes`, unchanged** — `uri`
/// and `hash` (a create has no `previous_hash`). The positive half, so (a)'s
/// absence is the verdict, not a notification that never carries them.
/// Mutation: `subscribe` decides `event` regardless → the hash is gone.
#[tokio::test]
async fn a_subscriber_with_get_is_delivered_the_hashes() {
    let f = Fixture::new();
    let (cap, sig) = f.subscriber_cap(true).await;
    let (r, delivered) = f.subscribe_and_write(&cap, &sig).await;
    assert_eq!(r.status, STATUS_OK);
    assert_eq!(stored_disclosure(&f).await.as_deref(), Some("hashes"));
    assert_eq!(delivered.len(), 1);
    assert_eq!(
        notification_members(&delivered[0]),
        ["event", "hash", "subscription_id", "uri"]
    );
    assert!(contains(
        &delivered[0].params.data,
        &changed_hash().to_bytes()
    ));
}

/// ⛔ **(c) The boot road narrows the disclosure** (§14.1: *"the narrower of
/// stored and re-derived is armed"*): a record claiming `hashes` whose
/// capability grants `subscribe` and no tree `get` re-arms at `event`, and
/// its notification carries no hash and no uri. The capability is the
/// subscriber's own and verifies, so the record is armed — only narrowed.
/// Mutation: the load keeps the stored verdict → the hash is delivered.
#[tokio::test]
async fn a_record_re_armed_without_get_coverage_narrows_to_event() {
    let f = Fixture::new();
    let (cap, sig) = f.subscriber_cap(false).await;
    f.hold(&cap, &sig).await;
    f.plant("sub-claims-hashes", |s| {
        s.subscriber_capability = Some(cap.content_hash);
        s.disclosure = Some(Disclosure::Hashes);
    })
    .await;
    let (armed, delivered) = f.reload_and_write().await;
    assert_eq!(armed, 1, "the subscriber's own record re-arms");
    assert_eq!(delivered.len(), 1);
    assert_eq!(
        notification_members(&delivered[0]),
        ["event", "subscription_id"]
    );
    assert!(!contains(
        &delivered[0].params.data,
        &changed_hash().to_bytes()
    ));
}

/// The other half of (c): a record claiming `event` under a capability that
/// DOES cover `get` stays at `event` — re-derivation never widens a verdict,
/// and an `event` record bundles no body even though `include_payload` is
/// set. Mutation: arm the re-derived verdict instead of the narrower → the
/// hash (and the body) are delivered.
#[tokio::test]
async fn a_record_stored_at_event_is_never_widened_at_load() {
    let f = Fixture::new();
    let (cap, sig) = f.subscriber_cap(true).await;
    f.hold(&cap, &sig).await;
    f.plant("sub-claims-event", |s| {
        s.subscriber_capability = Some(cap.content_hash);
        s.disclosure = Some(Disclosure::Event);
        s.include_payload = true;
    })
    .await;
    let (armed, delivered) = f.reload_and_write().await;
    assert_eq!(armed, 1);
    assert_eq!(delivered.len(), 1);
    assert_eq!(
        notification_members(&delivered[0]),
        ["event", "subscription_id"]
    );
    assert!(
        !changed_hash_in(&delivered[0]),
        "an `event` subscription was bundled the body"
    );
}

/// A record naming no `disclosure` — written before the member, or planted —
/// arms nothing (A-67 §13.1: *"arms no subscription without them"*), under a
/// capability that otherwise re-arms it. Mutation: the absent-verdict check
/// deleted → it arms.
#[tokio::test]
async fn a_record_naming_no_disclosure_arms_nothing() {
    let f = Fixture::new();
    let (cap, sig) = f.subscriber_cap(true).await;
    f.hold(&cap, &sig).await;
    f.plant("sub-no-verdict", |s| {
        s.subscriber_capability = Some(cap.content_hash);
        s.disclosure = None;
    })
    .await;
    let (armed, delivered) = f.reload_and_write().await;
    assert_eq!(armed, 0, "a record naming no disclosure was armed");
    assert!(delivered.is_empty());
}

/// ⛔ **(d) No path family is refused to a grant that covers it** — re-taken
/// as the inverse of the withdrawn `a_pattern_covering_a_sensitive_family_is_refused_at_subscribe`
/// (`PROPOSAL-A-GRANT-IS-READ-ONE-WAY-AND-NO-PATH-FAMILY-IS-REFUSED-REGARDLESS-OF-ITS-GRANT`;
/// `EXTENSION-SUBSCRIPTION` 3.22; GUIDE-CAPABILITIES §10 deleted). A `/*/*`
/// grant subscribing on a pattern that covers, or sits in, `system/capability`
/// is answered as any other pattern is. Asserts the pair. Mutation: the
/// withdrawn `pattern_is_sensitive` gate restored → `403 sensitive_path` on
/// every row. The core's own refusal of an `exclude`d family is a wire row:
/// `core/peer/tests/subscribe_is_authorized_by_its_grant_alone.rs`.
#[tokio::test]
async fn a_pattern_covering_a_family_subscribes_under_a_grant_that_covers_it() {
    let pid = Fixture::new().pid;
    for target in [
        "/*/*".to_string(),
        "*".to_string(),
        format!("/{pid}/*"),
        format!("/{pid}/system/capability/*"),
        format!("/{pid}/system/runtime/*"),
        format!("/{pid}/system/continuation/*"),
    ] {
        let f = Fixture::new();
        let (cap, sig) = f.subscriber_cap(true).await;
        let r = f.subscribe_at(&f.handler(), &cap, &sig, &target).await;
        let code = ciborium::from_reader::<ciborium::Value, _>(r.result.data.as_slice())
            .ok()
            .and_then(|v| {
                v.as_map()?
                    .iter()
                    .find(|(k, _)| k.as_text() == Some("code"))
                    .and_then(|(_, v)| v.as_text().map(String::from))
            });
        assert_eq!(
            (r.status, code.as_deref()),
            (STATUS_OK, None),
            "a /*/* grant covers {target}: no path family is refused to it"
        );
    }
}

// ---------------------------------------------------------------------------
// ⛔ ARM-REPLAY on the LIVE road (go `-13-c` §1: `subscription_arm_replay_1`
// and `_2` were FAIL at our peer). Every row above re-arms through a RESTART;
// a running engine delivered from its registration, which no foreign write,
// removal or renewal ended — so the old bytes bound back delivered again.
// ---------------------------------------------------------------------------

/// A running engine hooked into the tree, its handler, and what it delivers.
struct Live {
    notifying: Arc<entity_store::NotifyingLocationIndex>,
    handler: SubscriptionHandler,
    delivered: tokio::sync::mpsc::UnboundedReceiver<DeliveryRequest>,
    _workers: Vec<tokio::task::JoinHandle<()>>,
}

impl Fixture {
    fn live(&self) -> Live {
        let notifying = Arc::new(entity_store::NotifyingLocationIndex::new(
            self.index.clone(),
            Arc::new(|_| {}),
        ));
        let engine = Arc::new(self.engine_over(notifying.clone()));
        notifying.register_hook(engine.clone());
        let (tx, delivered) = tokio::sync::mpsc::unbounded_channel();
        let deliver: crate::engine::DeliverFn = Arc::new(move |req: DeliveryRequest| {
            let tx = tx.clone();
            Box::pin(async move {
                let _ = tx.send(req);
                Ok(())
            })
        });
        *engine.deliver.write().unwrap() = Some(deliver);
        let workers = engine.start();
        let handler = SubscriptionHandler::new(
            engine,
            self.store.clone(),
            self.index.clone(),
            self.pid.clone(),
        )
        .with_local_identity(self.local_identity.content_hash);
        Live {
            notifying,
            handler,
            delivered,
            _workers: workers,
        }
    }
}

impl Live {
    /// One write under the pattern; the deliveries it produced.
    async fn write(&mut self, f: &Fixture, tag: &str) -> usize {
        let changed = Entity::new("app/data", tag.as_bytes().to_vec()).unwrap();
        let h = f.store.put(changed).unwrap();
        let cascade = self
            .notifying
            .set_async(&format!("/{}/app/x", f.pid), h, ExecutionContext::default())
            .await;
        assert!(cascade.binding_committed, "{cascade:?}");
        let mut n = 0;
        while let Ok(Some(_)) =
            tokio::time::timeout(Duration::from_millis(300), self.delivered.recv()).await
        {
            n += 1;
        }
        n
    }

    /// Another writer's bind at `path` (no subscribe), through the hooked tree.
    async fn bind(&self, path: &str, h: Hash) {
        let c = self
            .notifying
            .set_async(path, h, ExecutionContext::default())
            .await;
        assert!(c.binding_committed, "{c:?}");
    }
}

/// The subscription `subscribe` bound on the live road: its path and record.
async fn subscribed(f: &Fixture, live: &Live) -> (String, Hash) {
    let (cap, sig) = f.subscriber_cap(true).await;
    let r = f
        .subscribe_limited(&live.handler, &cap, &sig, false, "app/*", None)
        .await;
    assert_eq!(r.status, STATUS_OK, "control: subscribe");
    let prefix = format!("/{}/system/subscription/", f.pid);
    let e = f.index.list(&prefix).into_iter().next().expect("bound");
    (e.path, e.hash)
}

/// ARM-REPLAY-2, replaced: another writer's put over the record, then its old
/// bytes bound back — a running subscription delivers nothing. Control first:
/// left in place, it delivers the same write.
#[tokio::test(flavor = "multi_thread")]
async fn a_live_subscription_another_writer_replaced_and_bound_back_delivers_nothing() {
    let f = Fixture::new();
    let mut live = f.live();
    let (path, record) = subscribed(&f, &live).await;
    assert_eq!(
        live.write(&f, "one").await,
        1,
        "control: left in place, it delivers"
    );

    let other = f
        .store
        .put(Entity::new("app/data", b"another writer's".to_vec()).unwrap())
        .unwrap();
    live.bind(&path, other).await;
    live.bind(&path, record).await;
    assert_eq!(
        live.write(&f, "two").await,
        0,
        "ARM-REPLAY-2: a foreign put ended it; its old bytes bound back delivered"
    );
}

/// ARM-REPLAY-2, removed: another writer's removal, then the old bytes bound back.
#[tokio::test(flavor = "multi_thread")]
async fn a_live_subscription_another_writer_removed_and_bound_back_delivers_nothing() {
    use entity_store::WritePipeline as _;
    let f = Fixture::new();
    let mut live = f.live();
    let (path, record) = subscribed(&f, &live).await;
    let (removed, c) = live
        .notifying
        .remove_async(&path, entity_store::EmitContext::default())
        .await;
    assert_eq!(
        removed,
        Some(record),
        "control: the removal took the record"
    );
    assert!(c.binding_committed, "{c:?}");
    live.bind(&path, record).await;
    assert_eq!(
        live.write(&f, "after").await,
        0,
        "ARM-REPLAY-2: a foreign removal ended it; its old bytes bound back delivered"
    );
}

/// ARM-REPLAY-1, the renewal ender: the renewed subscription delivers; the
/// first record's bytes bound back over it end it, and nothing is delivered.
#[tokio::test(flavor = "multi_thread")]
async fn a_live_renewals_old_bytes_bound_back_deliver_nothing() {
    let f = Fixture::new();
    let mut live = f.live();
    let (path, first) = subscribed(&f, &live).await;
    std::thread::sleep(std::time::Duration::from_millis(2));
    let (renewed_path, renewed) = subscribed(&f, &live).await;
    assert_eq!(renewed_path, path, "control: renewed in place");
    assert_ne!(renewed, first, "control: the renewal bound a new record");
    assert_eq!(
        live.write(&f, "renewed").await,
        1,
        "control: the renewal delivers, once"
    );
    live.bind(&path, first).await;
    assert_eq!(
        live.write(&f, "replayed").await,
        0,
        "ARM-REPLAY-1: the renewal ended the first record; bound back, it delivered"
    );
}

impl Fixture {
    /// [`Self::live`] after a restart: the fresh engine runs the boot load
    /// before any write, so what it delivers from is what the load registered.
    async fn booted(&self) -> Live {
        let live = self.live();
        let armed = live
            .handler
            .engine
            .load_async()
            .await
            .expect("the boot load reads");
        assert_eq!(armed, 1, "control: the boot load armed the subscription");
        live
    }
}

/// ARM-REPLAY-2 on the BOOT road: a subscription the load registered ends on
/// another writer's put at its record path, as one `subscribe` registered does.
#[tokio::test(flavor = "multi_thread")]
async fn a_booted_subscription_another_writer_replaced_and_bound_back_delivers_nothing() {
    let f = Fixture::new();
    let (cap, sig) = f.subscriber_cap(true).await;
    let r = f.subscribe(&f.handler(), &cap, &sig, false).await;
    assert_eq!(r.status, STATUS_OK, "control: subscribe");
    let prefix = format!("/{}/system/subscription/", f.pid);
    let e = f.index.list(&prefix).into_iter().next().expect("bound");

    let mut live = f.booted().await;
    assert_eq!(
        live.write(&f, "one").await,
        1,
        "control: loaded, it delivers"
    );
    let other = f
        .store
        .put(Entity::new("app/data", b"another writer's".to_vec()).unwrap())
        .unwrap();
    live.bind(&e.path, other).await;
    live.bind(&e.path, e.hash).await;
    assert_eq!(
        live.write(&f, "two").await,
        0,
        "ARM-REPLAY-2 after a restart: the loaded registration outlived its record"
    );
}
