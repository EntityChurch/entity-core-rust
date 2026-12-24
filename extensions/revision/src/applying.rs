//! ⛔ **H-11 item 3: an apply that does not finish is completed before the
//! prefix is served, and never captured as a version** (KEPT §3e.3, §3f.3,
//! §3j, §3l, §3n.1, §3o.2).
//!
//! A transcription ([`RevisionHandler::transcribe`]) records the apply at
//! `system/revision/{H}/applying` before its first binding and removes it
//! after head moves. The record (`system/revision/applying`, §3g.4) carries
//! the absolute `prefix`, the `version` applied, `from` (the head it replaces;
//! absent: none) and `capability` — the one the bindings were checked
//! against (§3j.2): the caller's, or for a peer-root apply a standing root
//! this peer arms for it (§3n.1; granted to the local peer, §3o.2).
//!
//! ⛔ **Only a record the apply itself wrote completes anything** (§3l). Ours
//! is ARMED by this peer at its path (`entity_handler::armed`: a signature
//! over `{path, record}` and the armed binding, every armed record's one
//! proof); a tree `put` cannot produce that, and a record that ended is
//! disarmed, so its bytes bound again complete nothing. Retention cannot be
//! the proof here: ours is in memory and rebuilt from what is bound, so after
//! a restart it would vouch for whatever a `put`-holder bound at the path.
//!
//! **Completion** ([`RevisionHandler::complete_pending`]) is a row-1 access
//! under the recorded capability, re-verified now (§3j.2): each binding is
//! checked `put` in `system/tree`'s frame against it, under REVISION's serve
//! bound, and conditional on `from` as on first apply (§3f.3). Anything else
//! — not ours, not decodable, another prefix's, no capability, a capability
//! that no longer verifies or stops covering a binding, a head that is
//! neither `from` nor the version — completes nothing more: the record is
//! removed under REVISION's own grant and head stays where it is.

use super::*;

/// The record's type (§3g.4).
pub(crate) const TYPE_APPLYING: &str = entity_types::TYPE_REVISION_APPLYING;

/// `/{pid}/system/revision/{ph}/applying`.
pub(crate) fn applying_path(local_peer_id: &str, ph: &str) -> String {
    format!("/{local_peer_id}/system/revision/{ph}/applying")
}

/// A `system/revision/applying` record, decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Applying {
    /// Absolute (`/{pid}/…/`).
    pub prefix: String,
    pub version: Hash,
    pub from: Option<Hash>,
    pub capability: Option<Hash>,
}

impl Applying {
    /// ⛔ One value, one encoding: an absent `from`/`capability` is no key.
    pub(crate) fn to_entity(&self) -> Result<Entity, HandlerError> {
        let bytes = |h: &Hash| entity_ecf::Value::Bytes(h.to_bytes().to_vec());
        let mut fields = vec![
            (entity_ecf::text("prefix"), entity_ecf::text(&self.prefix)),
            (entity_ecf::text("version"), bytes(&self.version)),
        ];
        if let Some(from) = &self.from {
            fields.push((entity_ecf::text("from"), bytes(from)));
        }
        if let Some(cap) = &self.capability {
            fields.push((entity_ecf::text("capability"), bytes(cap)));
        }
        Entity::new(
            TYPE_APPLYING,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
        )
        .map_err(|e| HandlerError::Internal(e.to_string()))
    }

    /// `None` for anything but a record naming a prefix and a version.
    pub(crate) fn from_entity(e: &Entity) -> Option<Self> {
        if e.entity_type != TYPE_APPLYING {
            return None;
        }
        let v: ciborium::Value = ciborium::from_reader(e.data.as_slice()).ok()?;
        let map = v.as_map()?;
        let field = |k: &str| {
            map.iter()
                .find(|(key, _)| key.as_text() == Some(k))
                .map(|(_, v)| v)
        };
        let hash = |k: &str| -> Option<Option<Hash>> {
            match field(k) {
                None => Some(None),
                Some(v) => Hash::from_bytes(v.as_bytes()?).ok().map(Some),
            }
        };
        let prefix = field("prefix")?.as_text()?.to_string();
        let version = hash("version")??;
        if prefix.is_empty() {
            return None;
        }
        Some(Self {
            prefix,
            version,
            from: hash("from")?,
            capability: hash("capability")?,
        })
    }
}

/// The authority a bound record holds (its retention generation's name):
/// the capability it names.
pub(crate) fn applying_authority(e: &Entity) -> Option<String> {
    let rec = Applying::from_entity(e)?;
    rec.capability
        .map(|c| format!("revision/applying:{}", c.to_hex()))
}

/// REVISION's own authority, for a completion no dispatch carries (boot):
/// its handler grant and serve bound, loaded as the dispatcher loads them.
#[derive(Clone)]
pub struct OwnAuthority {
    pub handler_grant: entity_capability::CapabilityToken,
    pub serve_bound: entity_capability::ServeBound,
}

impl OwnAuthority {
    /// The incoming dispatch's, when it carries both (every dispatched one).
    pub(crate) fn of(ctx: &HandlerContext) -> Option<Self> {
        Some(Self {
            handler_grant: ctx.handler_grant.clone()?,
            serve_bound: ctx.serve_bound.clone()?,
        })
    }
}

/// This peer's signing identity, handed in by the peer
/// ([`RevisionHandler::with_signer`]).
pub(crate) struct Signer {
    pub keypair: entity_crypto::IdentityKeypair,
    pub identity: Entity,
    /// The same identity, for `entity_handler::armed`: the record's proof is
    /// every armed record's (G-10g-3).
    pub arm: entity_handler::ArmSigner,
}

/// Why the binding loop stopped early.
pub(crate) enum StepStop {
    /// A consumer refused a binding (the cascade's own refusal).
    Rejected(String),
    /// A completion's capability does not cover a binding (§3j.2).
    Withdrawn,
}

/// What [`RevisionHandler::arm_apply`] bound.
pub(crate) struct Armed {
    /// The record's path.
    pub path: String,
}

impl RevisionHandler {
    /// ⛔ **Arm the apply's completion before its first binding** (§3f.3,
    /// §3j.2, §3l, §3n.1): the capability the bindings run under — the
    /// caller's, or a standing root armed for a peer-root apply — its chain
    /// kept under the record's retention generation, then the record, signed
    /// by this peer, bound at `system/revision/{H}/applying`.
    ///
    /// `Ok(None)`: nothing to arm — no signer wired (a handler built bare), or
    /// an act with neither a principal nor the peer's own authority (H-13
    /// refuses those before here).
    pub(crate) async fn arm_apply(
        &self,
        hctx: &HandlerContext,
        abs_prefix: &str,
        ph: &str,
        from: Option<Hash>,
        version: Hash,
    ) -> Result<Option<Armed>, RevError> {
        let Some(signer) = self.signer.as_ref() else {
            return Ok(None);
        };
        let identity_hash = signer.identity.content_hash;
        // The capability and what `keep_chain_async` locates its signatures in.
        let mut carried: std::collections::HashMap<Hash, Entity> = hctx.included.clone();
        let (cap, chain, armed_root) = if hctx.peer_root {
            // §3n.1 / §3o.2: granter = grantee = this peer; `put` on the
            // prefix's bindings; no expiry; recorded at issuance (-K).
            let token = entity_capability::CapabilityToken {
                minted_under: None,
                grants: vec![entity_capability::GrantEntry {
                    readable: true,
                    handlers: entity_capability::PathScope::new(vec!["system/tree".into()]),
                    resources: entity_capability::PathScope::new(vec![format!("{abs_prefix}*")]),
                    operations: entity_capability::IdScope::new(vec!["put".into()]),
                    peers: None,
                    constraints: None,
                    allowances: None,
                }],
                granter: entity_capability::Granter::Single(identity_hash),
                grantee: identity_hash,
                parent: None,
                created_at: now_ms(),
                expires_at: None,
                not_before: None,
                delegation_caveats: None,
                nonce: Some(entity_capability::Nonce::fresh()),
            };
            let cap = token
                .to_entity()
                .map_err(|e| HandlerError::Internal(e.to_string()))?;
            entity_handler::record_issuance_async(
                &self.local_peer_id,
                &cap,
                self.content_store.as_ref(),
                self.location_index.as_ref(),
            )
            .await?;
            let sig = self.sign(&cap)?;
            carried.insert(sig.content_hash, sig);
            carried.insert(identity_hash, signer.identity.clone());
            (cap.clone(), vec![cap], true)
        } else if let (Some(_), Some(h)) = (&hctx.principal_capability, hctx.capability_hash) {
            let Some(cap) = self.resolve(&carried, &h).await? else {
                return Ok(None);
            };
            let chain = self.chain_of(&carried, &cap).await?;
            (cap, chain, false)
        } else {
            return Ok(None);
        };
        let _ = armed_root;

        let record = Applying {
            prefix: abs_prefix.to_string(),
            version,
            from,
            capability: Some(cap.content_hash),
        }
        .to_entity()?;
        let path = applying_path(&self.local_peer_id, ph);
        let authority = applying_authority(&record).expect("a record naming a capability");
        let generation = self.retentions.begin_bound(&path, &authority);
        if let Err(e) = entity_handler::keep_chain_async(
            &chain,
            &carried,
            generation.effect(),
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            &self.retentions,
        )
        .await
        {
            let _ = generation
                .abandon_loaded(self.location_index.as_ref(), self.content_store.as_ref())
                .await;
            return Err(HandlerError::Internal(format!(
                "arm the apply: keep its capability's chain: {}",
                e.message()
            ))
            .into());
        }
        self.content_store
            .put(record.clone())
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        // ⛔ §3l: the record is ours because this peer armed it at its path
        // (`entity_handler::armed`, the proof every armed record shares) —
        // ahead of the binding that makes it reachable.
        if let Err(e) = entity_handler::arm_record_async(
            &signer.arm,
            &self.local_peer_id,
            &path,
            &record,
            self.content_store.as_ref(),
            self.location_index.as_ref(),
        )
        .await
        {
            let _ = generation
                .abandon_loaded(self.location_index.as_ref(), self.content_store.as_ref())
                .await;
            return Err(HandlerError::Internal(format!("arm the apply: {e}")).into());
        }
        // ⛔ The proof ends with the record (binding-admission §24.1,
        // ARM-REPLAY-1): a record this bind replaces is disarmed, and one this
        // bind fails to make reachable is disarmed too, so neither arms when a
        // `put` binds its bytes later.
        let replaced = self.location_index.lookup(&path).await?;
        if let Err(e) = self.bind(&path, record.content_hash).await {
            self.disarm(&path, &record.content_hash).await;
            let _ = generation
                .abandon_loaded(self.location_index.as_ref(), self.content_store.as_ref())
                .await;
            return Err(e);
        }
        if let Some(old) = replaced.filter(|old| *old != record.content_hash) {
            self.disarm(&path, &old).await;
        }
        generation
            .settle_loaded(self.location_index.as_ref(), self.content_store.as_ref())
            .await?;
        entity_store::scope::commit_now().await?;
        Ok(Some(Armed { path }))
    }

    /// Disarm `record` at `path`: where it ends without the unbind
    /// [`Self::end_record`] makes. A disarm that fails leaves it armed: logged.
    async fn disarm(&self, path: &str, record: &Hash) {
        if let Err(e) = entity_handler::disarm_record_async(
            &self.local_peer_id,
            path,
            record,
            self.location_index.as_ref(),
        )
        .await
        {
            tracing::warn!(path, error = %e, "revision: an applying record stays armed");
        }
    }

    /// A `system/signature` by this peer over `e`'s content hash — an entity
    /// this handler built and decided to state (S-11).
    fn sign(&self, e: &Entity) -> Result<Entity, HandlerError> {
        let signer = self
            .signer
            .as_ref()
            .ok_or_else(|| HandlerError::Internal("no signer wired".into()))?;
        entity_types::SignatureData {
            target: e.content_hash,
            signer: signer.identity.content_hash,
            signature: signer.keypair.sign(&e.content_hash.to_bytes()).to_vec(),
        }
        .to_entity()
        .map_err(|e| HandlerError::Internal(e.to_string()))
    }

    /// An entity by hash: carried first, then the store.
    async fn resolve(
        &self,
        carried: &std::collections::HashMap<Hash, Entity>,
        h: &Hash,
    ) -> Result<Option<Entity>, RevError> {
        if let Some(e) = carried.get(h).filter(|e| e.content_hash == *h) {
            return Ok(Some(e.clone()));
        }
        Ok(self.content_store.load(h).await?)
    }

    /// `cap` and each `parent` link above it, leaf first.
    async fn chain_of(
        &self,
        carried: &std::collections::HashMap<Hash, Entity>,
        cap: &Entity,
    ) -> Result<Vec<Entity>, RevError> {
        let mut chain = vec![cap.clone()];
        let mut at = cap.clone();
        for _ in 0..entity_handler::MAX_ADVANCEMENT_CHAIN_DEPTH {
            let Ok(token) = entity_capability::CapabilityToken::from_entity(&at) else {
                break;
            };
            let Some(parent) = token.parent else { break };
            let Some(link) = self.resolve(carried, &parent).await? else {
                break;
            };
            chain.push(link.clone());
            at = link;
        }
        Ok(chain)
    }
}

impl RevisionHandler {
    /// ⛔ **Before a revision operation serves `prefix`**: an apply left
    /// unfinished there is completed (or withdrawn) first (§3f.3 *"before the
    /// peer serves the prefix"*). One lookup when nothing is pending. Needs
    /// REVISION's own authority, which a dispatched context carries; without
    /// it nothing is decided and the record stays.
    pub(crate) async fn settle_prefix(
        &self,
        ctx: &HandlerContext,
        prefix: &str,
    ) -> Result<(), RevError> {
        let abs = self.qualify_tree_prefix(prefix);
        let ph = prefix_hash(&abs);
        if self
            .location_index
            .lookup(&applying_path(&self.local_peer_id, &ph))
            .await?
            .is_none()
        {
            return Ok(());
        }
        let Some(own) = OwnAuthority::of(ctx) else {
            return Ok(());
        };
        let lock = self.get_prefix_lock(&abs);
        let _guard = lock.lock().await;
        // A head writer: the completion's read of head to its advance runs in
        // the peer's head section (invariant (2), R18-2).
        self.transcribing
            .head_section(async {
                let _held = self.transcribing.hold(&abs);
                self.complete_pending(&own, &ph).await
            })
            .await
    }

    /// ⛔ **At boot, before the peer serves anything**: every pending apply,
    /// whatever its prefix's config (§3f.3; core §6.7.4.1).
    ///
    /// `Err` names what could not be read or written; the peer refuses to
    /// start rather than serve a prefix it could not settle.
    pub async fn complete_every_pending(&self, own: &OwnAuthority) -> Result<(), HandlerError> {
        self.complete_every_pending_inner(own)
            .await
            .map_err(|e| match e {
                RevError::Store(e) => HandlerError::Internal(format!("storage: {e}")),
                RevError::Handler(e) => e,
                RevError::Refused(r) => {
                    HandlerError::Internal(format!("refused with status {}", r.status))
                }
            })
    }

    async fn complete_every_pending_inner(&self, own: &OwnAuthority) -> Result<(), RevError> {
        let root = format!("/{}/system/revision/", self.local_peer_id);
        for entry in entity_store::scan_all(self.location_index.as_ref(), &root).await? {
            let Some(ph) = entry
                .path
                .strip_prefix(&root)
                .and_then(|rest| rest.strip_suffix("/applying"))
                .filter(|ph| !ph.contains('/'))
            else {
                continue;
            };
            // The record names its prefix, and the prefix names the lock.
            let prefix = match self.content_store.load(&entry.hash).await? {
                Some(e) => Applying::from_entity(&e).map(|r| r.prefix),
                None => None,
            };
            match prefix {
                Some(abs) if prefix_hash(&abs) == ph => {
                    let lock = self.get_prefix_lock(&abs);
                    let _guard = lock.lock().await;
                    self.transcribing
                        .head_section(async {
                            let _held = self.transcribing.hold(&abs);
                            self.complete_pending(own, ph).await
                        })
                        .await?;
                }
                _ => {
                    self.withdraw(&entry.path, "not a record for this path")
                        .await?
                }
            }
        }
        Ok(())
    }

    /// Remove a record, completing nothing (§3j.2, §3l).
    async fn withdraw(&self, path: &str, why: &str) -> Result<(), RevError> {
        tracing::warn!(
            path,
            why,
            "revision: an applying record completes nothing; removed"
        );
        self.end_record(path).await?;
        entity_store::scope::commit_now().await?;
        Ok(())
    }

    /// ⛔ **End the applying record at `path`**: unbind it and disarm what was
    /// bound, so its bytes bound again by a `put` complete nothing (§20.1's
    /// replay: the head it moved to would be rebound over later writes).
    pub(crate) async fn end_record(&self, path: &str) -> Result<(), RevError> {
        if let Some(removed) = self.unbind(path).await? {
            self.disarm(path, &removed).await;
        }
        Ok(())
    }

    /// ⛔ **Complete the apply recorded at `ph`, or withdraw it.** The caller
    /// holds the prefix's lock, the head section and its transcribing hold.
    pub(crate) async fn complete_pending(
        &self,
        own: &OwnAuthority,
        ph: &str,
    ) -> Result<(), RevError> {
        let path = applying_path(&self.local_peer_id, ph);
        let identity = self.signer.as_ref().map(|s| &s.identity);
        let (rec, record) = match pending_at(
            self.location_index.as_ref(),
            self.content_store.as_ref(),
            &self.local_peer_id,
            identity,
            ph,
        )
        .await?
        {
            Pending::Nothing => return Ok(()),
            Pending::Unarmed(why) => return self.withdraw(&path, why).await,
            Pending::Armed(armed) => *armed,
        };
        let head_path = rev_head_path(&self.local_peer_id, ph);
        let head = self.location_index.lookup(&head_path).await?;
        if head == Some(rec.version) {
            // Head moved and the record outlived it: nothing left to do.
            self.end_record(&path).await?;
            return Ok(entity_store::scope::commit_now().await?);
        }
        if head != rec.from {
            return self
                .withdraw(&path, "head is neither the version applied nor its from")
                .await;
        }
        let Some(cap_hash) = rec.capability else {
            return self.withdraw(&path, "no capability (§3j.2)").await;
        };
        let Some(cap) = self.content_store.load(&cap_hash).await? else {
            return self.withdraw(&path, "its capability is not held").await;
        };
        let identity = self
            .signer
            .as_ref()
            .map(|s| s.identity.content_hash)
            .expect("an armed record (`pending_at`) holds a signer");
        match entity_protocol::stored_capability_verifies(
            &self.local_peer_id,
            identity,
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            &cap,
            &std::collections::HashMap::new(),
        )
        .await?
        {
            Ok(()) => {}
            Err(code) => {
                return self
                    .withdraw(&path, &format!("its capability no longer holds: {code}"))
                    .await
            }
        }
        let Ok(token) = entity_capability::CapabilityToken::from_entity(&cap) else {
            return self.withdraw(&path, "its capability does not decode").await;
        };
        // §3j.2: a row-1 access under the standing capability — built fresh,
        // so nothing of a later caller rides in it; the peer is the author.
        // It carries the chain and each granter's identity, from what was
        // kept: the row-1 check canonicalizes the capability's `resources`
        // against its OWN granter (PR-8), resolved from `included`.
        let included = self.standing_included(&cap).await?;
        let standing = HandlerContext::builder(record.clone(), record.clone())
            .included(included)
            .principal_capability(token.clone())
            .caller_capability(token)
            .capability_hash(cap_hash)
            .handler_grant(own.handler_grant.clone())
            .serve_bound(own.serve_bound.clone())
            .pattern(&self.qualified_pattern)
            .author(identity)
            .operation("recover-apply")
            .request_id("recover-apply")
            .build();
        let from_bindings = match rec.from {
            Some(f) => self.get_version_bindings(f).await?,
            None => BTreeMap::new(),
        };
        let target = self.get_version_bindings(rec.version).await?;
        match self
            .apply_steps(&standing, &rec.prefix, &from_bindings, &target, true)
            .await?
        {
            Ok(_) => {}
            Err(StepStop::Withdrawn) => {
                return self
                    .withdraw(&path, "its capability does not cover a binding (§3j.2)")
                    .await
            }
            Err(StepStop::Rejected(at)) => {
                return self
                    .withdraw(&path, &format!("a binding was refused at {at}"))
                    .await
            }
        }
        if !self.advance_head(ph, rec.from, rec.version).await? {
            return self
                .withdraw(&path, "head moved during the completion")
                .await;
        }
        self.end_record(&path).await?;
        entity_store::scope::commit_now().await?;
        Ok(())
    }

    /// `cap`'s chain and each link's granter identities, as held here.
    async fn standing_included(
        &self,
        cap: &Entity,
    ) -> Result<std::collections::HashMap<Hash, Entity>, RevError> {
        let empty = std::collections::HashMap::new();
        let mut included = std::collections::HashMap::new();
        for link in self.chain_of(&empty, cap).await? {
            if let Ok(token) = entity_capability::CapabilityToken::from_entity(&link) {
                let signers = match &token.granter {
                    entity_capability::Granter::Single(h) => vec![*h],
                    entity_capability::Granter::Multi(m) => m.signers.clone(),
                };
                for h in signers {
                    if let Some(identity) = self.content_store.load(&h).await? {
                        included.insert(h, identity);
                    }
                }
            }
            included.insert(link.content_hash, link);
        }
        Ok(included)
    }
}

/// What is bound at a prefix's `applying` path, as §3l reads it.
pub(crate) enum Pending {
    /// Nothing is bound: no apply is pending.
    Nothing,
    /// A record is bound that arms nothing, and why: it completes nothing,
    /// and it suppresses nothing (KEPT §3r.3, R-11g-3).
    Unarmed(&'static str),
    /// ⛔ A record §3l arms: this peer's own, for this prefix — decoded, and
    /// the entity itself.
    Armed(Box<(Applying, Entity)>),
}

/// ⛔ **§3l's arming predicate, its ONE statement** (KEPT §3r.3): the record
/// bound at `system/revision/{ph}/applying` arms a completion only where it is
/// held, is a `system/revision/applying` naming the prefix `ph` hashes to, and
/// **this peer armed it at its path and still holds it armed**
/// (`entity_handler::armed`) — the record the apply itself wrote, not yet
/// ended. Read by
/// completion (which withdraws an unarmed record) and by the auto-version
/// engine (which versions nothing only under an armed one, so a record
/// planted by a tree `put` cannot stop a prefix's versioning). `identity` is
/// this peer's `system/peer`; `None` arms nothing.
pub(crate) async fn pending_at(
    index: &dyn entity_store::LocationIndex,
    store: &dyn entity_store::ContentStore,
    local_peer_id: &str,
    identity: Option<&Entity>,
    ph: &str,
) -> Result<Pending, entity_store::StoreError> {
    let Some(rh) = index.lookup(&applying_path(local_peer_id, ph)).await? else {
        return Ok(Pending::Nothing);
    };
    let Some(record) = store.load(&rh).await? else {
        return Ok(Pending::Unarmed("the record is not held"));
    };
    let Some(rec) = Applying::from_entity(&record) else {
        return Ok(Pending::Unarmed("not a system/revision/applying"));
    };
    if prefix_hash(&rec.prefix) != ph {
        return Ok(Pending::Unarmed("names another prefix"));
    }
    let Some(identity) = identity else {
        return Ok(Pending::Unarmed("this peer has no signer (§3l)"));
    };
    let path = applying_path(local_peer_id, ph);
    if !entity_handler::is_armed_async(local_peer_id, identity, &path, &rh, store, index).await? {
        return Ok(Pending::Unarmed("not armed by this peer's apply (§3l)"));
    }
    Ok(Pending::Armed(Box::new((rec, record))))
}

/// The `prefix` a revision operation's params name, if any.
pub(crate) fn param_prefix(params: &Entity) -> Option<String> {
    let v: ciborium::Value = ciborium::from_reader(params.data.as_slice()).ok()?;
    v.as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some("prefix"))
        .and_then(|(_, v)| v.as_text())
        .filter(|p| !p.is_empty())
        .map(str::to_string)
}

/// Milliseconds since the epoch (`web_time`: the wasm lane has no
/// `std::time`).
pub(crate) fn now_ms() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
