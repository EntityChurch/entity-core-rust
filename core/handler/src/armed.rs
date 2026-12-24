//! ⛔ **A STORED RECORD ARMS ONLY WHILE THIS PEER SIGNED IT AT ITS PATH AND
//! STILL HOLDS IT ARMED** (binding-admission draft §20.1, §22.1–§22.3; G-10g-3,
//! `DESIGN-2026-12-11-c`).
//!
//! §20.1: a record that a handler acts on later — after a restart, on a
//! reaction, at a deadline — is acted on only if *"the operation that
//! validated it"* wrote it; *"the mechanism is the implementation's"*. A tree
//! `put` can bind any bytes at any path, so neither the path nor the record's
//! content can say who wrote it.
//!
//! Ours is -K's shape, applied to a record at path `P` with content hash `R`:
//!
//! 1. **A signature by this peer over the statement `S = {path: P, record:
//!    R}`** ([`armed_statement`]), kept at its invariant pointer. A `put`
//!    cannot produce it, and it covers the path and the content together, so
//!    a signed record copied to another path does not arm there. No record
//!    type changes.
//! 2. **The armed binding `/{pid}/system/runtime/armed/{hex(H(S))}` →
//!    `H(S)`** ([`armed_record_path`]), bound by the validating operation and
//!    unbound by the one that consumes, replaces or removes the record. **It
//!    defeats replay**: a signature outlives its binding, so a record this peer
//!    signed and then consumed would otherwise re-arm when a `put`-holder binds
//!    the same bytes again. It also holds `S`, so the kept signature's target
//!    stays held while the record is armed.
//!
//! Losing either only narrows: a record that does not arm. **No field's
//! absence arms anything.**
//!
//! - **One helper, every site.** [`arm_record_async`] before the record's own
//!   binding (retain, keep, bind, release); [`disarm_record_async`] where the
//!   record ends; [`is_armed_async`] before a reader acts. Gate
//!   `armed_record_sites.rs` pins every caller by file.
//! - ⚠ **Every writer of an armed kind must arm** (§22.1), or its records go
//!   silent: the reader refuses them, and nothing else fails.
//! - **Who can defeat it:** a principal with `put` over
//!   `system/runtime/armed/` can re-arm a record this peer signed earlier, never
//!   arm one it chose. Write authority there is administration.

use entity_crypto::IdentityKeypair;
use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{
    ContentStore, EmitContext, LocationIndex, Retentions, StoreError, WritePipeline,
};
use entity_types::{PeerData, SignatureData};

use crate::signature::{keep_ahead_async, load_at_pointer, signer_signed, KeepRefusal};

/// The armed bindings' prefix, under a peer's namespace.
pub const ARMED_PREFIX: &str = "system/runtime/armed/";

/// The statement's type (interim; arch is asked whether a declared
/// `system/runtime/armed-statement` should name it).
pub const ARMED_STATEMENT_TYPE: &str = "primitive/any";

/// This peer's signing identity, for the sites that arm records.
pub struct ArmSigner {
    keypair: IdentityKeypair,
    identity: Entity,
}

impl ArmSigner {
    /// `None` when the keypair derives no `system/peer`.
    pub fn new(keypair: IdentityKeypair) -> Option<Self> {
        let identity = keypair.peer_entity().ok()?;
        Some(Self { keypair, identity })
    }

    /// This peer's `system/peer` entity.
    pub fn identity(&self) -> &Entity {
        &self.identity
    }

    /// A second handle on the same identity.
    pub fn clone_signer(&self) -> Self {
        Self {
            keypair: self.keypair.clone_identity(),
            identity: self.identity.clone(),
        }
    }
}

impl std::fmt::Debug for ArmSigner {
    /// ⛔ Never the key: only whose it is.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArmSigner")
            .field("identity", &self.identity.content_hash)
            .finish_non_exhaustive()
    }
}

/// The statement `S = {path, record}` a record at `path` is armed by: an
/// ECF map (keys in ECF order), its hash derivable from what is bound.
/// `path` is absolute (`/{pid}/…`), as bound.
pub fn armed_statement(path: &str, record: &Hash) -> Result<Entity, StoreError> {
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (entity_ecf::text("path"), entity_ecf::text(path)),
        (
            entity_ecf::text("record"),
            entity_ecf::Value::Bytes(record.to_bytes().to_vec()),
        ),
    ]));
    Entity::new(ARMED_STATEMENT_TYPE, data)
        .map_err(|e| StoreError::Internal(format!("armed statement: {e}")))
}

/// `/{local_peer_id}/system/runtime/armed/{hex(statement)}`.
pub fn armed_record_path(local_peer_id: &str, statement: &Hash) -> String {
    format!("/{local_peer_id}/{ARMED_PREFIX}{}", statement.to_hex())
}

/// ⛔ **Arm `record` at `path`: call it in the validating operation, BEFORE
/// the record's own binding.** Signs `S`, keeps the signature (retaining `S`
/// for the keep), binds the armed record, then releases the retention: the
/// armed binding now holds `S`.
///
/// ⛔ **Takes the record, never its hash** (S-11: *"a signer is never handed a
/// bare hash"*): `S` states that this peer validated these bytes, so the
/// helper recomputes their hash itself. A bare `Hash` parameter is one
/// refactor from arming whatever a tree path holds (go's F-2).
///
/// `Err` is the validating operation failing: bind nothing (`500
/// storage_error`, `507 storage_full`). Arming again is idempotent.
pub async fn arm_record_async(
    signer: &ArmSigner,
    local_peer_id: &str,
    path: &str,
    record: &Entity,
    content_store: &dyn ContentStore,
    pipeline: &dyn WritePipeline,
) -> Result<(), StoreError> {
    record
        .validate()
        .map_err(|e| StoreError::Internal(format!("arm a record: {e}")))?;
    let statement = armed_statement(path, &record.content_hash)?;
    content_store.put(statement.clone())?;
    let signature = SignatureData {
        target: statement.content_hash,
        signer: signer.identity.content_hash,
        signature: signer.keypair.sign(&statement.content_hash.to_bytes()),
    }
    .to_entity()
    .map_err(|e| StoreError::Internal(format!("armed statement's signature: {e}")))?;
    let window = Retentions::new();
    let (kept, effect) = keep_ahead_async(
        &signature,
        &signer.identity,
        content_store,
        pipeline,
        &window,
        EmitContext::default(),
    )
    .await;
    let result = match kept {
        Ok(_) => {
            let armed = armed_record_path(local_peer_id, &statement.content_hash);
            let cascade = pipeline
                .set_async(&armed, statement.content_hash, EmitContext::default())
                .await;
            crate::refused_as_store_error(&cascade, &armed)
        }
        Err(refusal) => Err(keep_as_store_error(&refusal)),
    };
    window.release(&effect);
    result
}

/// ⛔ **Disarm `record` at `path`: where the record is consumed, replaced or
/// removed.** A compare-and-remove of its armed binding, so an armed binding
/// rebound since the read stays. Nothing armed is `Ok`. The signature stays
/// (no keeper removes what `keep` stores); without its armed binding it arms
/// nothing.
pub async fn disarm_record_async(
    local_peer_id: &str,
    path: &str,
    record: &Hash,
    pipeline: &dyn WritePipeline,
) -> Result<(), StoreError> {
    let statement = armed_statement(path, record)?.content_hash;
    let armed = armed_record_path(local_peer_id, &statement);
    if pipeline.lookup(&armed).await? != Some(statement) {
        return Ok(());
    }
    match pipeline
        .compare_and_remove_async(&armed, statement, EmitContext::default())
        .await
    {
        Ok((_, cascade)) => crate::refused_as_store_error(&cascade, &armed),
        Err(_) => Ok(()),
    }
}

/// ⛔ **Does the record bound at `path` (hash `bound`) arm?** Both halves:
/// the armed binding holds `S`, and `identity` (this peer's `system/peer`)
/// signed `S` at its pointer, verified with no field compared.
///
/// A read that fails is `Err`, never `false` (K-41): the caller decides
/// nothing on a read it could not make.
pub async fn is_armed_async(
    local_peer_id: &str,
    identity: &Entity,
    path: &str,
    bound: &Hash,
    content_store: &dyn ContentStore,
    index: &dyn LocationIndex,
) -> Result<bool, StoreError> {
    let Ok(peer) = PeerData::from_entity(identity) else {
        return Ok(false);
    };
    let statement = armed_statement(path, bound)?.content_hash;
    if index
        .lookup(&armed_record_path(local_peer_id, &statement))
        .await?
        != Some(statement)
    {
        return Ok(false);
    }
    let at = load_at_pointer(index, content_store, local_peer_id, &statement).await?;
    Ok(this_peer_signed(at.as_ref(), &statement, identity, &peer))
}

/// ⛔ **[`is_armed_async`]'s predicate over a reader's synchronous reads**:
/// `locate` (a path's binding) and `entity` (a body by hash), as
/// `entity_store::ReadAhead` answers them. For a reader that decides inside a
/// read-ahead pass: a read not made yet is `None` and the pass re-runs; one
/// that FAILED is the pass's `Err`, never `false` here.
pub fn is_armed_over(
    local_peer_id: &str,
    identity: &Entity,
    path: &str,
    bound: &Hash,
    locate: impl Fn(&str) -> Option<Hash>,
    entity: impl Fn(&Hash) -> Option<Entity>,
) -> bool {
    let Ok(peer) = PeerData::from_entity(identity) else {
        return false;
    };
    let Ok(statement) = armed_statement(path, bound).map(|s| s.content_hash) else {
        return false;
    };
    if locate(&armed_record_path(local_peer_id, &statement)) != Some(statement) {
        return false;
    }
    let at = locate(&entity_hash::invariant_signature_path(
        local_peer_id,
        &statement,
    ))
    .and_then(|h| entity(&h));
    this_peer_signed(at.as_ref(), &statement, identity, &peer)
}

/// The second half, one statement for both reads: `identity` signed
/// `statement` at its pointer, verified with no field compared.
fn this_peer_signed(
    at_pointer: Option<&Entity>,
    statement: &Hash,
    identity: &Entity,
    peer: &PeerData,
) -> bool {
    signer_signed(
        std::iter::empty(),
        at_pointer,
        statement,
        &identity.content_hash,
        peer,
    )
}

/// A refused keep as the store's pair: storage stays storage (`507` stays
/// `507`); anything else is this peer failing to keep its own signature.
fn keep_as_store_error(refusal: &KeepRefusal) -> StoreError {
    match refusal {
        KeepRefusal::Storage {
            status: 507,
            message,
            ..
        } => StoreError::Full(message.clone()),
        other => StoreError::Internal(format!("armed statement's keep: {}", other.message())),
    }
}

#[cfg(test)]
mod tests {
    // Rows plant bindings with the index's synchronous `set`.
    #![allow(clippy::disallowed_methods)]
    //! Each half of the predicate, with a row that turns red without it: the
    //! signature (a planted armed binding), the path (a signed record copied
    //! elsewhere), the armed binding (replay after a disarm), and K-41.
    use super::*;
    use entity_crypto::Keypair;
    use entity_store::{MemoryLocationIndex, Unhooked};

    struct F {
        cs: entity_store::testing::ColdBodiesStore,
        li: Unhooked,
        signer: ArmSigner,
        pid: String,
        path: String,
        record: Entity,
    }

    fn f() -> F {
        let kp = Keypair::from_seed([41u8; 32]);
        let pid = kp.peer_id().to_string();
        let signer = ArmSigner::new(IdentityKeypair::Ed25519(kp)).unwrap();
        let record =
            Entity::new("test/record", entity_ecf::to_ecf(&entity_ecf::text("R"))).unwrap();
        F {
            cs: entity_store::testing::ColdBodiesStore::new(),
            li: Unhooked::new(std::sync::Arc::new(MemoryLocationIndex::new())),
            signer,
            path: format!("/{pid}/system/continuation/c1"),
            pid,
            record,
        }
    }

    impl F {
        async fn arm(&self, path: &str) {
            arm_record_async(
                &self.signer,
                &self.pid,
                path,
                &self.record,
                &self.cs,
                &self.li,
            )
            .await
            .expect("arm");
        }
        /// Both reads, which must agree: every row measures
        /// [`is_armed_over`] under `read_ahead` as well.
        async fn armed(&self, path: &str) -> Result<bool, StoreError> {
            let awaited = is_armed_async(
                &self.pid,
                self.signer.identity(),
                path,
                &self.record.content_hash,
                &self.cs,
                &self.li,
            )
            .await?;
            let over = entity_store::read_ahead(
                &self.cs,
                &self.li,
                &std::collections::HashMap::new(),
                |ra| {
                    is_armed_over(
                        &self.pid,
                        self.signer.identity(),
                        path,
                        &self.record.content_hash,
                        |p| ra.locate(p),
                        |h| ra.entity(h),
                    )
                },
            )
            .await?;
            assert_eq!(awaited, over, "the two reads of one predicate disagree");
            Ok(awaited)
        }
        fn statement(&self, path: &str) -> Hash {
            armed_statement(path, &self.record.content_hash)
                .unwrap()
                .content_hash
        }
    }

    #[tokio::test]
    async fn a_record_the_validating_operation_armed_arms() {
        let f = f();
        assert!(
            !f.armed(&f.path).await.unwrap(),
            "control: nothing armed yet"
        );
        f.arm(&f.path).await;
        assert!(f.armed(&f.path).await.unwrap());
    }

    /// The signature half: a `put`-holder binds the armed path to a
    /// statement it built itself. Nothing this peer signed: not armed.
    #[tokio::test]
    async fn a_planted_armed_binding_with_no_signature_arms_nothing() {
        let f = f();
        let s = armed_statement(&f.path, &f.record.content_hash).unwrap();
        f.cs.put(s.clone()).unwrap();
        f.li.set(&armed_record_path(&f.pid, &s.content_hash), s.content_hash);
        assert!(!f.armed(&f.path).await.unwrap());
    }

    /// The path half: the same record, signed and armed at one path, does not
    /// arm at another.
    #[tokio::test]
    async fn a_record_armed_at_one_path_does_not_arm_at_another() {
        let f = f();
        f.arm(&f.path).await;
        let elsewhere = format!("/{}/system/continuation/c2", f.pid);
        assert!(!f.armed(&elsewhere).await.unwrap());
    }

    /// The armed binding's half (replay): a record armed, consumed and
    /// disarmed keeps its signature, and the same bytes bound again at the
    /// same path do not re-arm.
    #[tokio::test]
    async fn a_disarmed_record_does_not_re_arm_though_its_signature_stays() {
        let f = f();
        f.arm(&f.path).await;
        disarm_record_async(&f.pid, &f.path, &f.record.content_hash, &f.li)
            .await
            .unwrap();
        let s = f.statement(&f.path);
        assert!(
            load_at_pointer(&f.li, &f.cs, &f.pid, &s)
                .await
                .unwrap()
                .is_some(),
            "control: the signature outlives the disarm"
        );
        assert!(!f.armed(&f.path).await.unwrap());
        // Disarming what is not armed is not an error.
        disarm_record_async(&f.pid, &f.path, &f.record.content_hash, &f.li)
            .await
            .unwrap();
    }

    /// Arming is idempotent: twice armed, once disarmed, not armed.
    #[tokio::test]
    async fn arming_twice_is_one_armed_binding() {
        let f = f();
        f.arm(&f.path).await;
        f.arm(&f.path).await;
        assert!(f.armed(&f.path).await.unwrap());
        disarm_record_async(&f.pid, &f.path, &f.record.content_hash, &f.li)
            .await
            .unwrap();
        assert!(!f.armed(&f.path).await.unwrap());
    }

    /// K-41: a signature that cannot be read is `Err`, never `false` and
    /// never `true`.
    #[tokio::test]
    async fn an_unreadable_signature_is_err_not_a_verdict() {
        let f = f();
        f.arm(&f.path).await;
        let s = f.statement(&f.path);
        let sig_path = entity_hash::invariant_signature_path(&f.pid, &s);
        let sig = f.li.get(&sig_path).expect("the kept signature");
        f.cs.make_unreadable(sig);
        assert!(f.armed(&f.path).await.is_err());
    }

    /// K-41, the synchronous read: under `read_ahead` an unreadable signature
    /// is the pass's `Err`, never a verdict.
    #[tokio::test]
    async fn an_unreadable_signature_is_the_read_ahead_passes_err() {
        let f = f();
        f.arm(&f.path).await;
        let s = f.statement(&f.path);
        let sig =
            f.li.get(&entity_hash::invariant_signature_path(&f.pid, &s))
                .expect("the kept signature");
        f.cs.make_unreadable(sig);
        let over =
            entity_store::read_ahead(&f.cs, &f.li, &std::collections::HashMap::new(), |ra| {
                is_armed_over(
                    &f.pid,
                    f.signer.identity(),
                    &f.path,
                    &f.record.content_hash,
                    |p| ra.locate(p),
                    |h| ra.entity(h),
                )
            })
            .await;
        assert!(over.is_err(), "{over:?}");
    }

    /// Another peer's signature over the same statement arms nothing here.
    #[tokio::test]
    async fn another_peers_signature_arms_nothing() {
        let f = f();
        let other =
            ArmSigner::new(IdentityKeypair::Ed25519(Keypair::from_seed([42u8; 32]))).unwrap();
        arm_record_async(&other, &f.pid, &f.path, &f.record, &f.cs, &f.li)
            .await
            .expect("arm under another identity");
        assert!(!f.armed(&f.path).await.unwrap());
    }

    /// S-11: the helper signs a statement about bytes it hashed itself. An
    /// entity whose carried hash is not its bytes' arms nothing, and nothing
    /// arms at the hash it claimed.
    #[tokio::test]
    async fn a_record_whose_hash_is_not_its_bytes_arms_nothing() {
        let f = f();
        let mut forged = f.record.clone();
        forged.data = entity_ecf::to_ecf(&entity_ecf::text("not R"));
        assert!(
            arm_record_async(&f.signer, &f.pid, &f.path, &forged, &f.cs, &f.li)
                .await
                .is_err()
        );
        assert!(!f.armed(&f.path).await.unwrap());
    }
}
