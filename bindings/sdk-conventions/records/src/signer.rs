//! **Who signs a record, and the detached signature it binds** — [`attribution`](crate::attribution)'s
//! other half: that module checks a signature at the invariant pointer, this one makes it.
//!
//! Moved here from `entity-sdk-repos::commit` (which re-exports it at its old path) when chat began
//! signing its entries (CHAT DRAFT 4 §6a.3 step 3): a conversation would otherwise have depended on
//! repositories to sign a message.

use entity_crypto::IdentityKeypair;
use entity_entity::Entity;
use entity_hash::Hash;

/// **Who signs a record**: a peer's id, its `system/peer` hash and its signature over a hash.
///
/// Implemented for an [`IdentityKeypair`] and (feature `peer-context`) for the
/// `entity_sdk::PeerContext` that holds one, so the host that holds the peer signs as it, and a verb
/// or a window handed only that peer never holds a raw key.
pub trait Signer {
    fn peer_id(&self) -> String;
    fn peer_identity_hash(&self) -> Result<Hash, String>;
    fn sign(&self, message: &[u8]) -> Vec<u8>;
}

impl Signer for IdentityKeypair {
    fn peer_id(&self) -> String {
        IdentityKeypair::peer_id(self).to_string()
    }
    fn peer_identity_hash(&self) -> Result<Hash, String> {
        Ok(IdentityKeypair::peer_identity_hash(self))
    }
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        IdentityKeypair::sign(self, message)
    }
}

#[cfg(feature = "peer-context")]
impl Signer for entity_sdk::PeerContext {
    fn peer_id(&self) -> String {
        entity_sdk::PeerContext::peer_id(self).to_string()
    }
    fn peer_identity_hash(&self) -> Result<Hash, String> {
        let key: [u8; 32] = self
            .public_key_bytes()
            .try_into()
            .map_err(|_| "this peer's key is not an Ed25519 key".to_string())?;
        entity_crypto::peer_identity_hash(&key).map_err(|e| e.to_string())
    }
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        entity_sdk::PeerContext::sign(self, message)
    }
}

/// ⭐ **`signer`'s detached signature over `entity`, and where it binds**: the `system/signature` entity
/// and its invariant pointer `/{signer}/system/signature/{hex}` (core §3.5; the builder is the
/// kernel's). [`crate::attribution::attribute`] is what checks it at the far end.
///
/// ⛔ **It takes the ENTITY, never a hash** (S-11, core §7.3: *a signer is never handed a bare hash*).
/// The address signed is recomputed from the entity's own bytes, never read from its `content_hash`
/// field, and a `system/` type is refused: the kernel's statements (a capability, a revocation, a
/// session proof) are signed by their own acts, and an app record is what this signs.
pub fn detached(
    signer: &(impl Signer + ?Sized),
    entity: &Entity,
) -> Result<(String, Entity), String> {
    if entity.entity_type.starts_with("system/") {
        return Err(format!(
            "a {} is signed by its own act, never as a record",
            entity.entity_type
        ));
    }
    let target = Entity::new(&entity.entity_type, entity.data.clone())
        .map_err(|e| format!("{e:?}"))?
        .content_hash;
    let signature = entity_types::SignatureData {
        target,
        signer: signer.peer_identity_hash()?,
        signature: signer.sign(&target.to_bytes()),
    }
    .to_entity()
    .map_err(|e| format!("{e:?}"))?;
    Ok((
        entity_hash::invariant_signature_path(&signer.peer_id(), &target),
        signature,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attribution::{attribute, Attribution, Unattributed};

    #[test]
    fn a_detached_signature_attributes_to_its_signer_and_to_nobody_else() {
        let a = IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([7; 32]));
        let b = IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([8; 32]));
        let entry = Entity::new("app/test", vec![0x40]).unwrap();
        let (path, sig) = detached(&a, &entry).unwrap();
        assert_eq!(
            path,
            format!(
                "/{}/system/signature/{}",
                a.peer_id(),
                entry.content_hash.to_hex()
            )
        );
        let a_pid = a.peer_id().to_string();
        assert_eq!(
            attribute(&a_pid, &entry.content_hash, Some(&sig)),
            Attribution::Signed
        );
        assert_eq!(
            attribute(&b.peer_id().to_string(), &entry.content_hash, Some(&sig)),
            Attribution::Unattributed(Unattributed::SignerIsNotTheAuthor)
        );
    }

    /// S-11: a kernel statement is never signed as a record. Falsify: drop the `system/` refusal ⇒ red.
    #[test]
    fn a_system_type_is_refused() {
        let a = IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([7; 32]));
        let cap = Entity::new(entity_types::TYPE_CAP_REVOCATION, vec![0xa0]).unwrap();
        assert!(detached(&a, &cap).is_err());
    }
}
