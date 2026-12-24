//! **Writing and reading the two signed records** — a commit (§3.3) and a listing (§13a.1). Each is
//! bound under the peer that wrote it and carries a detached signature at
//! `/{signer}/system/signature/{record_hex}` (§3.3.1), so it stays that peer's statement in a bundle
//! or a third party's copy.
//!
//! Minting returns the writes, entity first and its signature second, and applies none of them: the
//! peer that holds the tree applies them, as the feed's compose plan is applied.

use entity_entity::Entity;
use entity_hash::Hash;
use entity_sdk_records::attribution::{attribute, Attribution, Unattributed};

use crate::records::{commit_key, listing_key, signature_key, Commit, Listing, RepoError};

/// **Who signs a record** — moved to [`entity_sdk_records::signer`], re-exported at its old path.
pub use entity_sdk_records::signer::Signer;

/// A record, minted and signed: its hash and the two `(peer-relative key, entity)` writes that bind it.
#[derive(Debug, Clone, PartialEq)]
pub struct Minted {
    pub hash: Hash,
    pub writes: Vec<(String, Entity)>,
}

/// Mint a commit record for `commit.version`, signed by `signer`.
///
/// ⛔ §3.3.1: `author` must equal the signer, so a commit naming anyone else is refused here, where
/// the person who can fix it is standing. And §3.3: a peer that *imported* a version is not its
/// author and writes no commit record for it — that is the caller's to know; this cannot tell.
pub fn mint_commit(signer: &(impl Signer + ?Sized), commit: &Commit) -> Result<Minted, RepoError> {
    let me = signer.peer_id();
    if commit.author != me {
        return Err(RepoError::AuthorIsNotTheSigner {
            author: commit.author.clone(),
            signer: me,
        });
    }
    let e = commit.to_entity()?;
    mint(signer, &me, commit_key(&commit.version), e)
}

/// Mint a listing record for `listing.version`, signed by `signer` — whoever computed it (§13a.1).
pub fn mint_listing(
    signer: &(impl Signer + ?Sized),
    listing: &Listing,
) -> Result<Minted, RepoError> {
    let me = signer.peer_id();
    let e = listing.to_entity()?;
    mint(signer, &me, listing_key(&listing.version), e)
}

fn mint(
    signer: &(impl Signer + ?Sized),
    me: &str,
    key: String,
    e: Entity,
) -> Result<Minted, RepoError> {
    let hash = e.content_hash;
    let sig = entity_types::SignatureData {
        target: hash,
        signer: signer.peer_identity_hash().map_err(RepoError::Encoding)?,
        signature: signer.sign(&hash.to_bytes()),
    }
    .to_entity()
    .map_err(|e| RepoError::Encoding(format!("{e:?}")))?;
    // The record first: a signature bound to bytes not there yet is a dangling record.
    Ok(Minted {
        hash,
        writes: vec![(key, e), (signature_key(me, &hash), sig)],
    })
}

/// What a reader may say about a commit record (§3.3.1, C5, C6).
#[derive(Debug, Clone, PartialEq)]
pub enum CommitRead {
    /// Signed by its author: name them.
    Attributed(Commit),
    /// **Present as by nobody** — never as by the publisher, the repository's owner or whoever served
    /// it (§3.3.1). The record's message may still be shown, as an unattributed claim.
    Unattributed(Commit, Unattributed),
    /// C6, and §2's namespace rule: a record whose author is not its signer, or not the peer it was
    /// found under, or that describes another version than its key. Shown as nothing.
    Refused(RepoError),
}

impl CommitRead {
    /// Spelled positively, so a new reason cannot start rendering as attributed.
    pub fn may_name_the_author(&self) -> bool {
        matches!(self, CommitRead::Attributed(_))
    }
}

/// Read the commit record `entity` found under `namespace` at `commit_key(version)`, with the
/// signature found at its invariant pointer (`None` when there is none, or it could not be fetched —
/// both mean *we hold no signature*).
pub fn read_commit(
    namespace: &str,
    version: &Hash,
    entity: &Entity,
    signature: Option<&Entity>,
) -> CommitRead {
    let commit = match Commit::from_entity(entity, namespace, version) {
        Ok(c) => c,
        Err(why) => return CommitRead::Refused(why),
    };
    match attribute(&commit.author, &entity.content_hash, signature) {
        Attribution::Signed => CommitRead::Attributed(commit),
        // C6: a signature by someone other than the author is a different claim, and the record that
        // carries it is refused, not merely unattributed.
        Attribution::Unattributed(Unattributed::SignerIsNotTheAuthor) => {
            CommitRead::Refused(RepoError::SignedBySomeoneElse {
                author: commit.author,
            })
        }
        Attribution::Unattributed(why) => CommitRead::Unattributed(commit, why),
    }
}

/// What a reader may take from a listing record (§13a.1). An unattributed one is still usable, but
/// every file shown from it as the version's is checked against the version.
#[derive(Debug, Clone, PartialEq)]
pub enum ListingRead {
    Attributed(Listing),
    Unattributed(Listing, Unattributed),
    Refused(RepoError),
}

/// Read the listing record found under `namespace` (who computed it) at `listing_key(version)`.
pub fn read_listing(
    namespace: &str,
    version: &Hash,
    entity: &Entity,
    signature: Option<&Entity>,
) -> ListingRead {
    let listing = match Listing::from_entity(entity, version) {
        Ok(l) => l,
        Err(why) => return ListingRead::Refused(why),
    };
    match attribute(namespace, &entity.content_hash, signature) {
        Attribution::Signed => ListingRead::Attributed(listing),
        Attribution::Unattributed(why) => ListingRead::Unattributed(listing, why),
    }
}
