//! **Attributing a record by its detached signature** — the one rule three conventions share.
//!
//! `SYSTEM-DATA-EXCHANGE` §2.2–§2.3: a record is attributed to the identity it says it is by only
//! when a `system/signature` at the invariant pointer `/{signer}/system/signature/{hex}` covers its
//! hash and verifies under a key that identity's peer id derives to; otherwise it is presented as
//! **unattributed**, never as by whoever served it. `APP-CONVENTION-FEED` names it `FEED-R4`,
//! `APP-CONVENTION-APPLICATION` R13, `APP-CONVENTION-REPOS` §3.3.1 (and §13a.1 for a listing).
//!
//! Moved here from `entity-sdk-feed`'s reader, which re-exports it at its old path: a repository
//! would otherwise have depended on the feed to check a commit.

use entity_entity::Entity;
use entity_hash::Hash;

/// Whether an entry is attributable to its author, and if not, **why not**.
///
/// There is no `bool` and no `Option<()>` here on purpose: `FEED-R4` is a MUST
/// about what a reader **presents**, and a renderer handed a flag gets it the
/// wrong way round exactly once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attribution {
    /// `FEED-R2` satisfied: a `system/signature` at the invariant pointer, over
    /// this entry's hash, by a key the author's peer id derives to.
    Signed,
    /// Present it as **by nobody**. Never as by the author.
    Unattributed(Unattributed),
}

impl Attribution {
    /// Whether a renderer may name the author.
    ///
    /// **Spelled positively**, so a seventh [`Unattributed`] reason added later
    /// cannot silently start rendering as attributed — the
    /// `AppServerView::is_serving` defect, one subsystem over.
    pub fn may_name_the_author(&self) -> bool {
        matches!(self, Attribution::Signed)
    }
}

/// Why an entry could not be attributed. **Each names whose defect it is, and
/// two of them are not defects at all.**
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unattributed {
    /// **`FEED-R4`'s named case.** No signature entity at the invariant pointer.
    /// Not an error: an entry may legitimately arrive without one, and the rule
    /// is about what we then say, not about refusing it.
    NoSignature,
    /// **Ours, and not a judgement about the entry.** The author's peer id does
    /// not carry its own key (Ed448, or the legacy SHA-256 form), so we have
    /// nothing to verify against and would need an out-of-band key. *"We could
    /// not check"* must never render as *"this is not theirs"*.
    KeyNotInPeerId { peer_id: String },
    /// Theirs, malformed — the entity at the signature key is not a decodable
    /// `system/signature`.
    SignatureUnreadable { detail: String },
    /// Theirs — a well-formed signature over **a different entity**. The shape a
    /// signature copied from another entry takes.
    WrongTarget { target: Hash, entry: Hash },
    /// Theirs — the signature names an identity that is not the author's.
    /// Verification is not even attempted: a signature by somebody else is not a
    /// forgery to test, it is a different claim.
    SignerIsNotTheAuthor,
    /// Theirs — everything lines up and the bytes do not verify.
    BadSignature,
}

impl std::fmt::Display for Unattributed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unattributed::NoSignature => write!(f, "no signature was published for this entry"),
            Unattributed::KeyNotInPeerId { peer_id } => {
                write!(
                    f,
                    "{peer_id} does not carry its own key, so we cannot check"
                )
            }
            Unattributed::SignatureUnreadable { detail } => {
                write!(f, "the signature does not decode: {detail}")
            }
            Unattributed::WrongTarget { target, entry } => write!(
                f,
                "the signature covers {} and this entry is {}",
                target.to_hex(),
                entry.to_hex()
            ),
            Unattributed::SignerIsNotTheAuthor => {
                write!(f, "the signature names a signer who is not the author")
            }
            Unattributed::BadSignature => write!(f, "the signature does not verify"),
        }
    }
}

/// **The whole of `FEED-R4`, as one pure function.**
///
/// Pure and native, for the reason every decision in this repo that matters is:
/// the only alternative is reaching it through a projection, a temp directory
/// and an async pump, and then every combination of *(peer id form × signature
/// present × target × signer × bytes)* costs a publish.
///
/// `signature` is `None` when nothing is published at the invariant pointer —
/// which is `FEED-R4`'s named case and **not** an error the caller should have
/// converted into one first.
///
/// ⭐ **A SECOND convention now depends on this function** (2026-11-03):
/// `PROPOSAL-APP-CONVENTION-APPLICATION` **R13** is the same shape with a
/// different noun — *(publisher, release entity's hash, detached signature at
/// `/{publisher}/system/signature/{hex}`)* — and
/// `domain::apps::foreign::ExchangeDisposition` (the app) is built on it rather than on
/// a second implementation of signature checking. ⚠ **So do not narrow this
/// to the feed**: the parameter is `author` because the feed named it that, and
/// the thing it means is *the identity the artifact says it is by*. The one
/// thing R13 adds is a **second question** — it governs *adopting* as well as
/// *presenting* — which lives at the caller, not here.
pub fn attribute(author: &str, entry_hash: &Hash, signature: Option<&Entity>) -> Attribution {
    let Some(sig_entity) = signature else {
        return Attribution::Unattributed(Unattributed::NoSignature);
    };
    let sig = match entity_types::SignatureData::from_entity(sig_entity) {
        Ok(s) => s,
        Err(e) => {
            return Attribution::Unattributed(Unattributed::SignatureUnreadable {
                detail: format!("{e:?}"),
            })
        }
    };
    if sig.target != *entry_hash {
        return Attribution::Unattributed(Unattributed::WrongTarget {
            target: sig.target,
            entry: *entry_hash,
        });
    }

    // The author's key, out of the author's peer id. See the module doc — no
    // second fetch, and a peer id that does not carry one is its own answer
    // rather than a failure.
    let pid = entity_crypto::PeerId::from(author.to_string());
    let Some((pubkey, key_type_byte)) = pid.derive_public_key() else {
        return Attribution::Unattributed(Unattributed::KeyNotInPeerId {
            peer_id: author.to_string(),
        });
    };
    let Ok(key_type) = entity_crypto::KeyType::from_byte(key_type_byte) else {
        return Attribution::Unattributed(Unattributed::KeyNotInPeerId {
            peer_id: author.to_string(),
        });
    };

    // The cross-check, before the cryptography: does the signature name the
    // author's identity? A signature lifted from another entry by another author
    // can still verify against ITS OWN key, so the question "is this the author's
    // signature" is not answered by `verify` alone.
    let identity = entity_types::PeerData {
        public_key: pubkey.clone(),
        key_type: key_type_name(key_type).to_string(),
    };
    let expected_signer = match identity.to_entity() {
        Ok(e) => e.content_hash,
        // Our own encoder failing is not the publisher's defect, but there is no
        // outcome that says so and inventing one for an unreachable branch is
        // worse than folding it into "we could not check".
        Err(_) => {
            return Attribution::Unattributed(Unattributed::KeyNotInPeerId {
                peer_id: author.to_string(),
            })
        }
    };
    if sig.signer != expected_signer {
        return Attribution::Unattributed(Unattributed::SignerIsNotTheAuthor);
    }

    match entity_crypto::verify_for_key_type(
        key_type,
        &pubkey,
        &entry_hash.to_bytes(),
        &sig.signature,
    ) {
        Ok(()) => Attribution::Signed,
        Err(_) => Attribution::Unattributed(Unattributed::BadSignature),
    }
}

/// The `key_type` string a `system/peer` entity carries — **the kernel's
/// `KeyType::label()`**, which carries V7 §3.5's v7.66 pin in its own doc.
///
/// ⚠ **This function's doc used to say it "mirrors `RootProjector::algorithm`
/// rather than re-deriving", and it did not** — it was a second, independent
/// match over the same three arms, and the two disagreed on
/// `ExperimentalTest` (that one wrote `"ed25519"` through a wildcard). *A
/// comment claiming a factoring is not the factoring*, and the tell is the one
/// AGENTS.md gives: ask which module would have to change if the shared thing
/// changed. The answer was "both, independently", which is the definition of the
/// drift it claimed to avoid.
fn key_type_name(k: entity_crypto::KeyType) -> &'static str {
    k.label()
}
