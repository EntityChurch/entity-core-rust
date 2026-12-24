//! ⭐ **The host fetches a step's image** (RUNNER §2's first MUST: *the host fetches every byte by
//! name*, and a runner reads nothing the run does not hand it). The podman driver runs with
//! `--pull=never`, so an image the host does not hold is a start failure there; this is the act
//! before it that makes the image held, and the driver's flags are unchanged.
//!
//! **What is tried, in order** ([`Images::ensure`]), from the build file's `[image]`
//! ([`crate::manifest::ImageFrom`]):
//!
//! 1. **Held**: the digest the stack names, by any local reference. Nothing fetched.
//! 2. **`pull`**: `<repository>@<digest>`. The digest is the name and the runtime checks it, so a
//!    repository is trusted for nothing but having the bytes.
//! 3. **`containerfile`**: built from the version being built, its root the context. ⚠ **A build is
//!    not a fetch by name**: the image it makes may have another digest than the one written
//!    (a package index moved, another host's settings), so [`Obtained::Built`] carries the digest
//!    the step then runs on, and the run records it (RUNNER 18.5: *a reader comparing two records
//!    sees whether their images differed*). A step on such an image was already `hermetic: false`
//!    (RUNNER 12.6), so nothing it claims changes.
//!
//! A build file that names neither is held to the first, as before: a host that does not hold the
//! image refuses the step and says what the file could name.

use entity_hash::Hash;
use entity_sdk::PeerContext;

use crate::manifest::ImageFrom;

/// How the host came to hold the image a step runs on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Obtained {
    /// The digest the stack names was held already.
    Held,
    /// Pulled as this reference; the runtime checked the digest.
    Pulled(String),
    /// Built from the version's recipe: the recipe's path in the version, and the digest it made.
    Built {
        containerfile: String,
        digest: String,
    },
}

impl Obtained {
    /// The digest the step runs on: `written`, unless a build made another.
    pub fn digest<'a>(&'a self, written: &'a str) -> &'a str {
        match self {
            Obtained::Built { digest, .. } => digest,
            _ => written,
        }
    }

    /// One line for a log or a record: how the image came to be here.
    pub fn describe(&self, written: &str) -> String {
        match self {
            Obtained::Held => format!("the image {written} was held here"),
            Obtained::Pulled(r) => format!("pulled the image {r}"),
            Obtained::Built {
                containerfile,
                digest,
            } if digest == written => {
                format!("built the image {digest} from `{containerfile}`")
            }
            Obtained::Built {
                containerfile,
                digest,
            } => format!(
                "the image {written} is not held here; built {digest} from `{containerfile}` \
                 and ran on that"
            ),
        }
    }
}

/// ⭐ **Make the image a step names held on this host** — the host's half of RUNNER §2 for an image
/// named by digest. One implementation per container runtime; podman's is
/// [`crate::podman::PodmanImages`].
#[async_trait::async_trait]
pub trait Images: Send + Sync {
    /// Is `digest` held here now? Nothing is fetched.
    async fn holds(&self, digest: &str) -> Result<bool, String>;

    /// `digest` held, else pulled from `from.pull`, else built from `from.containerfile` in the
    /// version whose bundle is `version` (held by this host). `Err` names each road tried and why it
    /// did not give the image.
    async fn ensure(
        &self,
        ctx: &PeerContext,
        digest: &str,
        from: &ImageFrom,
        version: &Hash,
    ) -> Result<Obtained, String>;
}
