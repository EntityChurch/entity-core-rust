//! ⭐ **The host fetches a step's image** (RUNNER §2's first MUST: *the host fetches every byte by
//! name*, and a runner reads nothing the run does not hand it). The podman driver runs with
//! `--pull=never`, so an image the host does not hold is a start failure there; this is the act
//! before it that makes the image held, and the driver's flags are unchanged.
//!
//! **Two kinds of image, two roads** (BUILD-FILE D3e):
//!
//! - **An image the build does not make**, named by digest ([`Images::ensure`]): held, else pulled
//!   from `[image] pull` as `<repository>@<digest>`. The digest is the name and the runtime checks it,
//!   so a repository is trusted for nothing but having the bytes. A file that names no `pull` is held
//!   to what the host has, and a host that does not hold it refuses the step and says what to name.
//! - ⭐⭐ **An image the build makes** is another step's output, an OCI image layout
//!   ([`Images::load_layout`], §5): every blob checked against its digest, loaded **uncompressed** so
//!   the manifest digest does not move, and the step runs on that digest. **Nothing is compared with a
//!   digest written anywhere**: the host runs on the image its own image step built, and the run
//!   records which (D7b: only a press asked to reproduce fails on a difference).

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
}

impl Obtained {
    /// One line for a log or a record: how the image came to be here.
    pub fn describe(&self, written: &str) -> String {
        match self {
            Obtained::Held => format!("the image {written} was held here"),
            Obtained::Pulled(r) => format!("pulled the image {r}"),
        }
    }
}

/// ⭐ **An image layout loaded** ([`Images::load_layout`]): the manifest digest the step runs on, and
/// whether the host held it already or loaded it from the layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded {
    pub digest: String,
    pub was_held: bool,
}

/// ⭐ **Make the image a step names held on this host** — the host's half of RUNNER §2. One
/// implementation per container runtime; podman's is [`crate::podman::PodmanImages`].
#[async_trait::async_trait]
pub trait Images: Send + Sync {
    /// Is `digest` held here now? Nothing is fetched.
    async fn holds(&self, digest: &str) -> Result<bool, String>;

    /// `digest` held, else pulled from `from.pull`. `Err` names each road tried and why it did not
    /// give the image.
    async fn ensure(
        &self,
        ctx: &PeerContext,
        digest: &str,
        from: &ImageFrom,
    ) -> Result<Obtained, String>;

    /// ⭐ **BUILD-FILE §5: the image in the OCI layout `layout`** (a bundle this host holds, another
    /// step's output): its index lists one manifest; that manifest's blob, its config's and every
    /// layer's are present and hash to their digests (a failure names the blob); and it is loaded
    /// without recompressing a layer, so the digest answered is the layout's own.
    async fn load_layout(&self, ctx: &PeerContext, layout: &Hash) -> Result<Loaded, String>;
}
