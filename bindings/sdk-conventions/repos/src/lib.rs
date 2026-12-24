//! **A repository** (`APP-CONVENTION-REPOS` DRAFT 5 + Amendments 3 and 4): a revision-versioned
//! prefix, and the records beside it that the revision extension leaves to a convention — who made a
//! version, what they said about it, and what the prefix is called.
//!
//! - [`records`] — the repository, commit, catalog, log and listing records, and their keys.
//! - [`commit`] — minting a commit or listing record with its detached signature, and reading one
//!   back as attributed, unattributed or refused (§3.3.1).
//! - [`offer`] — whether an offered head is newer or only different (§3.2.1), by the DAG.
//! - [`log`] — putting a version at the front of the paged log (§5.1).
//! - [`create`] — creating a repository and committing to one on the peer that holds it (§13.3).
//! - [`bundle`] — binding a file bundle under the prefix exactly, and reading a version back as one
//!   with its bundle name (§2.2, §7).
//! - [`read`] — a publisher's catalog, a repository's head and its log, each commit attributed or not,
//!   read live through a `TreeSource`.
//! - [`live`] — a version's files and a file's bytes, from the author over the link (§4.1).
//! - [`serve`] — `app/repos` `get-request`: a file's bytes, through the file (CONTENT §4.1).
//! - [`dir`] — native: committing a directory on the peer whose disk holds it (§2.2).
//!
//! **Not here yet:** a version's listing (`FILE-BUNDLE` §2.4 has no writer), bundles (§4.2) and
//! contributions (§6).

pub mod bundle;
pub mod commit;
pub mod create;
#[cfg(not(target_arch = "wasm32"))]
pub mod dir;
pub mod live;
pub mod log;
pub mod offer;
pub mod read;
pub mod records;
pub mod serve;
