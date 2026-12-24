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
//!
//! **Not here yet:** a version's bundle name and listing (`FILE-BUNDLE` §2.2, §2.4), bundles (§4.2) and
//! contributions (§6).

pub mod commit;
pub mod create;
pub mod log;
pub mod offer;
pub mod records;
