//! **What this peer keeps current, and (from slice 3b) the duty that keeps it**
//! — `DESIGN-2026-12-07-g` §4–§6 and §12, `B-323`.
//!
//! ⭐ **It knows no kind** (`DESIGN-2026-12-08-j`): each kind is a [`kept_current::KeptKind`] in its own
//! package, and `files-host` and `feed-host` name this crate, never the reverse.
//!
//! A package because B keeps things current for the person too
//! (`REFERENCE-SUBSTRATE-COMPOSITIONS` §9.1 item 11): the page and B read the
//! same declarations through the same port. It drives `files-host`; `files-host`
//! never names it.

/// ⭐ The kept set: derived from the declarations the person already made, never
/// from open windows (DX §6.6, `AP77`).
pub mod declarations;

/// ⭐ A kind's doorbell: a remote subscription whose ring raises one subject (`B-294`; every kind since
/// `B-358`).
pub mod doorbell;

/// ⭐ The duty that keeps the kept set current: triggers, self-spacing and one
/// status per subject. The kinds are the host's ([`kept_current::Keeper`]).
pub mod kept_current;

pub mod tree;
