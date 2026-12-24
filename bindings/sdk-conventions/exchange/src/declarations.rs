//! ⭐⭐ **The kept set, derived** — `DESIGN-2026-12-07-g` §4, as corrected by §12, with the kinds moved
//! out to their own packages (`DESIGN-2026-12-08-j` §3, `B-341` 1c), and the loop itself into the SDK.
//!
//! DX §6.6: *intent is a durable declaration with a withdrawal act.* We mint none: **each kind says
//! which records the person already wrote declare it** ([`KeptKind::declared`](entity_sdk::keep::KeptKind::declared)),
//! read where they are written and withdrawn by the act that removes them. This module knows no kind:
//!
//! | kind | its package | declaration | withdrawn by |
//! |---|---|---|---|
//! | `feed` | `feed-host::kept` | a follow, `feed-follows/{author}` | unfollow |
//! | `folder` | `files-host::kept` | a folder member, `folder-members/{folder}/{remote}` | stop syncing |
//! | `conversation` | `chat-host::kept` | a conversation keep (`B-333`) | stop keeping |
//! | `app-catalog` | the page (`domain::kept`), until the apps' records are a package's | an adoption | removing the app |
//!
//! **This is the population** (`AP77`): the peers kept in reach are [`reach_set`] of it, never the open
//! windows or the recent clicks (D3).
//!
//! ⭐ **The types are the SDK's** (`entity_sdk::keep`, `B-345`); the table above is which of OUR
//! packages declares each kind.

pub use entity_sdk::keep::{reach_set, Declarations, Kept, KeptSubject};
