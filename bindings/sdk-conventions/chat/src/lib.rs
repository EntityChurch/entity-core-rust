//! **Keeping a conversation current** (`APP-CONVENTION-CHAT`), on whichever of a person's peers is
//! running (`DESIGN-2026-12-08-j` §7, `B-341` step 2).
//!
//! The kind ([`kept::ConversationKind`]: which records declare a kept conversation, and the pass the
//! shared duty runs for each) and the pass itself ([`current`]: one member's messages through the
//! SDK's one entry point, held where the Chat window reads). A package of its own since slice 2c; the
//! conversation's SHARE stays with shares (`files-host::share::conversation`).

/// A kept conversation's pass: one member's messages through the entry point.
pub mod current;
/// ⭐ A kept conversation as a kind of kept subject.
pub mod kept;
