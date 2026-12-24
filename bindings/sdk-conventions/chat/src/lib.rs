//! **Keeping a conversation current** (`APP-CONVENTION-CHAT`), on whichever of a person's peers is
//! running (`DESIGN-2026-12-08-j` §7, `B-341` step 2).
//!
//! The kind ([`kept::ConversationKind`]: which records declare a kept conversation, and the pass the
//! shared duty runs for each) and the pass itself ([`current`]: one member's messages through the
//! SDK's one entry point, held where the Chat window reads). A package of its own since slice 2c; the
//! conversation's SHARE stays with shares (`files-host::share::conversation`).

/// A kept conversation's pass: one member's messages through the entry point.
pub mod current;
/// ⭐ Keeping a conversation, authored: the keep record, `keep`/`stop_keeping`, and the default an open
/// applies.
pub mod keep;
/// ⭐ A kept conversation as a kind of kept subject.
pub mod kept;
/// ⭐⭐ The lobby room: a named `open` conversation, joined by a self-add, kept by following each
/// connected holder (`B-415`, CHAT DRAFT 3 §6a).
pub mod lobby;
/// ⭐ The records (message, conversation genesis, membership op, the roster fold) and the one write a
/// client makes: [`records::send`].
pub mod records;
/// ⭐ A group conversation: held, shared, found and joined (`B-415`).
pub mod room;
