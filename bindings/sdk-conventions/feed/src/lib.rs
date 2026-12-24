//! **Reading a feed** (`APP-CONVENTION-FEED`), for whichever of a person's peers is running
//! (`DESIGN-2026-12-07-g` §13, B-324).
//!
//! The records (`records`), the reader over any source (`read`), and the three legs: the author live
//! (`peer`), the author's published tree (`origin`), a gatherer's mirror (`mirror`, read through
//! `origin`). `route` is which legs a read may take. Moved out of the app (slice 4c) so B keeps a
//! followed feed with no page; the app re-exports each at its old path.

pub mod body;
pub mod current;
pub mod gatherers;
/// ⭐ Following someone as a kind of kept subject (`DESIGN-2026-12-08-j`).
pub mod kept;
pub mod mirror;
pub mod origin;
/// ⭐ A peer names itself: its alias for itself at `system/peer/self/alias` (core `-A` draft; browser-rust B-441).
pub mod profile;
pub mod read;
pub mod records;
pub mod route;
