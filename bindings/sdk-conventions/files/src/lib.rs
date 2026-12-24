//! **The folder loop as a package** — `APP-CONVENTION-FILES` Am. 10's host
//! behaviour, written once and run by the page (both arms) and by B
//! (`DESIGN-2026-11-27-j` §6 S3).
//!
//! Every leg is written against `DispatchHandle` or nothing at all, and the
//! folder's kind under the duty ([`kept::FolderKind`], `B-358`) against [`port::HostPeer`] (S4.1). B's side of
//! the port is one impl over its `PeerContext` (S4.2); the page's is the app's,
//! over its `Peers` façade. What takes a `WriterHandle`, a window watch or the app's
//! words is still in the app, which re-exports each module at its old path.

/// Byte sizes: the in-memory ceiling on a file held whole, and how a size reads.
pub mod bytes;
/// A line diff of two texts, for showing a person what differs (`B-136`).
pub mod line_diff;
/// ⭐ The port and the spawner are the host's, in `host-port` (`DESIGN-2026-12-08-j`); re-exported at
/// their old paths.
pub use entity_sdk_port::{port, spawn};
/// A blob over the content store, answered synchronously when the store can.
pub mod blob;
/// A blob's closure read awaited through the dispatch handle, for a synchronous resolver after it.
pub mod closure;

/// A file's bytes, offered and held (`B-153`).
pub mod file_offer;
/// Keep a folder current from each of its members: `pull` plus a byte pass (`B-122`).
pub mod folder_sync;
/// `app/folder-sync:join`: ask a peer to join a folder; it writes its own records (PROVISIONAL).
pub mod join_handler;
/// ⭐ A kept folder, as a kind of kept subject (`DESIGN-2026-12-08-j`). A kept conversation is
/// `chat-host`'s.
pub mod kept;
/// ⭐ Which peers this peer pulls each folder from: one record per `(folder, remote)`,
/// the same id at both ends (`DESIGN-2026-11-27-s`, FILES A6-1/A7).
pub mod members;
/// The person's folders at the convention's address (`APP-CONVENTION-FILES`).
pub mod person_files;
/// Shares: what is offered to whom, and its withdrawal.
pub mod share;
