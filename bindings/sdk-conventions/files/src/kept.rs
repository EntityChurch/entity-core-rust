//! ⭐ **A kept folder is a kept subject** — its [`KeptKind`], the same on every host
//! (`DESIGN-2026-12-08-j` §3). A kept conversation is `chat-host`'s since `B-341` 2c.
//!
//! **It has no pass under `KeptCurrent`, stated so it is not read as missing:** a folder is kept by its
//! own duty, [`KeptSync`](crate::folder_sync::KeptSync), whose FILES rules (the pull, the byte pass,
//! the doorbell) stay inside it (`DESIGN-2026-12-07-g` §5.1). It is still declared here, so it is in the
//! kept set, and so in reach (`reach_set`), and a link opening to a member is that duty's event.

use entity_sdk::exchange::{LocalBoxFuture, Trigger};
use entity_sdk_convention::app_paths::{self, CONVENTION_NS};
use entity_sdk_exchange::declarations::{Kept, KeptSubject};
use entity_sdk_exchange::kept_current::{HostPorts, KeptKind, Status};
use entity_sdk_port::port::HostPeer;

/// The folder kind's name.
pub const FOLDER: &str = "folder";

/// The kept subject for `folder`, pulled from `member`.
pub fn folder_subject(folder: &str, member: &str) -> KeptSubject {
    KeptSubject::new(FOLDER, format!("{folder}/{member}"), member)
}

/// A folder, pulled from each of its members: FILES, shared.
pub struct FolderKind;

impl KeptKind<HostPorts> for FolderKind {
    fn kind(&self) -> &'static str {
        FOLDER
    }

    fn declaration_prefixes(&self, me: &str) -> Vec<String> {
        vec![app_paths::folder_members_prefix(CONVENTION_NS, me)]
    }

    /// Every member record: one subject per `(folder, member)`.
    fn declared(&self, port: &dyn HostPeer) -> Vec<Kept> {
        let me = port.peer_id();
        crate::members::list_members(port, &me)
            .into_iter()
            .map(|(folder, member)| Kept {
                subject: folder_subject(&folder, &member),
                declared_at: app_paths::folder_member_path(CONVENTION_NS, &me, &folder, &member),
            })
            .collect()
    }

    /// `KeptSync` is the folder's duty.
    fn pass(
        &self,
        _: &dyn HostPeer,
        _: &Kept,
        _: Trigger,
        _: f64,
    ) -> Option<LocalBoxFuture<'static, Status>> {
        None
    }
}
