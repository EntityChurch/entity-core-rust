//! **§5.1 — the log is a bounded head plus key-addressed pages**, and the writer's one act on it:
//! put a new version at the front.
//!
//! Pages are addressed by key, never chained, renumbered, merged or compacted; a producer never emits
//! an unbounded page. **The page size is ours** ([`PAGE_VERSIONS`]) and no reader assumes it. And the
//! log is never the authority (§5.2): a reader that cannot fetch it walks `parents`.

use entity_entity::Entity;
use entity_hash::Hash;

use crate::records::{log_head_key, log_page_key, LogHead, LogPage, RepoError, RepoId};

/// How many versions this writer puts on one page before opening the next. Ours, not the
/// convention's: §5.1 names no size, and a reader assumes none.
pub const PAGE_VERSIONS: usize = 64;

/// The writes that put `version` at the front of the log: the current page (or a new one when it is
/// full, or none exists), then the head. `head` and `page` are what is bound now — `page` the one
/// `head.current` names. A version already on the current page writes nothing.
pub fn append(
    repo: &RepoId,
    head: Option<&LogHead>,
    page: Option<&LogPage>,
    version: Hash,
    now_ms: u64,
) -> Result<Vec<(String, Entity)>, RepoError> {
    if let (Some(h), Some(p)) = (head, page) {
        if p.page != h.current {
            return Err(RepoError::PageIsNotTheKey {
                key: h.current,
                page: p.page,
            });
        }
        if p.versions.contains(&version) {
            return Ok(Vec::new());
        }
    }
    let (number, mut versions, oldest) = match (head, page) {
        (Some(h), Some(p)) if p.versions.len() < PAGE_VERSIONS => {
            (h.current, p.versions.clone(), h.oldest)
        }
        (Some(h), _) => (h.current + 1, Vec::new(), h.oldest),
        (None, _) => (0, Vec::new(), 0),
    };
    // Newest first within the page.
    versions.insert(0, version);
    let page = LogPage {
        page: number,
        versions,
        updated_at: now_ms,
    };
    let head = LogHead {
        repo: repo.clone(),
        current: number,
        oldest,
        updated_at: now_ms,
    };
    Ok(vec![
        (log_page_key(repo, number), page.to_entity()?),
        (log_head_key(repo), head.to_entity()?),
    ])
}
