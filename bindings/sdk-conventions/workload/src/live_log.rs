//! ⭐ **A run's live log** (WORKLOAD §3.6): *"an append log at `host/workload/{name}/runs/{id}/log`
//! while the run runs, watched as a process's output is; at the end its retained bytes are named
//! once as `log`."*
//!
//! The driver writes the console to the run's log file (§3.6's retained bytes, one blob at the end);
//! this follows that file and appends what it grew by to the append log, so a reader sees a run as it
//! prints, through the same tree reads and subscriptions it uses for the run record. **Any driver**:
//! nothing here knows how the file is written.
//!
//! ⛔ **A view, never a cause**: a live log that cannot be opened or bound stops being written, says
//! so once, and the run goes on. Its retained log is what a run is judged by.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ciborium::Value;
use entity_sdk::PeerContext;
use entity_sdk_append_log::{self as append_log, Cut, Flush, Log, Overflow, Retain, Tags};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use crate::records::{log_item, TYPE_LOG_HEAD, TYPE_LOG_PAGE};

/// How often the log file is followed while the run runs.
pub(crate) const FOLLOW_EVERY: Duration = Duration::from_millis(250);

/// A page closes at 32 KiB, or half a second after its first item (rule 4): a person watching sees
/// output within about a second of its being printed.
const CUT: Cut = Cut {
    max_bytes: 32 * 1024,
    max_ms: 500,
};

/// What a reader arriving late can still read: the last 2 MiB. The whole log is the run's `log` once
/// it has ended, so nothing a person needs is held only here.
const RETAIN: Retain = Retain {
    max_bytes: 2 * 1024 * 1024,
    overflow: Overflow::DropOldest,
};

/// One item at most this large, so a page stays near the cut however much a tick read.
const ITEM_MAX: usize = 16 * 1024;

fn tags() -> Tags {
    Tags {
        head: TYPE_LOG_HEAD.into(),
        page: TYPE_LOG_PAGE.into(),
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) struct LiveLog {
    /// Absolute, no trailing `/`: `/{peer}/host/workload/{name}/runs/{id}/log`.
    at: String,
    log: Log,
    /// How much of the file has been appended.
    offset: u64,
    /// Stopped after a write failed: the run goes on without it.
    stopped: bool,
}

impl LiveLog {
    /// Open the log (rule 10: a head before anything else), so a reader handed the run finds one.
    pub(crate) async fn open(peer: &PeerContext, at: String) -> LiveLog {
        let log = Log::new(CUT, Some(RETAIN));
        let mut live = LiveLog {
            at,
            log,
            offset: 0,
            stopped: false,
        };
        let opened = live.log.open(now_ms());
        live.bind(peer, &[opened]).await;
        live
    }

    /// Append what the file at `path` grew by since the last call, and close a page whose time is up.
    pub(crate) async fn follow(&mut self, peer: &PeerContext, path: &Path) {
        if self.stopped {
            return;
        }
        let grown = read_from(path, self.offset).await;
        self.offset += grown.len() as u64;
        self.append(peer, &grown).await;
        if let Some(due) = self.log.due(now_ms()) {
            self.bind(peer, &[due]).await;
        }
    }

    /// The last of the file, then the end (rule 6): the head says `ended` and carries `end`.
    pub(crate) async fn end(mut self, peer: &PeerContext, rest_of: Option<&[u8]>, end: Value) {
        if let Some(bytes) = rest_of {
            let from = (self.offset as usize).min(bytes.len());
            self.append(peer, &bytes[from..]).await;
        }
        if self.stopped {
            return;
        }
        if let Ok(flushes) = self.log.end(end, now_ms()) {
            self.bind(peer, &flushes).await;
        }
    }

    async fn append(&mut self, peer: &PeerContext, bytes: &[u8]) {
        for chunk in bytes.chunks(ITEM_MAX) {
            if self.stopped {
                return;
            }
            // `DropOldest` never pauses, and nothing pushes after `end`.
            if let Ok(Ok(flushes)) = self.log.push(log_item(chunk), now_ms()) {
                self.bind(peer, &flushes).await;
            }
        }
    }

    async fn bind(&mut self, peer: &PeerContext, flushes: &[Flush]) {
        for f in flushes {
            if self.stopped {
                return;
            }
            if let Err(e) = append_log::bind(peer, &self.at, &tags(), f).await {
                tracing::warn!(log = %self.at, "host/workload: the live log stops here: {e}");
                self.stopped = true;
            }
        }
    }
}

/// The bytes of the file at `path` from `offset` on; none when it does not exist yet.
async fn read_from(path: &Path, offset: u64) -> Vec<u8> {
    let Ok(mut f) = tokio::fs::File::open(path).await else {
        return Vec::new();
    };
    if f.seek(std::io::SeekFrom::Start(offset)).await.is_err() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let _ = f.read_to_end(&mut out).await;
    out
}
