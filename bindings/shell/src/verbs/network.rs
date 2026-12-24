//! `network [peer]` — the peer network: every connected peer, by what it serves (browser-rust's Peer Network).
//!
//! **The SAME typed op the Peer Network window calls** (D2): `entity_sdk_peer_network::read` asks each peer for
//! its handler roster over the link, and `classify` says what that makes it. This file parses a line and prints
//! the typed answer.
//!
//! ```text
//! network            every connected peer: native access or a browser peer, and what it offers
//! network <peer>     one peer: its class, its offers, and every handler it serves with its operations
//! ```

use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_peer_network::{classify, describe, read, PeerClass};
use tokio::sync::mpsc;

use crate::alias;
use crate::binding::PeerBinding;
use crate::display;
use crate::result::{DispatchChunk, ShellError, VerbOutput};
use crate::runtime::BoxFuture;
use crate::shell::Shell;

const USAGE: &str = "network: usage: network [peer]";

/// Verb-parser (§8.1).
pub fn network<S>(
    shell: &Shell,
    args: &[&str],
    binding: &dyn PeerBinding,
    spawn: S,
) -> Result<VerbOutput, ShellError>
where
    S: FnOnce(BoxFuture<'static, ()>),
{
    let me = shell.peer_id().to_string();
    let handle = binding
        .dispatch_handle(&me)
        .map_err(|e| ShellError::dispatch(format!("network: {e}")))?;
    match args {
        [] => {
            let peers: Vec<(String, Option<String>)> = binding
                .connected_peers()
                .into_iter()
                .map(|pid| {
                    let label = binding.peer_label(&pid);
                    (pid, label)
                })
                .collect();
            Ok(streamed(
                "network".into(),
                Box::pin(every(handle, peers)),
                spawn,
            ))
        }
        [peer] => {
            let pid = alias::resolve_pid(peer, binding).map_err(ShellError::usage)?;
            Ok(streamed(
                format!("network {}", display::short_pid(&pid)),
                Box::pin(one(handle, pid)),
                spawn,
            ))
        }
        _ => Err(ShellError::usage(USAGE)),
    }
}

/// Every connected peer, native ones first: the ones that keep things when browsers close.
async fn every(
    handle: DispatchHandle,
    peers: Vec<(String, Option<String>)>,
) -> Result<String, String> {
    if peers.is_empty() {
        return Ok("no connected peers".into());
    }
    let mut rows: Vec<(u8, String)> = Vec::new();
    for (pid, label) in peers {
        let name = match label.filter(|l| !l.is_empty()) {
            Some(l) => format!("{}  \"{l}\"", display::short_pid(&pid)),
            None => display::short_pid(&pid),
        };
        let (rank, line) = match read(&handle, &pid).await {
            Ok(roster) => {
                let caps = classify(&roster);
                let rank = if caps.class == PeerClass::Native {
                    0
                } else {
                    1
                };
                (rank, format!("  {name}  {}", describe(&caps)))
            }
            Err(e) => (2, format!("  {name}  not known: {e}")),
        };
        rows.push((rank, line));
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(rows
        .into_iter()
        .map(|(_, l)| l)
        .collect::<Vec<_>>()
        .join("\n"))
}

/// One peer in full.
async fn one(handle: DispatchHandle, pid: String) -> Result<String, String> {
    let roster = read(&handle, &pid).await.map_err(|e| e.to_string())?;
    let caps = classify(&roster);
    let mut out = vec![format!("{}  {}", display::short_pid(&pid), describe(&caps))];
    for (binding, info) in &roster {
        out.push(format!("  {binding}  {}", info.operations.join(" ")));
    }
    Ok(out.join("\n"))
}

fn streamed<S>(
    echo: String,
    fut: BoxFuture<'static, Result<String, String>>,
    spawn: S,
) -> VerbOutput
where
    S: FnOnce(BoxFuture<'static, ()>),
{
    let (tx, rx) = mpsc::channel::<DispatchChunk>(2);
    let _ = tx.try_send(DispatchChunk::Dispatched(format!("→ {echo}")));
    spawn(Box::pin(async move {
        let chunk = match fut.await {
            Ok(text) => DispatchChunk::Complete(text),
            Err(e) => DispatchChunk::Failed(ShellError::dispatch(format!("✗ {echo} → {e}"))),
        };
        let _ = tx.send(chunk).await;
    }));
    VerbOutput::Dispatch(rx)
}
