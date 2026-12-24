//! `chat <rooms|group|shared|join|send>` — group conversations (`APP-CONVENTION-CHAT` §6 `closed`), on
//! the shell's peer.
//!
//! **Each sub-op calls the SAME typed op the Chat window calls** (D2): `entity_sdk_chat::room` to hold,
//! find and list a room, `records::send` to write a message. This file parses a line and prints the
//! typed answer.
//!
//! ```text
//! chat rooms                               the rooms this peer holds: id, title, members
//! chat group <peer> [peer…] [-t title…]    start a room with these peers; every member may read its genesis
//! chat shared <peer>                       the rooms that peer shared with this one
//! chat join <peer>/<id>                    hold a room that peer shared: our side shared, theirs kept
//! chat send <id> <text…>                   write a message into a conversation (a room or a 1:1)
//! ```

use entity_sdk_chat::records::{self, Conversation};
use entity_sdk_chat::room::{self, Refusal};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use tokio::sync::mpsc;

use crate::binding::PeerBinding;
use crate::result::{DispatchChunk, ShellError, VerbOutput};
use crate::runtime::BoxFuture;
use crate::shell::Shell;

const USAGE: &str = "chat: usage: chat <rooms|group|shared|join|send> [args...]";

/// The sub-ops, for `help` and the router.
pub const SUB_OPS: &[&str] = &["rooms", "group", "shared", "join", "send"];

/// Verb-parser (§8.1): the sub-op router.
pub fn chat<S>(
    shell: &Shell,
    args: &[&str],
    binding: &dyn PeerBinding,
    spawn: S,
) -> Result<VerbOutput, ShellError>
where
    S: FnOnce(BoxFuture<'static, ()>),
{
    let (sub, rest) = args.split_first().ok_or_else(|| ShellError::usage(USAGE))?;
    let me = shell.peer_id().to_string();
    let handle = binding
        .dispatch_handle(&me)
        .map_err(|e| ShellError::dispatch(format!("chat {sub}: {e}")))?;
    match *sub {
        "rooms" => {
            if !rest.is_empty() {
                return Err(ShellError::usage("chat rooms: usage: chat rooms"));
            }
            Ok(streamed(
                "chat rooms".into(),
                Box::pin(rooms(handle, me)),
                spawn,
            ))
        }
        "group" => {
            let (peers, title) = group_args(rest)?;
            Ok(streamed(
                format!("chat group {}", peers.join(" ")),
                Box::pin(group(handle, me, peers, title)),
                spawn,
            ))
        }
        "shared" => {
            let [peer] = rest else {
                return Err(ShellError::usage("chat shared: usage: chat shared <peer>"));
            };
            let peer = peer.trim_matches('/').to_string();
            Ok(streamed(
                format!("chat shared {peer}"),
                Box::pin(shared(handle, me, peer)),
                spawn,
            ))
        }
        "join" => {
            let Some((peer, id)) = rest
                .first()
                .filter(|_| rest.len() == 1)
                .and_then(|r| r.trim_start_matches('/').split_once('/'))
                .filter(|(p, i)| !p.is_empty() && !i.is_empty() && !i.contains('/'))
            else {
                return Err(ShellError::usage("chat join: usage: chat join <peer>/<id>"));
            };
            let (peer, id) = (peer.to_string(), id.to_string());
            Ok(streamed(
                format!("chat join {peer}/{id}"),
                Box::pin(join(handle, me, peer, id)),
                spawn,
            ))
        }
        "send" => {
            let [id, words @ ..] = rest else {
                return Err(ShellError::usage(
                    "chat send: usage: chat send <id> <text...>",
                ));
            };
            let body = words.join(" ");
            if body.trim().is_empty() {
                return Err(ShellError::usage(
                    "chat send: usage: chat send <id> <text...>",
                ));
            }
            let id = id.to_string();
            Ok(streamed(
                format!("chat send {id}"),
                Box::pin(send(handle, me, id, body)),
                spawn,
            ))
        }
        other => Err(ShellError::usage(format!(
            "chat: unknown sub-op '{other}' — {USAGE}"
        ))),
    }
}

/// `group`'s words: `<peer> [peer…] [-t title…]`.
fn group_args(rest: &[&str]) -> Result<(Vec<String>, Option<String>), ShellError> {
    let usage =
        || ShellError::usage("chat group: usage: chat group <peer> [peer...] [-t title...]");
    let (peers, title) = match rest.iter().position(|w| *w == "-t") {
        Some(at) => (&rest[..at], Some(rest[at + 1..].join(" "))),
        None => (rest, None),
    };
    if peers.is_empty() || title.as_deref().is_some_and(|t| t.trim().is_empty()) {
        return Err(usage());
    }
    Ok((
        peers
            .iter()
            .map(|p| p.trim_matches('/').to_string())
            .collect(),
        title,
    ))
}

fn members_line(room: &Conversation) -> String {
    room.initial_participants.join(", ")
}

fn refusal(r: Refusal) -> String {
    match r {
        Refusal::NotClosed => {
            "only a closed room can be held (invite and open need EXTENSION-ROLE)".into()
        }
        Refusal::NotAMember => "this peer is not in that room".into(),
        Refusal::NoOtherMember => "a room needs someone else in it".into(),
        Refusal::NotShared => "that peer has not shared that room with this one".into(),
        Refusal::NotAnswered(kind) => format!("that peer did not answer ({kind})"),
        Refusal::NotWritten(what) => format!("{what} was not written; run it again"),
    }
}

async fn rooms(handle: DispatchHandle, me: String) -> Result<String, String> {
    let held = room::held_rooms_awaited(&handle, &me)
        .await
        .map_err(String::from)?;
    if held.is_empty() {
        return Ok("this peer holds no rooms".into());
    }
    Ok(held
        .iter()
        .map(|(id, r)| {
            format!(
                "{id}  {}\n  members: {}",
                r.title.as_deref().unwrap_or("(untitled)"),
                members_line(r)
            )
        })
        .collect::<Vec<_>>()
        .join("\n"))
}

async fn group(
    handle: DispatchHandle,
    me: String,
    peers: Vec<String>,
    title: Option<String>,
) -> Result<String, String> {
    let mut genesis = Conversation::room(me.clone(), peers, records::now_ms());
    if let Some(t) = title {
        genesis = genesis.titled(t);
    }
    let title = genesis
        .title
        .as_ref()
        .map(|t| format!("  {t}"))
        .unwrap_or_default();
    let members = members_line(&genesis);
    let id = room::hold(handle, me, genesis, records::now_ms())
        .await
        .map_err(refusal)?;
    Ok(format!(
        "← room {id}{title}\n  members: {members}\n  each member finds it with `chat shared <this peer>`, and joins with `chat join`"
    ))
}

async fn shared(handle: DispatchHandle, me: String, peer: String) -> Result<String, String> {
    let rooms = room::rooms_shared_with(&handle, &peer, &me)
        .await
        .map_err(|e| e.to_string())?;
    if rooms.is_empty() {
        return Ok(format!("{peer} has shared no rooms with this peer"));
    }
    Ok(rooms
        .iter()
        .map(|s| {
            format!(
                "{}/{}  {}\n  members: {}",
                s.from,
                s.conversation_id,
                s.room.title.as_deref().unwrap_or("(untitled)"),
                members_line(&s.room)
            )
        })
        .collect::<Vec<_>>()
        .join("\n"))
}

async fn join(
    handle: DispatchHandle,
    me: String,
    peer: String,
    id: String,
) -> Result<String, String> {
    let room = room::join(handle, peer, me, id.clone(), records::now_ms())
        .await
        .map_err(refusal)?;
    Ok(format!(
        "← joined {id}{}\n  members: {}",
        room.title
            .as_ref()
            .map(|t| format!("  {t}"))
            .unwrap_or_default(),
        members_line(&room)
    ))
}

async fn send(
    handle: DispatchHandle,
    me: String,
    id: String,
    body: String,
) -> Result<String, String> {
    let (path, entity) = records::compose(&me, &id, &body, records::now_ms())
        .ok_or_else(|| "nothing to send".to_string())?;
    handle
        .put(path.clone(), entity)
        .await
        .map_err(|e| e.to_string())?;
    Ok(format!("← sent {path}"))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_takes_peers_then_a_title_of_several_words() {
        assert_eq!(
            group_args(&["PB", "PC", "-t", "Weekend", "plans"]).unwrap(),
            (
                vec!["PB".to_string(), "PC".to_string()],
                Some("Weekend plans".to_string())
            )
        );
        assert_eq!(
            group_args(&["/PB/"]).unwrap(),
            (vec!["PB".to_string()], None)
        );
        assert!(group_args(&[]).is_err(), "nobody to talk to");
        assert!(group_args(&["-t", "x"]).is_err(), "a title and nobody");
        assert!(group_args(&["PB", "-t"]).is_err(), "an empty title");
    }
}
