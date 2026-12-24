//! Shared rows' fixture: a context that presents a **literal** grant (§7.1), for rows whose axis is
//! the filesystem, not authority. A row about §7.1 itself builds its own chain.

#![allow(dead_code)]

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope, ServeBound};
use entity_handler::{Handler, HandlerContext};
use entity_hash::Hash;
use entity_local_files::{LocalFilesHandler, HANDLER_PATTERN};

/// Every operation `host/filesystem` serves.
pub const OPERATIONS: &[&str] = &["read", "write", "list", "delete", "watch", "get-request"];

/// A root grant from a fresh identity naming `host/filesystem`, `/{peer}/host/filesystem` and
/// everything beneath it, and every operation, literally.
pub fn literal_grant(peer: &str) -> (CapabilityToken, entity_entity::Entity) {
    let kp = entity_crypto::Keypair::generate();
    let granter = kp.peer_entity().unwrap();
    let token = CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec![HANDLER_PATTERN.into()]),
            resources: PathScope::new(vec![
                format!("/{peer}/{HANDLER_PATTERN}"),
                format!("/{peer}/{HANDLER_PATTERN}/*"),
            ]),
            operations: IdScope::new(OPERATIONS.iter().map(|o| o.to_string()).collect()),
            peers: None,
            constraints: None,
            allowances: None,
        }],
        granter: Granter::single(granter.content_hash),
        grantee: Hash::compute("system/peer", &[1, 2, 3]),
        parent: None,
        created_at: 1,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    (token, granter)
}

/// `ctx` as a caller presenting [`literal_grant`], under the serve bound the dispatcher computes for
/// `h` (its declared `max_scope`).
pub fn literal(mut ctx: HandlerContext, h: &LocalFilesHandler, peer: &str) -> HandlerContext {
    let (token, granter) = literal_grant(peer);
    ctx.included.insert(granter.content_hash, granter);
    ctx.principal_capability = Some(token.clone());
    ctx.caller_capability = Some(token);
    ctx.serve_bound = Some(ServeBound::declared(
        h.max_scope().expect("a declared max_scope"),
    ));
    ctx.peer_root = false;
    ctx
}

/// [`literal`], with the ceiling read off a fresh handler's declared `max_scope` (for a row that
/// builds its context before it has the handler in hand).
pub fn literal_as(ctx: HandlerContext, peer: &str) -> HandlerContext {
    let h = fresh(peer);
    literal(ctx, &h, peer)
}

/// `ctx`'s presented grant (from [`literal`]) also reads `system/content` on this peer: for a
/// content-mode `write` whose blob is admitted by being bound and readable there (A-67 §15.5), which
/// on the caller's road asks the caller's own `get`.
pub fn reading_content(mut ctx: HandlerContext, peer: &str) -> HandlerContext {
    for token in [&mut ctx.principal_capability, &mut ctx.caller_capability] {
        token
            .as_mut()
            .expect("a literal context")
            .grants
            .push(GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/content".into()]),
                resources: PathScope::new(vec![format!("/{peer}/system/content/*")]),
                operations: IdScope::new(vec!["get".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            });
    }
    ctx
}

fn fresh(peer: &str) -> LocalFilesHandler {
    LocalFilesHandler::new(
        peer.to_string(),
        std::sync::Arc::new(entity_store::MemoryContentStore::new()),
        std::sync::Arc::new(entity_store::MemoryLocationIndex::new()),
        entity_local_files::OwnState::nothing_on_disk(),
    )
}

/// ⛔ **When this process is root, run the one row `row` again as uid 65534 and take its verdict**
/// (`true`: the caller returns). Root reads any mode, and `make test` runs as root in its
/// container, so a row that needs the OS to refuse would pass vacuously there. The child fails
/// rather than skip if it cannot drop.
#[cfg(unix)]
pub fn as_nobody(row: &str) -> bool {
    const AS_NOBODY: &str = "ENTITY_TEST_AS_NOBODY";
    const NOBODY: libc::uid_t = 65534;
    if unsafe { libc::geteuid() } != 0 || std::env::var_os(AS_NOBODY).is_some() {
        return false;
    }
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
    cmd.args([row, "--exact", "--test-threads=1", "--nocapture"])
        .env(AS_NOBODY, "1")
        .env("TMPDIR", "/tmp");
    unsafe {
        cmd.pre_exec(|| {
            if libc::setgroups(0, std::ptr::null()) != 0
                || libc::setgid(NOBODY) != 0
                || libc::setuid(NOBODY) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = cmd
        .output()
        .expect("re-run this row as uid 65534: a root run cannot meet EACCES otherwise");
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
        "the unprivileged run of {row} failed or ran nothing:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    true
}
