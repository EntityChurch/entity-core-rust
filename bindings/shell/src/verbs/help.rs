//! `help` — verb cheatsheet.
//!
//! Static info rows. Text is canonical English; renderers display
//! as-is per the `VerbOutput::Info` display contract (`result.rs`).
//! Embeddings wanting localized help override this verb in their own
//! dispatcher.
//!
//! Verb-op-shaped by construction (no `Shell`, no binding, no path
//! args → no parser/op seam to factor; the existing function is the
//! op). Guide §8.1 permits this — "the function call between them is
//! the seam," and `help` has no call to factor.
//!
//! **Maintenance:** the verb list below is hand-mirrored against
//! `dispatcher::VERBS`. A unit test asserts every entry in `VERBS`
//! has a help row so the two stay in sync at build time.

use crate::result::{InfoRow, ShellError, VerbOutput};

/// Return the verb cheatsheet as `Info` text rows. Sections grouped:
/// navigation / inspection / writes / handlers / lifecycle / live
/// subscriptions / connection / session.
pub fn help(_args: &[&str]) -> Result<VerbOutput, ShellError> {
    let lines = [
        "All tree ops operate on the BOUND peer's tree (this window).",
        "To inspect another peer, open a new shell bound to it.",
        "",
        "Navigation:",
        "  pwd                          Print the current working directory.",
        "  cd <path>                    Navigate within the tree. Absolute, relative, or @alias[/...].",
        "  ls [path]                    List children under path (or wd).",
        "",
        "Inspection:",
        "  cat <path>                   Show the entity at path.",
        "  tree [path] [--depth N]      Recursive listing under path.",
        "  query <type-filter> [limit]  Find entities by type. Streaming.",
        "  count <type-filter>          Count entities by type.",
        "  info                         Show bound peer, primary, arm, counts, wd.",
        "",
        "Writes:",
        "  put <path> <type> [<json>]   Store an entity (parsed JSON body, or null).",
        "  rm <path>                    Remove the entity at path.",
        "",
        "Handlers:",
        "  exec <handler-uri> <op> [<json>]   Execute a handler operation. Streaming.",
        "",
        "Peer lifecycle (queues an app-level action):",
        "  peer list                    Show local + remote peers.",
        "  peer create <mode> [label]   mode: frontend | memory | opfs",
        "  peer delete <peer>           Delete a backend peer (refuses primary).",
        "  peer rename <peer> <label>   Set or clear a peer label.",
        "  peers                        Alias for `peer list`.",
        "",
        "Connection:",
        "  connect <address>            Open a connection. Schemes: ws:// wss:// memory:// xworker://",
        "  disconnect <peer>            Close a remote connection.",
        "",
        "Live subscriptions:",
        "  tail <prefix>                Stream tree change events under prefix.",
        "  tails                        List active tail subscriptions.",
        "  untail <prefix|all>          Stop a tail (or all).",
        "",
        "Identity:",
        "  bootstrap [--threshold N] [--label X]   Bootstrap this peer's identity stack (1-of-1 default).",
        "  bootstrap status                         Show whether bootstrap is complete.",
        "  bootstrap export                         Export identity as a portable CBOR bundle (hex).",
        "  bootstrap import <hex>                   Restore identity from a previously-exported bundle.",
        "",
        "Compute:",
        "  compute eval <expr-path> [--budget N]            Evaluate the expression at this tree path.",
        "  compute install <root-path> [--result-path P]    Install a reactive subgraph rooted here.",
        "  compute uninstall <subgraph-path>                Remove an installed subgraph.",
        "  compute list                                     List installed subgraphs.",
        "  compute show <subgraph-path>                     Show one subgraph's metadata.",
        "",
        "Processes (host/process, on the peer the path names):",
        "  process spawn <prefix/> <program> [args] [--cols N] [--rows N] [--idle-ms N]",
        "                               Start a program on a terminal, e.g. process spawn @desktop/host/process/ bash",
        "  process input <path> [-n] <text>   Type text and Enter (-n: no Enter; \\n \\t \\xHH decoded, \\x03 = Ctrl-C).",
        "  process resize <path> <cols> <rows>",
        "  process signal <path> <interrupt|terminate|hangup|kill>   hangup closes a terminal.",
        "  process show <path>          The process record: program, state, how it ended.",
        "  process output <path> [page] What it printed, from a page of its output log.",
        "",
        "Repositories (on this peer):",
        "  repo list [peer]             The repositories a peer's catalog lists.",
        "  repo log <id> [page]         Its versions, newest first, and who made each.",
        "  repo ls <id> [version]       The files at a version (the head by default) and its bundle name.",
        "  repo diff <id> <from> [to]   The paths that differ between two versions (to: the head).",
        "  repo create <id> <dir> [--prefix p/] [-m message]   A repository from a directory on this host.",
        "  repo build [peer/]<id> [version]   Build a version on its peer from its .entity/build.toml.",
        "  repo version-of [peer/]<id> <hex>   Which version a build was handed (workload show's input).",
        "  repo commit <id> <dir> [-m message]   The directory's files are the next version, exactly.",
        "",
        "Builds and jobs (host/workload, on the peer the path names):",
        "  workload runner <peer>       The runner a peer offers for builds, or that it offers none.",
        "  workload runs <peer|instance>   Every run, failed ones too: the peer's, or one instance's.",
        "  workload show <run>          One run: how it ended and every setting it ran under.",
        "  workload files <peer> <hex>  The files of a run's output (or input) the peer holds.",
        "  workload from <peer> <hex>   Every run handed that input, e.g. a version's bundle name (repo ls).",
        "  workload records <peer> <hex>   Every build record about an output, by key, with its settings.",
        "  workload apply <instance> --stack <path> [--source s --format f] [--input name=hex]... [--key k]",
        "                               Describe the stack at <path> and supply both; a <description-hex>",
        "                               in place of --stack supplies nothing (only the peer's own apply).",
        "  workload stop <instance>     End the running attempt.",
        "",
        "Windows + session:",
        "  open <window-type> [@peer]   Spawn a new window (bound to peer if given).",
        "  clear                        Wipe the scrollback (or press Ctrl-L).",
        "  help                         This list.",
        "",
        "Aliases: @self (bound peer)  @primary / @system / @default (primary peer)",
        "  @<label>                   Resolves to the peer with matching label.",
        "  @<pid-prefix>              Resolves to the peer whose id starts with prefix.",
    ];
    Ok(VerbOutput::Info(
        lines.into_iter().map(InfoRow::text).collect(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatcher::VERBS;

    #[test]
    fn returns_info_rows() {
        match help(&[]).unwrap() {
            VerbOutput::Info(rows) => {
                assert!(rows.len() > 20);
                assert!(rows.iter().any(|r| r.value.contains("pwd")));
                assert!(rows.iter().any(|r| r.value.contains("cd")));
            }
            other => panic!("unexpected variant: {:?}", other),
        }
    }

    /// Build-time gate: every verb in the dispatcher's `VERBS` table
    /// must have a help row. Catches drift between the dispatcher
    /// and the cheatsheet — the failure mode this test guards against
    /// is exactly the one shipped earlier (8 of 18 verbs
    /// listed; users had no way to discover the rest).
    #[test]
    fn help_covers_every_dispatched_verb() {
        let VerbOutput::Info(rows) = help(&[]).unwrap() else {
            panic!("help must return Info");
        };
        let text: String = rows
            .iter()
            .map(|r| r.value.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        for verb in VERBS {
            // `peers` is documented as an alias under `peer list`;
            // skip its standalone check.
            if *verb == "peers" {
                assert!(text.contains("peers"), "help missing peers alias");
                continue;
            }
            assert!(
                text.contains(verb),
                "help text does not mention dispatched verb `{}` — \
                 update `bindings/shell/src/verbs/help.rs` to match \
                 `dispatcher::VERBS`",
                verb
            );
        }
    }
}
