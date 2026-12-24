//! `help [<verb> [<sub-op>]]` — derived from the command registry.
//!
//! Until 12-17 the rows were a hand-kept list mirrored against `dispatcher::VERBS`, and it drifted:
//! `inspect` had no row (its gate passed because "To inspect another peer" contains the word),
//! `workload log`/`cat` were missing, and `query` advertised a `[limit]` its parser ignores. The rows
//! now come from [`crate::registry::SHELL_COMMANDS`], so a verb without a record cannot be dispatched
//! (the registry's gates) and a record cannot lack a row.
//!
//! A host that registers its own commands answers `help` from its own [`Registry`] (§4.4, *override
//! help*); this verb is the crate's commands alone.

use crate::registry::Registry;
use crate::result::{ShellError, VerbOutput};

/// `help` lists every command, grouped; `help <verb> [<sub-op>]` shows one.
pub fn help(args: &[&str]) -> Result<VerbOutput, ShellError> {
    Registry::shell().help(args)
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
