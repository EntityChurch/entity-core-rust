//! ⛔ **The terms an operation runs under** (Am. 5 16.2–16.4), read at the call site.
//!
//! **Admission is the core's, and this bridge adds no rule** (core §5.2: *"Any further decision a
//! handler makes from the caller's grants … is made by `check_permission` … never by matching grant
//! fields itself"*). ⛔ **A grant grants what each of its entries grants** (core `-P` DRAFT 4 §5.2):
//! dispatch hands every entry it passed (`ctx.passing()`), and the entry whose `allowances` apply is
//! the FIRST that admits the program asked — `programs` and `terminal` both refuse, neither narrows,
//! and both are read from that one entry (`Authority::admits`, through `authorizing_entry`). Until
//! `-P` this read the first passing entry alone, so a later entry naming the program was hidden by
//! an earlier one naming none (`-P` P-1).
//!
//! Withdrawn here on 2026-12-13 (Am. 5 16.1): the literal-entry rule (a wildcard never reaching the
//! bridge), the walk of every chain link, and the owner rule. **A grant means what it says**: one that
//! reaches further than its author meant is fixed in the grant (`exclude`, a narrower `include`), never
//! here.
//!
//! **The peer's own act holds no entry**, so it starts no program and binds no terminal (16.4: absent
//! is the most restricted mode); it reaches `input`, `resize` and `signal` as the core admits it, as
//! at go (`authorizing`, go `ext/hostprocess/authority.go`).
//!
//! **The author is the request's author** (16.3, core §4.2a), resolved to its peer id — never the
//! connection that carried the request, which over a relay (§5.5) is the relay. It records who asked
//! and authorizes nothing.

use ciborium::Value;
use entity_capability::GrantEntry;
use entity_entity::Entity;
use entity_handler::{
    authorizing_entry, ActAuthority, Authorizing, EntryJudgement, HandlerContext,
};
use entity_hash::Hash;

pub(crate) const CODE_CAPABILITY_DENIED: &str = "capability_denied";

/// 16.4: what the authorizing entry's `allowances` admit. Absent is the most restricted mode — no
/// program, no terminal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Allowances {
    /// `allowances.programs`: each matched as the exact string the request carries; `"*"` is any.
    pub programs: Vec<String>,
    /// `allowances.terminal: true`.
    pub terminal: bool,
}

impl Allowances {
    /// The `allowances` of `entry`, read as core §3.6 reads them: a key that is not the shape 16.4
    /// names is absent, never a wider value.
    pub fn of(entry: Option<&GrantEntry>) -> Self {
        let Some(a) = entry.and_then(|e| e.allowances.as_ref()) else {
            return Self::default();
        };
        Self {
            programs: match a.get("programs") {
                Some(Value::Array(ps)) => ps
                    .iter()
                    .filter_map(|p| p.as_text().map(str::to_string))
                    .collect(),
                _ => Vec::new(),
            },
            terminal: matches!(a.get("terminal"), Some(Value::Bool(true))),
        }
    }

    /// 16.4: `program` is named exactly, or `"*"` names any; a terminal needs `terminal: true` on the
    /// same entry.
    pub fn admits(&self, program: &str, terminal: bool) -> bool {
        self.programs.iter().any(|p| p == "*" || p == program) && (!terminal || self.terminal)
    }
}

/// The caller an operation runs for (§6 question 1): who asked, what it presented, and the entries
/// whose terms may authorize it.
#[derive(Debug, Clone, PartialEq)]
pub struct Authority {
    /// 16.3 `author`: the request's author's peer id.
    pub author: String,
    /// The capability presented (§4.5); `None` for the peer's own act, which presents none.
    pub capability: Option<Hash>,
    /// Every grant entry dispatch passed, in order (core `-P` DRAFT 4 §5.2). Empty for the peer's
    /// own act, which holds no entry and so starts no program (16.4).
    pub passing: Vec<GrantEntry>,
}

impl Authority {
    /// ⛔ **16.4 under core `-P` §5.2**: some passing entry names `program` (or `"*"`) and, for a
    /// terminal, allows one ON THE SAME ENTRY — terms never mix across entries. When none does, the
    /// answer is the first entry's refusal, which for a refuse-only term is the same `403`.
    pub fn admits(&self, program: &str, terminal: bool) -> bool {
        matches!(
            authorizing_entry(&self.passing, |e| {
                if Allowances::of(Some(e)).admits(program, terminal) {
                    EntryJudgement::AdmitsAsAsked
                } else {
                    EntryJudgement::Refuses(())
                }
            }),
            Some(Authorizing::AsAsked(_))
        )
    }
}

/// The authority an operation runs under, or why there is none (`403 capability_denied`). `lookup`
/// resolves an identity the envelope did not carry (the peer's content store).
pub fn authority(
    ctx: &HandlerContext,
    pid: &str,
    lookup: impl Fn(&Hash) -> Option<Entity>,
) -> Result<Authority, String> {
    let capability = match ctx.act_authority() {
        ActAuthority::Caller { hash, .. } => {
            Some(hash.ok_or("host/process: the presented capability has no hash to record (§4.5)")?)
        }
        ActAuthority::PeerOwnAct => None,
        ActAuthority::OwnBehalf { hash, .. } => Some(hash),
        // §6.3, 0.8.3.17: an absent authority has no grants.
        ActAuthority::Absent => return Err("host/process: no authority to act under".into()),
    };
    let author = match capability {
        None => pid.to_string(),
        Some(_) => ctx.author_peer_id(lookup).ok_or(
            "host/process: the request's author does not resolve to a peer id (16.3 `author`)",
        )?,
    };
    Ok(Authority {
        author,
        capability,
        passing: ctx.passing().to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn entry(allowances: Option<Vec<(&str, Value)>>) -> GrantEntry {
        GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(vec!["host/process".into()]),
            resources: entity_capability::PathScope::new(vec!["host/process/*".into()]),
            operations: entity_capability::IdScope::new(vec!["run".into()]),
            peers: None,
            constraints: None,
            allowances: allowances.map(|kv| {
                kv.into_iter()
                    .map(|(k, v)| (k.to_string(), v))
                    .collect::<BTreeMap<_, _>>()
            }),
        }
    }

    fn programs(ps: &[&str]) -> Value {
        Value::Array(ps.iter().map(|p| Value::Text(p.to_string())).collect())
    }

    fn caller(passing: Vec<GrantEntry>) -> Authority {
        Authority {
            author: "p".into(),
            capability: None,
            passing,
        }
    }

    /// core `-P` P-1/P-2/P-3: an entry that starts no program does not hide a later one that
    /// names it, in either order; a program no entry names is refused.
    #[test]
    fn p_1_2_3_an_entry_naming_no_program_does_not_hide_one_that_names_it() {
        let floor = entry(None);
        let x = entry(Some(vec![("programs", programs(&["X"]))]));
        assert!(
            caller(vec![floor.clone(), x.clone()]).admits("X", false),
            "P-1"
        );
        assert!(
            caller(vec![x.clone(), floor.clone()]).admits("X", false),
            "P-2"
        );
        assert!(!caller(vec![floor.clone(), x]).admits("Y", false), "P-3");
        assert!(!caller(vec![floor]).admits("X", false), "P-1 control");
    }

    /// Terms whole: a terminal needs `terminal: true` on the entry that names the program, never
    /// one entry's `programs` and another's `terminal`.
    #[test]
    fn a_terminal_and_its_program_come_from_one_entry() {
        let x = entry(Some(vec![("programs", programs(&["X"]))]));
        let term = entry(Some(vec![
            ("programs", programs(&["Y"])),
            ("terminal", Value::Bool(true)),
        ]));
        assert!(!caller(vec![x.clone(), term.clone()]).admits("X", true));
        assert!(caller(vec![x, term]).admits("Y", true));
    }

    #[test]
    fn a_program_is_named_exactly_or_by_the_star() {
        let named = Allowances::of(Some(&entry(Some(vec![(
            "programs",
            programs(&["/bin/sh"]),
        )]))));
        assert!(named.admits("/bin/sh", false));
        assert!(
            !named.admits("sh", false),
            "exact string, no path resolution"
        );
        assert!(!named.admits("/bin/bash", false));
        let any = Allowances::of(Some(&entry(Some(vec![("programs", programs(&["*"]))]))));
        assert!(
            any.admits("/bin/bash", false),
            "16.4: `*` admits any program"
        );
        assert!(
            !any.admits("/bin/bash", true),
            "a terminal needs `terminal: true`"
        );
    }

    #[test]
    fn absent_or_misshapen_allowances_start_nothing() {
        assert_eq!(Allowances::of(None), Allowances::default());
        assert_eq!(Allowances::of(Some(&entry(None))), Allowances::default());
        let wrong = Allowances::of(Some(&entry(Some(vec![
            ("programs", Value::Text("*".into())),
            ("terminal", Value::Text("true".into())),
        ]))));
        assert!(
            !wrong.admits("/bin/sh", false) && !wrong.terminal,
            "core §3.6: a value not 16.4's shape is absent, never wider"
        );
    }

    #[test]
    fn a_terminal_is_the_same_entrys() {
        let a = Allowances::of(Some(&entry(Some(vec![
            ("programs", programs(&["/bin/bash"])),
            ("terminal", Value::Bool(true)),
        ]))));
        assert!(a.admits("/bin/bash", true));
        assert!(!a.admits("/bin/sh", true));
    }
}
