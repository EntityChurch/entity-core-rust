//! ⛔ **Which grant entry's terms apply: the one statement of core `-P` DRAFT 4 §5.2.**
//!
//! *"A grant grants what each of its entries grants."* Dispatch admits on the
//! first entry that PASSES (handler, operation, peer, resource); a handler that
//! reads `allowances` or `constraints` then needs the entry that ADMITS what the
//! request asks for, which only it can judge. The rule:
//!
//! 1. the first passing entry that admits the request **as asked**;
//! 2. else the first that admits everything but a term that **narrows** (a
//!    limit it clamps, results it filters) — its terms narrow the access, and
//!    order decides which entry that is (`-P` P-8);
//! 3. else refused, with **the first passing entry's** answer.
//!
//! The authorizing entry's terms apply whole; never one entry's of each (§0
//! item 4). Every handler that reads terms selects through
//! [`authorizing_entry`], so the rule is stated once (`AGENTS.md`: *one rule,
//! every statement*).

use entity_capability::GrantEntry;

/// What one passing entry's terms do with the request, as the handler reads
/// them (§3.6). `R` is the handler's refusal for that entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryJudgement<R> {
    /// Admits everything the request asks for.
    AdmitsAsAsked,
    /// Admits everything except a term that narrows rather than refuses.
    AdmitsNarrowing,
    /// A refusing term refuses (or the entry is unreadable for this handler).
    Refuses(R),
}

/// The entry whose terms apply, or the refusal.
#[derive(Debug, Clone, PartialEq)]
pub enum Authorizing<'a, R> {
    /// Rule 1: answered as asked.
    AsAsked(&'a GrantEntry),
    /// Rule 2: this entry's narrowing terms bound the answer.
    Narrowing(&'a GrantEntry),
    /// Rule 3: the first passing entry's refusal.
    Refused(R),
}

impl<'a, R> Authorizing<'a, R> {
    /// The entry whose terms apply, when the access is admitted.
    pub fn entry(&self) -> Option<&'a GrantEntry> {
        match self {
            Authorizing::AsAsked(e) | Authorizing::Narrowing(e) => Some(e),
            Authorizing::Refused(_) => None,
        }
    }
}

/// Select the authorizing entry from `passing` (in the dispatch check's order).
/// `None` when nothing passed: no capability's terms are in play (an internal
/// or peer-root dispatch), and the caller keeps its no-entry reading.
pub fn authorizing_entry<'a, R>(
    passing: &'a [GrantEntry],
    mut judge: impl FnMut(&GrantEntry) -> EntryJudgement<R>,
) -> Option<Authorizing<'a, R>> {
    let mut narrowing: Option<&'a GrantEntry> = None;
    let mut first_refusal: Option<R> = None;
    for (i, entry) in passing.iter().enumerate() {
        match judge(entry) {
            EntryJudgement::AdmitsAsAsked => return Some(Authorizing::AsAsked(entry)),
            EntryJudgement::AdmitsNarrowing => {
                narrowing.get_or_insert(entry);
            }
            EntryJudgement::Refuses(r) => {
                if i == 0 {
                    first_refusal = Some(r);
                }
            }
        }
    }
    if let Some(entry) = narrowing {
        return Some(Authorizing::Narrowing(entry));
    }
    // Every entry refused, so the first entry's answer was recorded.
    first_refusal.map(Authorizing::Refused)
}

#[cfg(test)]
mod tests {
    use super::*;
    use entity_capability::{GrantEntry, IdScope, PathScope};

    fn entry(op: &str) -> GrantEntry {
        GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["*".into()]),
            resources: PathScope::new(vec!["/*/*".into()]),
            operations: IdScope::new(vec![op.into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }
    }

    fn judge(e: &GrantEntry) -> EntryJudgement<&'static str> {
        match e.operations.include[0].as_str() {
            "asked" => EntryJudgement::AdmitsAsAsked,
            "narrow" => EntryJudgement::AdmitsNarrowing,
            "r1" => EntryJudgement::Refuses("first"),
            _ => EntryJudgement::Refuses("later"),
        }
    }

    #[test]
    fn a_later_entry_that_admits_as_asked_is_not_hidden_by_an_earlier_one() {
        let p = [entry("r1"), entry("narrow"), entry("asked")];
        assert_eq!(
            authorizing_entry(&p, judge).and_then(|a| a.entry().cloned()),
            Some(entry("asked"))
        );
    }

    #[test]
    fn with_none_as_asked_the_first_narrowing_entry_applies() {
        let p = [entry("r1"), entry("narrow"), entry("narrow2")];
        let judge2 = |e: &GrantEntry| match e.operations.include[0].as_str() {
            "narrow" | "narrow2" => EntryJudgement::AdmitsNarrowing,
            _ => EntryJudgement::Refuses("first"),
        };
        assert_eq!(
            authorizing_entry(&p, judge2),
            Some(Authorizing::Narrowing(&p[1]))
        );
    }

    #[test]
    fn when_every_entry_refuses_the_answer_is_the_first_entrys() {
        let p = [entry("r1"), entry("r2")];
        assert_eq!(
            authorizing_entry(&p, judge),
            Some(Authorizing::Refused("first"))
        );
        let p = [entry("r2"), entry("r1")];
        assert_eq!(
            authorizing_entry(&p, judge),
            Some(Authorizing::Refused("later"))
        );
    }

    #[test]
    fn nothing_passing_is_no_entry_not_a_refusal() {
        assert_eq!(authorizing_entry::<&str>(&[], judge), None);
    }
}
