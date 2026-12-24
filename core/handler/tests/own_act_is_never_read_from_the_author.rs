//! ⛔ **THE PEER'S OWN ACT IS READ FROM THE DISPATCH'S EXPLICIT STATE, NEVER
//! FROM THE AUTHOR** (B-466, arch `-08-u` §3; core §5.2: the dispatch
//! authority is three-valued and *"supplied explicitly, never inferred"*; §6.2
//! *Mints at a caller's request*: the peer's own acts *"are an explicit state
//! of the dispatch, never a null capability"*). go's
//! `TestNoNewOwnActIsReadFromTheAuthor` is the model.
//!
//! The defect had one shape at every site: an act was taken as the peer's own
//! because its AUTHOR was the local identity. The author says who signed or
//! sent a request, not under what authority it runs — an in-process
//! sub-dispatch carries the chain's author, the local peer's for anything the
//! peer started — so each such site let a sub-dispatch skip the bound a caller
//! would meet (`keep`'s `is_remote` was ours).
//!
//! Two tables, both two-sided:
//!
//! - [`ACT_AUTHORITY_READERS`] — every production call of
//!   `HandlerContext::act_authority`, the one reading of the explicit state. A
//!   site that starts deciding *whose act is this* owes a line here.
//! - [`AUTHOR_COMPARISONS`] — every production statement that compares an
//!   author with the local identity, written inline (`author != self.
//!   identity_hash`, `match (ctx.author, self.local_identity)`) or passed to a
//!   helper together (`f(ctx.author, self.identity_hash)`). Each listed site
//!   says why it does NOT decide authority. **A new one fails the build.**
//!
//! The matcher is proved on fixture strings (`the_matcher_*`), so an empty
//! table is not mistaken for a scan that did not run.
//!
//! ⛔ **WHAT THIS GATE DOES NOT SEE, said so nobody reads it as more.** B-466's
//! second spelling — *no principal* read as the peer's own act
//! (`principal_capability.is_none()` standing for "the peer's", as
//! continuation `install`'s bound and the tree's -L admission did) — is not
//! matched: `principal_capability` presence is also how a site legitimately
//! picks §6.8 row 1 over row 2, and a scanner cannot tell the two apart. A site
//! that asks *whose act* reads `act_authority()` and lands in the first table;
//! one that reads principal presence for that question is caught by review,
//! not here.
//!
//! ⚠ **Test code is excluded by blocks, not by a cut at the first
//! `#[cfg(test)]`**: the cut hid sixteen files' production from every scanner
//! once (`TESTING-AND-EVIDENCE.md`). A `#[cfg(test)]` item — a `mod` block, a
//! `fn`, an `impl` — is removed by brace matching; `tests/` and `tests.rs` are
//! skipped whole.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// `file → (calls of .act_authority() and .attenuation_floor(), why this site
/// decides whose act it is)`. `attenuation_floor` is a second spelling of the
/// same reading (it calls `act_authority`), so it is counted: a gate keyed on
/// one spelling is blind to the other.
const ACT_AUTHORITY_READERS: &[(&str, usize, &str)] = &[
    (
        "core/handler/src/lib.rs",
        3,
        "`attenuation_floor`: the floor an attenuating operation reads — the act's authority, \
         or for the peer's own act the capability its root dispatch declared (§6.2 \"bounded \
         by what they declare\"). `check_act_path`: the path check whose row the act's \
         authority decides (G-09b-6). `check_readable_under`: `-L`'s *readable*, whose row \
         the act's authority decides and whose row 2 is the EXECUTING handler's grant \
         (binding-admits §16.4, §22.4). Rows \
         `an_own_behalf_content_get_reads_under_contents_grant_not_the_dispatchers` and \
         ATTESTATION's and REVISION's `an_own_behalf_*`.",
    ),
    (
        "core/peer/src/signature_handler.rs",
        2,
        "`keep`: the peer's own keep takes the unbounded road, every other is a caller's \
         (`keep_remote`), and the reach check runs under the act's authority — the caller's \
         capability or a sub-dispatching handler's grant. Rows \
         `b466_a_handlers_sub_dispatched_keep_is_bounded_by_its_grant`, \
         `b466_a_keep_authored_by_this_peer_presenting_a_capability_is_bounded_by_it`.",
    ),
    (
        "extensions/capability/src/lib.rs",
        4,
        "`request`'s floor (`attenuation_floor`, never the propagated `caller_capability`, \
         and an act at no authority refused), its core -N rule 4 chain (`bounding`: the act's \
         authority, none for the peer's own act) and `configure`'s rule 1–4 bound, which \
         refuses a caller it cannot name; `revoke` judges every act by `check_act_path`, the \
         peer's own passing (-C Am. 6 row 63). Rows \
         `b466_request_is_bounded_by_the_acts_authority_not_the_propagated_capability`, \
         `b466_configure_at_an_in_process_principals_request_is_minted_under_it`, \
         `f13_a_null_capability_is_no_authority_at_revoke_or_configure`, \
         `an_own_behalf_configure_or_revoke_is_judged_on_the_dispatching_grant`.",
    ),
    (
        "extensions/handler-ops/src/lib.rs",
        1,
        "`register`: the authority its grant is bounded by and minted under (-F F17). Rows \
         `f17_a_register_a_handler_makes_on_its_own_behalf_is_bounded_by_its_grant`, \
         `b466_register_at_an_in_process_principals_request_is_minted_under_it`.",
    ),
    (
        "extensions/role/src/handler.rs",
        2,
        "`rl2_authority` (`attenuation_floor`): RL2's floor for `assign`, `define`, \
         `re-derive`; `role_mint_carry` (`bounding`): core -N rule 4's presented chain, the \
         act's authority, none for the peer's own act (as `request`). Rows \
         `b466_assign_attenuates_from_the_acts_authority_not_the_propagated_capability`, \
         `n_rule4_role_assign_is_judged_as_a_delegation_from_the_callers_leaf`.",
    ),
    (
        "extensions/revision/src/admit.rs",
        1,
        "`reader`: REVISION's owner / principal / no-principal split — the peer's own act reads \
         everything held, a principal is row 1, and no principal writes nothing (H-13) and \
         reads under REVISION's own grant (§22.4). Rows \
         `an_own_behalf_log_reads_under_revisions_own_grant_not_the_dispatchers`, \
         the H-13 rows.",
    ),
    (
        "extensions/identity/src/ops/configure.rs",
        1,
        "`configure`: `controller_grants` and `peer_config`'s link, under a caller's \
         capability or the handler's own grant. Row \
         `b466_a_handlers_own_behalf_configure_is_minted_under_its_grant`.",
    ),
    (
        "extensions/continuation/src/lib.rs",
        3,
        "`bound_deliver_to`, at `install` and `resume`; `resumer_capability`, the authority \
         `resume`'s re-dispatch is armed with (§3.7); `refused_by_mint_caveats`, core `-N` \
         rule 4 on the result deliver_token a `resume` mints (the peer's own act presents \
         nothing and is refused nothing). Rows \
         `b466_a_sub_dispatched_install_bounds_deliver_to_by_the_dispatching_grant`, \
         `b466_resume_honours_deliver_to_and_bounds_it_by_the_acts_authority`, \
         `resume_dispatches_under_the_resumers_capability_not_the_handlers_grant`, \
         `resume_deliver_token_is_bounded_by_the_resumers_delegation_caveats`.",
    ),
    (
        "bindings/sdk-conventions/workload/src/handler.rs",
        1,
        "`host/workload:apply`'s authority (WORKLOAD §4.2): the peer's own act applies any \
         payload kind under its own authority (Am. 4 12.3's last bullet); a caller's request is \
         admitted for a kind by the first passing entry whose `allowances.payload_kinds` names it \
         (core -P §5.2, selected in `supervisor.rs`), and binds only inputs row 1 lets it `get`; \
         no authority is refused `403`. Rows \
         `a_grant_admits_the_payload_kinds_it_names_or_every_kind_under_the_star`, \
         `every_passing_entry_admits_the_kind_it_names_in_either_order` and \
         `the_handler_answers_202_on_the_peers_own_apply_*` (G10, 2026-12-13; BR-14g-1).",
    ),
    (
        "bindings/sdk-conventions/process/src/authority.rs",
        1,
        "`host/process`'s authority (Am. 5 16.2–16.4): dispatch admits; a caller's request runs \
         the programs its authorizing entry names in `allowances.programs`; the peer's own act \
         holds no entry and starts none; an absent authority is refused `403`. Rows in \
         `a_grant_is_read_as_the_core_reads_it.rs` (2026-12-13).",
    ),
    (
        "bindings/sdk-conventions/builds-handler/src/build_op.rs",
        1,
        "`app/builds` `build`'s asker (browser-rust CR-17j-2): a peer-root dispatch is the host's \
         own act and is not checked (row 3, `readable_is_judged`, read first); a caller's is \
         checked at the door against its own capability; any other authority is refused `403`. \
         Rows `builds-handler/tests/build_on_the_host.rs`.",
    ),
    (
        "bindings/sdk-conventions/keep/src/handler.rs",
        1,
        "`app/keep` `keep`/`drop`'s asker (browser-rust CR-18g-1; keeping §8.4, §9.2, §9.3): a \
         peer-root dispatch is the keeper's own act, and names a root capability the keeper issues \
         itself over the pass (row 3, `readable_is_judged`, read first). A caller's capability is \
         armed as the declaration's `authority` after `check_caller_path` judges every need the \
         kind's pass has at the keeper, `put` where it binds included. Any other authority is \
         refused `403`. Rows `keep/tests/keep_one.rs`, `repos/tests/kept.rs`.",
    ),
];

// ⚠ **Left this census: `core/tree`'s `admission_applies` and ATTESTATION's
// `admit_previous`.** Both decide whether -L judges a dispatch, and -L's row 3
// is `peer_root` FIRST, whatever capability rides on it, where
// `act_authority` puts a presented principal first (what an act is BOUNDED
// by). They, `check_readable_under` and REVISION's `reader` read
// `HandlerContext::readable_is_judged`. Row
// `a_root_content_get_presenting_a_capability_is_not_judged_by_it`.

/// `file → (author-vs-local comparisons, why it decides no authority)`.
const AUTHOR_COMPARISONS: &[(&str, usize, &str)] = &[
    (
        "extensions/capability/src/lib.rs",
        1,
        "`delegate`'s same-peer gate: `501 unsupported_operation` for a delegator that is not \
         this peer — whether the OPERATION exists for that author, not which bound it meets. \
         It skips no bound: `delegate` is bounded by its parent link (§5.6) whoever asks. \
         go lists its own the same way (`-08-m` §3).",
    ),
    (
        "extensions/role/src/handler.rs",
        1,
        "ROLE `delegate`'s SI-19 gate: `400 delegator_must_be_local_peer` — the operation runs \
         only on the delegator's own peer. A refusal keyed on the author, never an exemption: \
         it skips no bound.",
    ),
];

/// The `.act_authority()` scan's floor: a scan that finds nothing reports clean.
const READERS_FLOOR: usize = 11;

#[test]
fn every_reader_of_the_acts_authority_is_listed() {
    let found = scan(|src| {
        src.matches(".act_authority()").count() + src.matches(".attenuation_floor()").count()
    });
    let pinned = pinned(ACT_AUTHORITY_READERS);
    assert_eq!(
        found, pinned,
        "a reading of `HandlerContext::act_authority` appeared, moved or vanished.\n\n\
         A site that decides whose act a dispatch is — the peer's own, a caller's, a \
         handler's on its own behalf, or none — reads the explicit state through \
         `act_authority()` and says here what it bounds by it, with its row. If a count \
         dropped, say in the commit which site stopped deciding.\n\n\
         found: {found:#?}\npinned: {pinned:#?}"
    );
    let total: usize = found.values().sum();
    assert!(
        total >= READERS_FLOOR,
        "the scan matched {total} readers, below the floor of {READERS_FLOOR} — it has \
         stopped seeing the tree"
    );
}

#[test]
fn no_new_site_reads_the_peers_own_act_from_the_author() {
    let found = scan(|src| author_comparisons(src).len());
    let pinned = pinned(AUTHOR_COMPARISONS);
    assert_eq!(
        found,
        pinned,
        "a statement comparing an AUTHOR with the LOCAL IDENTITY appeared, moved or \
         vanished.\n\n\
         ⛔ B-466: the author says who signed or sent a request, never under what authority \
         it runs, and an in-process sub-dispatch carries this peer's author. Read whose act \
         it is from `ctx.act_authority()` (core §5.2: *\"supplied explicitly, never \
         inferred\"*). If the comparison decides something else — whether an operation \
         exists for that author, say — list it in `AUTHOR_COMPARISONS` with the reason it \
         skips no bound.\n\nfound: {found:#?}\npinned: {pinned:#?}\n\nstatements: {:#?}",
        statements_found()
    );
}

/// ⛔ The matcher, proved on the shapes it must see and the ones it must not,
/// so the empty-but-for-two table above is a measurement and not a scanner
/// that matches nothing.
#[test]
fn the_matcher_sees_the_inline_comparison_and_the_helper() {
    for (fixture, why) in [
        (
            "fn f(&self, ctx: &HandlerContext) { if ctx.author == Some(self.identity_hash) { x(); } }",
            "inline, author on the left",
        ),
        (
            "let own = Some(self.local_identity) != ctx.author;",
            "inline, author on the right",
        ),
        (
            "fn is_remote(&self, ctx: &C) -> bool {\n    ctx.is_external\n        || match (ctx.author, self.local_identity) {\n            (None, _) => false,\n            _ => true,\n        }\n}",
            "the deleted `is_remote`: a tuple match of the author with the local identity",
        ),
        (
            "if at_callers_request(ctx.author, self.identity_hash) {\n    bound(ctx)?;\n}",
            "a helper handed both",
        ),
        (
            "        if ctx\n            .author\n            .is_some_and(|a| a\n                == self.local_identity_hash)\n        {",
            "rustfmt's line breaks inside one statement",
        ),
        (
            "if delegator != self.identity_hash {",
            "a local binding of the author (`delegator`, ROLE's spelling)",
        ),
    ] {
        assert_eq!(author_comparisons(fixture).len(), 1, "{why}: {fixture}");
    }
}

#[test]
fn the_matcher_passes_what_decides_no_authority() {
    for (fixture, why) in [
        (
            "let probe = T { grantee: ctx.author.unwrap_or(self.identity_hash), x };",
            "a probe's grantee: the author is not compared",
        ),
        (
            "Some(s) => author != s.remote_identity_hash,",
            "the REMOTE identity (carried admission), not the local one",
        ),
        (
            "let frame = principal.granter.as_single() == self.local_identity.as_ref();",
            "a granter's frame, not an author",
        ),
        (
            "// if author != self.identity_hash { the old road }\nlet x = 1;",
            "a comment",
        ),
        (
            "error(\"author == self.identity_hash is not authority\");",
            "a string literal",
        ),
        (
            "#[cfg(test)]\nmod tests {\n    fn t() { assert!(ctx.author == Some(identity_hash)); }\n}\nfn prod() {}",
            "a test module",
        ),
    ] {
        assert!(
            author_comparisons(fixture).is_empty(),
            "{why} was matched: {fixture} → {:?}",
            author_comparisons(fixture)
        );
    }
    // And a test module does not hide the production after it.
    assert_eq!(
        author_comparisons(
            "#[cfg(test)]\nmod tests { fn t() {} }\nfn prod(&self) { if author != self.identity_hash {} }"
        )
        .len(),
        1,
        "production after a test module is still scanned"
    );
}

/// Every statement (between `;`, `{`, `}`) of `src` — comments, string
/// literals and `#[cfg(test)]` items removed — that compares an author token
/// with a local-identity token: by `==`/`!=`, in a `match (…)` scrutinee, or
/// handed together to one call.
fn author_comparisons(src: &str) -> Vec<String> {
    let clean = production(&strip_comments_and_strings(src));
    let mut out = Vec::new();
    for stmt in clean.split([';', '{', '}']) {
        let stmt = stmt.split_whitespace().collect::<Vec<_>>().join(" ");
        let tokens = idents(&stmt);
        let has_author = tokens.iter().any(|t| AUTHOR.contains(t));
        let has_local = tokens.iter().any(|t| LOCAL.contains(t));
        if !(has_author && has_local) {
            continue;
        }
        let compared = stmt.contains("==") || stmt.contains("!=");
        let matched = stmt.contains("match (");
        let together = groups(&stmt).iter().any(|g| {
            let t = idents(g);
            g.contains(',')
                && t.iter().any(|x| AUTHOR.contains(x))
                && t.iter().any(|x| LOCAL.contains(x))
        });
        if compared || matched || together {
            out.push(stmt);
        }
    }
    out
}

/// The spellings of a request's author: the context field and the local
/// bindings sites give it.
const AUTHOR: &[&str] = &["author", "author_hash", "delegator"];
/// The spellings of this peer's identity.
const LOCAL: &[&str] = &[
    "identity_hash",
    "local_identity",
    "local_identity_hash",
    "self_identity",
];

fn idents(s: &str) -> Vec<&str> {
    s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|t| !t.is_empty())
        .collect()
}

/// Every parenthesized group's inside, outermost first.
fn groups(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut stack = Vec::new();
    for (i, c) in s.char_indices() {
        match c {
            '(' => stack.push(i),
            ')' => {
                if let Some(open) = stack.pop() {
                    out.push(&s[open + 1..i]);
                }
            }
            _ => {}
        }
    }
    out
}

/// `src` with `//` and `/* */` comments and string/char literals blanked.
fn strip_comments_and_strings(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i < b.len() && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                i += 1;
            }
            i += 2;
        } else if b[i] == b'"' {
            i += 1;
            while i < b.len() && b[i] != b'"' {
                if b[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            i += 1;
            out.push_str("\"\"");
        } else {
            let c = src[i..].chars().next().unwrap();
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

/// `src` with every `#[cfg(test)]` item removed — a block by brace matching,
/// a `mod x;`-shaped item up to its `;`.
fn production(src: &str) -> String {
    let mut s = src.to_string();
    while let Some(at) = s.find("#[cfg(test)]") {
        let rest = &s[at..];
        let brace = rest.find('{');
        let semi = rest.find(';');
        let end = match (brace, semi) {
            (Some(b), Some(sc)) if sc < b => at + sc + 1,
            (Some(b), _) => {
                let mut depth = 0i32;
                let mut end = s.len();
                for (i, c) in s[at + b..].char_indices() {
                    match c {
                        '{' => depth += 1,
                        '}' => {
                            depth -= 1;
                            if depth == 0 {
                                end = at + b + i + 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                end
            }
            (None, Some(sc)) => at + sc + 1,
            (None, None) => s.len(),
        };
        s.replace_range(at..end, "");
    }
    s
}

fn pinned(table: &[(&str, usize, &str)]) -> BTreeMap<String, usize> {
    table
        .iter()
        .map(|(f, n, _)| ((*f).to_string(), *n))
        .collect()
}

fn statements_found() -> BTreeMap<String, Vec<String>> {
    let root = workspace_root();
    let mut out = BTreeMap::new();
    for path in production_files() {
        let found = author_comparisons(&std::fs::read_to_string(&path).unwrap_or_default());
        if !found.is_empty() {
            out.insert(rel(&root, &path), found);
        }
    }
    out
}

/// `count(production source)` for every production file, nonzero only.
fn scan(count: impl Fn(&str) -> usize) -> BTreeMap<String, usize> {
    let root = workspace_root();
    let files = production_files();
    assert!(
        files.len() > 100,
        "the scan found only {} .rs files — it has stopped looking at the tree",
        files.len()
    );
    let mut out = BTreeMap::new();
    for path in files {
        let src = std::fs::read_to_string(&path).unwrap_or_default();
        let n = count(&production(&strip_comments_and_strings(&src)));
        if n > 0 {
            out.insert(rel(&root, &path), n);
        }
    }
    out
}

fn production_files() -> Vec<PathBuf> {
    let root = workspace_root();
    let mut files = Vec::new();
    for dir in ["core", "extensions", "cmd", "bindings"] {
        collect_rs(&root.join(dir), &mut files);
    }
    files
}

fn rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if name == "tests" || name == "target" {
                continue;
            }
            collect_rs(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs")
            && path.file_name().is_some_and(|n| n != "tests.rs")
        {
            out.push(path);
        }
    }
}
