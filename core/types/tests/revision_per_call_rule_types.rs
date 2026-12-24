//! ⛔ **H-7's two params types are pinned member for member** — `merge-params`
//! with its new `deletion_resolution`, and the new `pull-params`
//! (`PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX`
//! DRAFT 4 §3c.3 items 1–2; `EXTENSION-REVISION` §4.4.4, §4.4.6).
//!
//! `AGENTS.md`: *a wire member added here owes its type-descriptor line in the
//! same edit.* go's descriptors are reflected from its wire structs; ours are
//! hand-written, so nothing but a closed set keeps them with the decoder. The
//! assertion is an **exact** set of `(name, optional)` pairs — adding a member
//! fails here too, and whoever adds it names its normative line.

use std::collections::BTreeSet;

use entity_types::core_types::all_core_types;

fn expect(name: &str, members: &[(&str, bool)]) {
    let def = all_core_types()
        .into_iter()
        .find(|d| d.name == name)
        .unwrap_or_else(|| panic!("{name} is not registered — H-7 §3c.3 declares it"));
    let got: BTreeSet<(String, bool)> = def
        .fields
        .iter()
        .map(|(f, spec)| (f.clone(), spec.optional))
        .collect();
    let want: BTreeSet<(String, bool)> = members
        .iter()
        .map(|(m, o)| ((*m).to_string(), *o))
        .collect();
    let extra: Vec<_> = got.difference(&want).collect();
    let missing: Vec<_> = want.difference(&got).collect();
    assert!(
        extra.is_empty() && missing.is_empty(),
        "{name} does not match its listing.\n  declared and not listed (or wrong \
         optionality): {extra:?}\n  listed and not declared (or wrong optionality): \
         {missing:?}"
    );
}

/// §4.4.4's members, plus §3c.3 item 2's `deletion_resolution`, H-8's
/// two per-call members (§3d.3 item 2: `keep_both_fields`, `keep_both_order`),
/// and KEPT §3r.1's `keep_both_order_beside`.
#[test]
fn merge_params_declares_the_per_call_deletion_resolution() {
    expect(
        "system/revision/merge-params",
        &[
            ("prefix", false),
            ("remote_version", false),
            ("strategy", true),
            ("dry_run", true),
            ("deletion_resolution", true),
            ("keep_both_fields", true),
            ("keep_both_order", true),
            ("keep_both_order_beside", true),
        ],
    );
}

/// §3c.3 item 1 as §3g.2 corrects it: every field of `fetch-params` except
/// `frontier` (§4.4.6's `prefix`, `remote_prefix`, `since`, `depth`, and A-67
/// §14.1's `remote`), plus `strategy` and `deletion_resolution`, both optional,
/// and H-8's `keep_both_fields` and `keep_both_order` (§3d.3 item 2) with KEPT
/// §3r.1's `keep_both_order_beside`, forwarded to the merge like H-7's two.
#[test]
fn pull_params_is_the_fetch_fields_plus_a_rule_for_one_call() {
    expect(
        "system/revision/pull-params",
        &[
            ("prefix", false),
            ("remote_prefix", true),
            ("since", true),
            ("depth", true),
            ("remote", true),
            ("strategy", true),
            ("deletion_resolution", true),
            ("keep_both_fields", true),
            ("keep_both_order", true),
            ("keep_both_order_beside", true),
        ],
    );
}

/// ⛔ R4: `fetch-params` is §4.4.6's four, plus `remote` (the client half, REVISION DRAFT 2
/// R-1; A-67 §14.1) and `frontier` (H-12, KEPT §3f.4) — the two members client-mode `fetch` and
/// a paging `pull` put on the wire. A wire member added owes its descriptor line in the same
/// edit (AGENTS.md).
#[test]
fn fetch_params_declares_the_client_half_and_the_frontier() {
    expect(
        "system/revision/fetch-params",
        &[
            ("prefix", false),
            ("remote_prefix", true),
            ("remote", true),
            ("since", true),
            ("depth", true),
            ("frontier", true),
        ],
    );
}

/// `fetch-result` (§4.4.6), the responder's answer and client-mode `fetch`'s (Am. 1 §11.3):
/// every member optional, each absent rather than empty.
#[test]
fn fetch_result_is_head_versions_and_has_more() {
    expect(
        "system/revision/fetch-result",
        &[("head", true), ("versions", true), ("has_more", true)],
    );
}

/// ⛔ A-67 DRAFT 3 §12.2 (G-20a-3), kept by Amendment 1 §13.1: `find-ancestor`
/// gains a REQUIRED `prefix` — the history both versions are admitted in. A
/// wire member added owes its descriptor line in the same edit (AGENTS.md).
#[test]
fn ancestor_params_declares_the_required_prefix() {
    expect(
        "system/revision/ancestor-params",
        &[
            ("prefix", false),
            ("version_a", false),
            ("version_b", false),
        ],
    );
}

/// EXTENSION-REVISION §2.3's `merge-config`, which §11.4 installs and nothing
/// here declared until R3, and REVISION DRAFT 2 §4.3 item 1's rule record that
/// carries an array of them, with FOLLOWING Am. 5's two order fields.
#[test]
fn the_rule_record_and_its_entry_are_declared() {
    expect(
        "system/revision/merge-config",
        &[
            ("pattern", false),
            ("strategy", false),
            ("handler", true),
            ("deletion_resolution", true),
        ],
    );
    expect(
        "system/revision/merge-rule",
        &[
            ("rules", false),
            ("keep_both_fields", true),
            // FOLLOWING Am. 5 (KEPT §3r.1): the order rides the record again.
            ("keep_both_order", true),
            ("keep_both_order_beside", true),
        ],
    );
}

/// ⛔ 3.21 §4.4.6 (FOLLOWING §26): `since` is `array_of system/hash` on `fetch-params` and on
/// `pull-params`, which carries it with the same meaning. A one-hash descriptor here is what go's
/// reflected `type_system_*_match` reads as a WARN, while every category stays green.
#[test]
fn since_is_a_list_of_hashes_on_fetch_and_pull() {
    for name in [
        "system/revision/fetch-params",
        "system/revision/pull-params",
    ] {
        let def = all_core_types()
            .into_iter()
            .find(|d| d.name == name)
            .unwrap_or_else(|| panic!("{name} is not registered"));
        let since = def
            .fields
            .iter()
            .find(|(f, _)| *f == "since")
            .map(|(_, spec)| spec)
            .unwrap_or_else(|| panic!("{name} declares no `since`"));
        let element = since
            .array_of
            .as_ref()
            .unwrap_or_else(|| panic!("{name}.since is not an array (3.21 §4.4.6)"));
        assert_eq!(
            element.type_ref.as_deref(),
            Some("system/hash"),
            "{name}.since's element"
        );
        assert!(since.optional, "{name}.since is optional");
    }
}

/// ⛔ **The two picks' params and results** (§4.4.15, §4.4.16). Per-file DRAFT
/// 10 §18.3 adds the per-call `strategy` to both params, which had no
/// descriptor here at all; the results' `conflicts` is
/// `array_of system/tree/path`, where ours declared (and emitted) a count from
/// the first release.
#[test]
fn the_picks_declare_strategy_and_name_their_conflicts() {
    for name in [
        "system/revision/cherry-pick-params",
        "system/revision/revert-params",
    ] {
        expect(
            name,
            &[
                ("prefix", false),
                ("version", false),
                ("parent", true),
                ("strategy", true),
            ],
        );
    }
    for (name, named) in [
        ("system/revision/cherry-pick-result", "source"),
        ("system/revision/revert-result", "reverted"),
    ] {
        expect(
            name,
            &[
                ("status", false),
                (named, false),
                ("version", true),
                ("conflicts", true),
                ("cascade_warnings", true),
            ],
        );
        let def = all_core_types()
            .into_iter()
            .find(|d| d.name == name)
            .unwrap();
        let conflicts = format!("{:?}", def.fields.get("conflicts").unwrap());
        assert!(
            conflicts.contains("system/tree/path") && !conflicts.contains("primitive/uint"),
            "{name}.conflicts is the paths: {conflicts}"
        );
    }
}
