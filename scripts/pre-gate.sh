#!/bin/bash
# Before the full gate: every crate this tree changed, with its integration tests — where the
# source scanners live — in minutes, not at `make test`'s twentieth minute.
#
#   scripts/pre-gate.sh [extra cargo test args...]      e.g. scripts/pre-gate.sh --features perfile
#
# Why (docs/agents/memory/TESTING-AND-EVIDENCE.md, "An ad-hoc `--lib` run skips the source
# scanners"): `--lib` never builds `tests/`, so `parent_reader_sites` and its kind go red only in
# the full gate, which then stops at the first failing binary. Bit 2026-12-19 and twice 2026-12-20.
# This does not replace the gate; it saves its cycle. Same bounded `-native` key as `mutate.sh`.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.cache/cargo-target-entity-core-rust-$(printf %s "$root" | sha256sum | cut -c1-12)-native}"
"$root/scripts/reclaim.sh" --auto "$CARGO_TARGET_DIR"
mkdir -p "$CARGO_TARGET_DIR" && printf %s "$root" > "$CARGO_TARGET_DIR/.checkout"
cd "$root"
# Changed or new files against HEAD, each mapped to the nearest Cargo.toml's package name.
pkgs=()
while IFS= read -r f; do
    d="$(dirname "$f")"
    while [ "$d" != "." ] && [ ! -f "$d/Cargo.toml" ]; do d="$(dirname "$d")"; done
    [ -f "$d/Cargo.toml" ] || continue
    name="$(sed -n '/^\[package\]/,/^\[/{s/^name *= *"\(.*\)"/\1/p}' "$d/Cargo.toml" | head -1)"
    [ -n "$name" ] && pkgs+=("$name")
done < <({ git diff --name-only HEAD; git ls-files --others --exclude-standard; } | grep -E '\.rs$|Cargo\.toml$' | sort -u)
if [ "${#pkgs[@]}" -eq 0 ]; then
    # Nothing uncommitted: the scanners below still read the tree as committed.
    echo "pre-gate: no crate changed against HEAD"
else
    mapfile -t pkgs < <(printf '%s\n' "${pkgs[@]}" | sort -u)
    args=()
    for p in "${pkgs[@]}"; do args+=(-p "$p"); done
    echo "pre-gate: cargo test ${args[*]} --tests $*"
    cargo test "${args[@]}" --tests "$@"
fi
# ⛔ The scanners that read OTHER crates' sources, whichever crates changed: they live in crates this change did not
# touch, so the run above never builds them (2026-12-20: `the_stringly_ops_only_shrink`, in dispatch, went red on an
# append-log change and only `make test` saw it). Found by their idiom, an integration test joining `..` onto its
# manifest dir, so a new one is included without editing this list.
scanner_re='CARGO_MANIFEST_DIR"\)\)?\.join\("\.\.|CARGO_MANIFEST_DIR"\)\s*\)\s*\.parent\(\)|join\("\.\./\.\.'
declare -A scan
while IFS= read -r f; do
    d="$(dirname "$f")"
    while [ "$d" != "." ] && [ ! -f "$d/Cargo.toml" ]; do d="$(dirname "$d")"; done
    name="$(sed -n '/^\[package\]/,/^\[/{s/^name *= *"\(.*\)"/\1/p}' "$d/Cargo.toml" | head -1)"
    [ -n "$name" ] && scan[$name]+=" --test $(basename "$f" .rs)"
done < <(grep -rlE "$scanner_re" --include='*.rs' bindings cmd core extensions 2>/dev/null | grep '/tests/' | sort)
for p in $(printf '%s\n' "${!scan[@]}" | sort); do
    echo "pre-gate: scanners: cargo test -p $p${scan[$p]}"
    # shellcheck disable=SC2086
    cargo test -p "$p"${scan[$p]}
done
