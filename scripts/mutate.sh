#!/bin/bash
# Run one mutation against a row and restore the file — the way that cannot lie.
#
#   scripts/mutate.sh <file> <exact old text> <new text> <cargo test args...>
#
# The traps this exists to close (docs/agents/memory/TESTING-AND-EVIDENCE.md):
#   - a mutation whose text is not found applies nothing and reads as "the row is
#     vacuous": the old text must occur EXACTLY once, or nothing runs (exit 2);
#   - a file restored with `mv` keeps its backup's older mtime, cargo judges the
#     mutated build fresh, and the next run tests the mutation: the restore
#     `touch`es the file;
#   - a mutation that does not COMPILE fails every row and reads as "red", which
#     measures the edit, not the row: it is reported as such (exit 3);
#   - a mutation that makes a row WAIT (a peer that should have exited serves on)
#     hangs rather than fails: the run is bounded by MUTATE_TIMEOUT (default 900 s)
#     and a timeout is reported (exit 4), never read as either verdict.
#   - host cargo with no target dir writes the in-tree `target/`, the second tree meta's BND-2
#     retired: the run uses this checkout's bounded `-native` key (the Makefile's, swept by reclaim).
set -euo pipefail
f="$1"; old="$2"; new="$3"; shift 3
root="$(cd "$(dirname "$0")/.." && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.cache/cargo-target-entity-core-rust-$(printf %s "$root" | sha256sum | cut -c1-12)-native}"
"$root/scripts/reclaim.sh" --auto "$CARGO_TARGET_DIR"
mkdir -p "$CARGO_TARGET_DIR" && printf %s "$root" > "$CARGO_TARGET_DIR/.checkout"
bak="$(mktemp "${f}.mutate.XXXXXX")"
cp "$f" "$bak"
restore() { cp "$bak" "$f"; rm -f "$bak"; touch "$f"; }
trap restore EXIT
python3 - "$f" "$old" "$new" <<'PY' || { echo "MUTATION NOT APPLIED: the old text must occur exactly once in $f"; exit 2; }
import sys
path, old, new = sys.argv[1:4]
src = open(path).read()
if src.count(old) != 1:
    sys.exit(1)
open(path, "w").write(src.replace(old, new))
PY
echo "mutated $f; running: cargo test $*"
set +e
out="$(timeout "${MUTATE_TIMEOUT:-900}" cargo test "$@" 2>&1)"
code=$?
set -e
if [ "$code" -eq 124 ]; then
    echo "MUTATION TIMED OUT after ${MUTATE_TIMEOUT:-900} s: a row waited rather than failed; bound it"
    exit 4
fi
if grep -qE '^error(\[E[0-9]+\])?:.*|could not compile' <<<"$out" && ! grep -q '^test result' <<<"$out"; then
    echo "MUTATION DID NOT COMPILE: this measures the edit, not the row"
    grep -E '^error' <<<"$out" | head -3
    exit 3
fi
grep -E '^test .*FAILED|^test result' <<<"$out" || true
# Which assertion fired: a row looping over cases is red at ONE of them, and the verdict alone cannot say which.
grep -A3 "panicked at" <<<"$out" | head -12 || true
if grep -q '^test result: FAILED' <<<"$out"; then echo "RED"; else echo "SURVIVED: the row did not see this mutation"; fi
