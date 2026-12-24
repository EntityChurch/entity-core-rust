#!/bin/bash
# Run one mutation against a row and restore the file — the way that cannot lie.
#
#   scripts/mutate.sh <file> <exact old text> <new text> <cargo test args...>
#
# Two traps this exists to close (docs/agents/memory/TESTING-AND-EVIDENCE.md):
#   - a mutation whose text is not found applies nothing and reads as "the row is
#     vacuous": the old text must occur EXACTLY once, or nothing runs (exit 2);
#   - a file restored with `mv` keeps its backup's older mtime, cargo judges the
#     mutated build fresh, and the next run tests the mutation: the restore
#     `touch`es the file.
set -euo pipefail
f="$1"; old="$2"; new="$3"; shift 3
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
cargo test "$@" 2>&1 | grep -E '^test .*FAILED|^test result' || true
