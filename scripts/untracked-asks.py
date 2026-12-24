#!/usr/bin/env python3
# untracked-asks.py — asks a sibling assigned to rust, in a packet no tracker of ours records.
#
#   scripts/untracked-asks.py [--since YYYY-MM] [--root <dir holding the sibling checkouts>]
#
# `../meta-tools/inbox` reads a packet's addressee block, so a packet `To:` go whose §0 table
# assigns rust an ask (`| R-18c-1 | rust (relay §1) | Build … |`) is listed to go and never to us.
# go's relay then has to carry it, and once it did not: arch's WORKLOAD Am. 15 work order sat
# unrecorded from 2026-12-18 until 2026-12-19 (a). This reads the ask tables instead.
#
# A row counts when its first `to` word names rust (`rust`, `rust (relay)`, `go, rust`, …), the
# packet is not recorded (its stem in no docs/status/TRACKER-*.md, and no state for it under
# `inbox --all`, which reads the watermarks), and the ask's id is in none of docs/status/,
# docs/outbox/ or docs/archive/ (an ask answered by id in a reply is answered). Run it with
# `inbox`, at session start and before the report (AGENTS.md *Our addressable name*).
#
# Exit 1 when anything is listed, so it can gate.

import argparse
import glob
import os
import re
import subprocess
import sys

SENDERS = ["entity-system-architecture", "entity-core-go", "entity-core-py", "entity-core-keystone"]
ROW = re.compile(r"^\|\s*\**([A-Z]{1,3}-\d{1,2}[a-z]'?-\d+[a-z]?)\**\s*\|\s*([^|]*)\|", re.M)
TO_RUST = re.compile(r"^(rust\b|core-rust\b|(go|py), rust\b|(go|py), (go|py), rust\b|rust, (go|py)\b)")


def main() -> int:
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap = argparse.ArgumentParser()
    ap.add_argument("--since", default="2026-12", help="packet date prefix to scan from (YYYY-MM)")
    ap.add_argument("--root", default=os.path.dirname(here))
    a = ap.parse_args()

    trackers = " ".join(
        open(f, encoding="utf-8").read() for f in glob.glob(os.path.join(here, "docs/status/TRACKER-*.md"))
    )
    corpus = " ".join(
        open(f, encoding="utf-8").read()
        for d in ("docs/status", "docs/outbox", "docs/archive")
        for f in glob.glob(os.path.join(here, d, "**/*.md"), recursive=True)
    )
    inbox = os.path.join(a.root, "meta-tools", "inbox")
    listed = ""
    if os.path.exists(inbox):
        listed = subprocess.run(
            [inbox, "--all", "--no-remote"], cwd=here, capture_output=True, text=True
        ).stdout
    recorded = {
        line.split()[2]
        for line in listed.splitlines()
        if len(line.split()) >= 3 and line.split()[0] != "new" and line.split()[2].startswith("ROUTING-")
    }
    found = []
    for repo in SENDERS:
        for f in sorted(glob.glob(os.path.join(a.root, repo, "docs/outbox/ROUTING-*.md"))):
            stem = os.path.basename(f)[:-3]
            if stem[len("ROUTING-"):] < a.since or stem in trackers or stem in recorded:
                continue
            for m in ROW.finditer(open(f, encoding="utf-8").read()):
                to = m.group(2).strip().strip("*").lower()
                if TO_RUST.match(to) and m.group(1) not in corpus:
                    found.append((repo, stem, m.group(1), to[:40]))
    for repo, stem, ask, to in found:
        print(f"{ask}  ({to})  {repo}: {stem}")
    if found:
        print(f"\n{len(found)} ask(s) to rust in packets no tracker records: read each, then record the packet.")
        return 1
    print("no untracked asks to rust")
    return 0


if __name__ == "__main__":
    sys.exit(main())
