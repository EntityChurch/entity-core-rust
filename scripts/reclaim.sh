#!/bin/sh
# reclaim.sh — bound everything this repo's `make` creates on the host (meta BND-1/3, 2026-12-14).
#
#   scripts/reclaim.sh [--act] [--auto <key-dir>]
#
# Dry run by default: prints what it would remove. `--act` removes it. `--auto <key-dir>` is what
# every build verb runs before it starts (it always acts): the verb that makes a cache grow is the
# one that bounds it, so nobody has to remember to run this.
#
# What it bounds, and the bound (AGENTS.md § *Setup / environment* names the same list):
#   1. ~/.cache/cargo-target-entity-core-rust-<key>[-native] — one per checkout, keyed by its path.
#      A key whose checkout is gone is removed (BND-1: the cache dies with its checkout). The
#      checkout is read from the `.checkout` marker the build verb writes; a key with no marker is
#      reported, never removed, since we cannot say whose it is.
#   2. A live key above TARGET_CAP_GB (default 80, logical `du`) is emptied and rebuilds from cold.
#   3. ~/.cache/scratch/entity-core-rust-* older than SCRATCH_DAYS (default 2) is removed. A session
#      deletes its own scratch at close; this catches the one that did not.
#   4. Free space: below FLOOR_GB (default 60) free, `--auto` refuses to CREATE a new key (meta §3.6).
#      A build reusing an existing key adds no cache and runs.
#
# Never removes a key a running container has mounted.
set -eu

CACHE="${HOME}/.cache"
PREFIX="cargo-target-entity-core-rust-"
CAP_GB="${TARGET_CAP_GB:-80}"
SCRATCH_DAYS="${SCRATCH_DAYS:-2}"
FLOOR_GB="${FLOOR_GB:-60}"

act=0
auto=""
while [ $# -gt 0 ]; do
	case "$1" in
	--act) act=1 ;;
	--auto) act=1; auto="$2"; shift ;;
	*) echo "reclaim: unknown argument $1" >&2; exit 2 ;;
	esac
	shift
done

mounted=$(podman ps --format '{{.Mounts}}' 2>/dev/null || true)
in_use() { case "$mounted" in *"$1"*) return 0 ;; esac; return 1; }

gb() { du -s --block-size=1G "$1" 2>/dev/null | cut -f1; }

remove() { # <path> <reason>
	if in_use "$1"; then
		echo "reclaim: keep   $1 ($2, but a running container has it mounted)"
	elif [ "$act" = 1 ]; then
		echo "reclaim: remove $1 ($2)"
		rm -rf "$1"
	else
		echo "reclaim: would remove $1 ($2)"
	fi
}

# 1 + 2: the per-checkout keys.
for key in "$CACHE/$PREFIX"*; do
	[ -d "$key" ] || continue
	if [ ! -f "$key/.checkout" ]; then
		[ -n "$auto" ] || echo "reclaim: unmarked $key ($(gb "$key") GB, owner unknown; not touched)"
		continue
	fi
	checkout=$(cat "$key/.checkout")
	if [ ! -f "$checkout/Makefile" ]; then
		remove "$key" "its checkout $checkout is gone"
		continue
	fi
	size=$(gb "$key")
	if [ "$size" -gt "$CAP_GB" ]; then
		if in_use "$key"; then
			echo "reclaim: keep   $key (${size} GB > ${CAP_GB} GB cap, but in use)"
		elif [ "$act" = 1 ]; then
			echo "reclaim: empty  $key (${size} GB > ${CAP_GB} GB cap; next build is cold)"
			find "$key" -mindepth 1 -maxdepth 1 ! -name .checkout -exec rm -rf {} +
		else
			echo "reclaim: would empty $key (${size} GB > ${CAP_GB} GB cap)"
		fi
	elif [ -z "$auto" ]; then
		echo "reclaim: live   $key (${size} GB of ${CAP_GB} GB, $checkout)"
	fi
done

# 3: our scratch.
if [ -d "$CACHE/scratch" ]; then
	find "$CACHE/scratch" -mindepth 1 -maxdepth 1 -name 'entity-core-rust-*' -mtime "+$SCRATCH_DAYS" |
		while read -r d; do remove "$d" "scratch older than $SCRATCH_DAYS days"; done
fi

# 4: the floor, for a build about to create a key.
if [ -n "$auto" ] && [ ! -d "$auto" ]; then
	free=$(df --output=avail -BG "$CACHE" | tail -1 | tr -dc 0-9)
	if [ "$free" -lt "$FLOOR_GB" ]; then
		echo "reclaim: ${free} GB free, below the ${FLOOR_GB} GB floor: not creating $auto." >&2
		echo "reclaim: run 'make reclaim' to see what is ours to free." >&2
		exit 1
	fi
fi
exit 0
