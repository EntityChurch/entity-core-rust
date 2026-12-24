# entity-core-rust — status

_Updated: 2026-12-21 · last release: 0.11.0 (2026-12-03) · this release: 0.12.0, prepared on `dev`_

> **A note on the citations below.** Entries name the routing packet, handoff or
> validation report that produced them — files under `docs/outbox/`,
> `docs/status/`, `docs/archive/` and `docs/validation/reports/`. Those are
> **internal working memory and are not part of the public source mirror**, so in a
> published checkout those paths will not resolve. They are provenance for the
> cohort, not links. **Every claim an entry makes is stated in the entry itself**;
> nothing here requires opening one.

## Where it is

entity-core-rust is the Rust reference implementation of the Entity Core
Protocol (`ENTITY-CORE-PROTOCOL` 0.8.4.20) — a clean, ground-up implementation, one of three independent
references alongside the Go (oracle) and Python peers. Downstream, the
entity-browser and Godot apps consume its crates as an external dependency — a
Cargo git dependency pinned to a release tag, or a path dependency on a sibling
checkout while they are developed together. **A lone clone of this repo builds
standalone**: measured 2026-12-21 against a clean clone with no siblings present,
`make build` and `make test` exit 0 — 421 test binaries, 5,469 passed, 0 failed, 40
ignored. It needs `make`, `podman` and network access for the first build (base
images and crates.io).

The workspace is a strict, cycle-free crate DAG — `core/*` (ECF deterministic
CBOR → hash → entity → crypto/store/types → capability/wire/handler →
protocol/tree/peer, with `entity-core` as the facade re-export) — plus opt-in
protocol extensions (`extensions/*`), language/runtime bindings (`bindings/*`:
C FFI, Godot GDExtension, a higher-level SDK, and the wasm-worker stack), and
CLI tools (`entity`, `wire-conformance`, `fetch-published-fixture`). One
codebase serves three deployment roles: data toolkit, embedded peer, and
standalone server.

**Maturity: public research-preview; this release is 0.12.0.** Broad feature coverage —
all seven base extension handlers (inbox, continuation, subscription, clock,
revision, history, query), the identity/role/quorum/attestation trust stack,
the messaging/transport extensions (relay, route, discovery, registry),
encryption, compute, type-system, and WASM compatibility across every crate.
Crypto agility (Ed25519 + Ed448 keys, SHA-256 + SHA-384 hashes) is a
runtime/connection property negotiated in the handshake, not a build flag.
Known gaps are tracked in `docs/BACKLOG.md`; spec under-specifications found
while implementing are logged in `docs/SPEC-AMBIGUITIES.md` and routed upstream.
The protocol is **not** locked at 1.0, but the core wire format, capabilities,
and tree semantics are interop-validated against the Go and Python peers, not
just self-tested.

## Where we left off

_2026-12-21: **0.12.0 is prepared: it implements `ENTITY-CORE-PROTOCOL` 0.8.4.20, and it
breaks existing callers.** The protocol text is the protocol repository's
`specs/ENTITY-CORE-PROTOCOL.md`, sha256
`304338e21ae8ac10051eaf24795e2472bd8a990a153fff8063476438c4e582d0`. Against the Go implementation's cross-implementation oracle (its `validate-complete.sh`, all seventeen passes), the build before this release's last two fixes read pass 1 **2108 · 2084 P · 21 W · 1 F · 0 S** over check set `sha256:d1a94496…`, and every other pass clean except two that failed on that same check. **The one failure is fixed in this release:** a subscription's notification of a deletion carried `hash`, and the same oracle's `subscriptions` category now reads **46 · 45 P · 0 F · 1 S** (`sha256:a58068d6…`), where the build before read 44 P · 1 F; the skip is one unexercised surface, at both builds. Against the same oracle category by category (its `validate-peer`, same check set, one peer per build, the gate's posture), this release reads `revision` **132 · 132 P · 0 F** (check set `sha256:84f3889c…`) and `revision_perfile` **36 · 36 P · 0 F** (`sha256:8ca20ad7…`, two rows newer than the full run above), where the build before it read 125 P · 7 F and 5 P · 29 F on the 34-row set; no other category that runs against one peer differs between the two builds, beyond one capability row that varies from run to run on both. The full harness, which also runs the multi-peer passes, has not been re-run on the release build. Warnings are not failures, and the result is cohort-consistent, not independent proof of correctness._

_What is new for someone using it: folders kept in step between machines through the host
filesystem (`host/filesystem`, measured at 300 files, a git repository and five rounds of
edits between this implementation and the Go one in both directions); programs and
terminals run on a peer under a caller's grant (`host/process`, `host/workload`); every
operation reachable as a line of text in `entity shell`, which runs without a window; version
following for kept folders, with an edit made on two machines apart kept as two files and shown as one open
conflict on every machine until a person deletes one; and every native crate compiling for
Windows. What changed for an existing caller, and what to do about it, is in `CHANGELOG.md`
under 0.12.0, beginning with "Changed in ways that can break an existing caller". Whether a
0.11.0 peer and a 0.12.0 peer interoperate has not been measured; upgrade them together._

---

_2026-12-03: **0.11.0 is prepared: it implements `ENTITY-CORE-PROTOCOL` 0.8.4, and it is a
wire break.** The protocol text is the protocol repository's `specs/ENTITY-CORE-PROTOCOL.md`, sha256
`79f84bb1b76d3e05dfbba9690b745bda845f9965eab1fa6cb2d9e35157548668`. Against the Go
implementation's cross-implementation oracle, over its check set `sha256:1be2486c…` (the
digest as the oracle reports it), this implementation's gate exits 0 at **both** hash
formats: pass 1 **1957 · 1926 P · 31 W · 0 F · 0 S** at SHA-256 and **1957 · 1927 P · 30 W
· 0 F · 0 S** at SHA-384; the session layer is 0 F over both the `ecs` and `tls13`
bindings. That run was taken on the last draft before 0.8.4 was folded; the fold moved no
check, and the one change made here since adds a deadline to a refusal and moves no wire
shape. Warnings are not failures, and the result is cohort-consistent — the Go and Python
implementations pass the same check set — not independent proof of correctness._

_A 0.10.0 peer and a 0.11.0 peer cannot complete a handshake. What changed, and what a
caller must do, is in `CHANGELOG.md` under 0.11.0, beginning with "Changed in ways that can
break an existing caller" and "Upgrade notes"._

---

### Earlier

Dated entries before 0.11.0 are archived in `docs/archive/status/` (internal — they cite
handoffs and routing packets that do not resolve in a published checkout). What they add up
to is in **Where it is** above; nothing in this document depends on opening one.

## Next

Known gaps, each with what would make it worth doing, are in `docs/BACKLOG.md`;
under-specifications found while implementing are in `docs/SPEC-AMBIGUITIES.md`. The
open items after 0.12.0:

- **Folder sync: a change lost at the moment a peer shuts down is not recovered when it
  starts again.** A change lost while the peer runs is recovered from what it has stored;
  the evidence that recovery reads is held in memory, so it does not survive a restart.
- **Folder sync stores more than it needs.** The record of in-progress writes is rewritten
  whole for every entry, so a receiving peer stores 3–4 MB for 300 small files. Nothing is
  lost; it is waste, and it grows with the square of a batch.
- **Windows compiles and runs nothing yet.** Every native crate builds for Windows, and a
  terminal there is refused rather than offered; no test has run on Windows.

