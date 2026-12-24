# Build, feature gates, and Rust idioms

> How the gate is scoped and where it does not reach: the cfg matrix, the package set, the rebuild traps, and the two Rust shapes that are expensive to retrofit.

Working memory for `entity-core-rust`, indexed from
[`INDEX.md`](INDEX.md). Entries are **findable by symptom** — the bolded lead
sentence is the shape you arrive with. Each carries its mechanism, its
enforcement point, and its provenance (the promotion ladder needs the source
commit; that is provenance, not session narration).

**An entry that could become a check SHOULD become one — and is then deleted
from here.** Memory is where a finding waits while it is still only prose.

## The cfg matrix — a gated symbol on both sides of a guard

**Run `make features` whenever a change adds or moves a guard, and always when it
touches `core/peer`.** `make test` and `make clippy` both run the *default* feature
set, so neither sees a symbol that only exists under some `#[cfg(feature = …)]`.
That gap is not theoretical: the §5.2 sub-dispatch denial (`90e60c0`) built its 403
body with `make_error_response_entity`, which was `#[cfg(feature = "compute")]` —
so with `compute` off the security guard did not merely lose its message, it
**failed to compile**, and had that helper been infallible the guard would have
compiled away silently. Green `test` + green `clippy`, defect intact. This is the
cfg-gating hazard already named below, from the other direction: not a gated symbol
misread as an absent surface, but a gated symbol quietly removing a guard that
depends on it. **A security invariant of the dispatch core must not be reachable
only through an extension's feature gate** — say so at the `fn` when you un-gate one.

**And the same shape one level IN, at the TEST set: `make features` runs
`cargo clippy -p entity-peer …`, with no `--tests`, so the (now 28-) configuration matrix
never compiles the test module — a `#[cfg(feature = …)]` mistake in a TEST is
invisible to the one gate that exists to find cfg mistakes.** *(Candidate: bit us
once, 2026-09-01, caught before landing.)* The FM-1 rows for the http-live transport
call `dispatch_session_envelope`, which is `#[cfg(all(feature = "http-live", …))]`;
written without a gate they compiled fine under the default set and would have broken
every config in the matrix that drops `http-live` — and all six `make` verbs would
still have gone green, because none of them builds `entity-peer`'s tests off-default.
**Enforcement:** when a test touches a cfg-gated symbol, run
`cargo check -p entity-peer --tests --no-default-features` (and `--all-features`)
directly — `make features` does not cover it, and the fix is not to widen that verb
casually, because `--tests` across 27 configurations is a different cost class.
**The corollary is the sharper half, and it is about where a CONTROL row lives.** A
fix's control — the row that fails if you "fixed" the defect by relabelling a
catch-all rather than by discriminating — is worthless in any configuration it does
not compile into. FM-1's anti-rename control is therefore on the **ungated TCP**
path, with the http-live rows gated beside it: the same rule as the `fn`-level one
above (*a security invariant must not be reachable only through a feature gate*),
applied to the test that proves the invariant rather than to the invariant.

## The package set — `default-members` IS the coverage boundary


**And the same shape one level out, at the PACKAGE set: `make test` / `make clippy` /
`make fmt` run `default-members`, so a member left out of that list is out of the gate
entirely — and the gate will report a green number for the set it ran.** This repo has
no CI workflows; every other `make` verb names its packages explicitly (`build` → `-p
entity-cli`, `wasm` → `-p entity-peer` + the worker crates, `features` → `-p
entity-peer`), so `default-members` **is** the coverage boundary, not a build-speed
knob. Six members sat outside it with no stated reason: `7c21d04` then changed
`make_execute_fn`'s signature and broke `entity-sdk`'s **compile**, `90e60c0` repaired
the call sites, and the §5.2 ceiling it introduced left `entity-sdk`'s
`follow_continuation_standing_leg_fires_cross_peer` red on `dev` for five days. Both
commits reported *"make test 115 suites green"* and both were honest about the set they
ran. Five of the six joined the list (2220 → 2628 tests, 116 → 127 suites, cold peak
2.12 → 2.37 GiB); `bindings/godot` got **`make godot`** instead, because `godot 0.4`'s
`codegen-full` is one rustc peaking at **4.44 GiB** against 2.12 GiB for the entire rest
of the workspace, and folding it in would have forced `CAP_MEM` from 4g to 8g for every
`make test` on every machine. That lane also selects `-p entity-sdk`: the sdk's
`identity`/`role`/`quorum`/`attestation`/`compute` features are default-off and godot is
the only crate that enables them, so 43 sdk tests live only in that unification group
(216 in `make test`, 259 in `make godot`). **A second lane is not a place to put a crate
you'd rather not build — it is a place where something is actually run, and you owe the
count that proves it.** **Enforcement, written at the `default-members` block
itself: an excluded member owes a comment naming the lane that covers it, exactly as the
four `bindings/wasm-worker-*` crates do** (`make wasm`) — or it belongs in the list. The
wrong fix is `--workspace` on `make test`: it compiles the wasm-only crates natively to
empty modules, which is coverage that reads as coverage and is not. Same check for any
*new* crate: `cargo metadata --no-deps --format-version 1 | jq -r '.packages[].name'`
against the default set before you claim the gate covers it. And when the reason for an
exclusion is **cost**, measure it — `cat /sys/fs/cgroup/memory.peak` inside the run
container, against a fresh `CARGO_TARGET_DIR` — rather than asserting the crate is heavy.

## Rebuild and mutation hygiene

- **⚠ A restore that preserves the backup's mtime makes `cargo` skip the rebuild, and the test you
  then run is about the PREVIOUS binary.** Cost ~10 minutes here chasing a "failure" that was a
  reverted mutation still linked in. `shutil.move`/`cp -p` back over a source file is the trap.
  `touch` every file you restored before re-running, and treat a `Finished … in 0.0Ns` with no
  `Compiling` line as the tell — it is the in-tree twin of the charter's *"check the build line or
  you have mutated a binary nobody re-made."*

## ⛔ A backgrounded gate's exit code is its WRAPPER's, so read the gate's own line (2026-12-13)

`(make test && make lint && …) >> log; echo "GATE EXIT $?" >> log` exits **0 whatever the gate did**, because the
last command is the `echo`. On 2026-12-13 the task notice said exit 0, a grep for `FAILED` found nothing (a clippy
error prints `error:`), and `0bfd5c60` was pushed with `make lint` red. Fixed forward in the next commit. **The wrapper
must exit with the gate's code:** `( … ) >> log 2>&1; rc=$?; echo "GATE EXIT $rc" >> log; exit $rc`. **Before
pushing, read the `GATE EXIT` line itself**, never the notice and never a grep for one failure word.

## SDK `'static` futures

- **SDK '`static` futures:** any `pub async fn(&self, ...)` on borrowed accessors
  (`IdentityOps`/`ComputeOps`/…) plumbed through a `BoxFuture<'static>` consumer trait must
  instead return `impl Future + Send + 'static` (drop `Send` on wasm32): capture Arcs/owned
  state up front, run in `async move`. `PeerContext` is not `Clone`. Retrofitting is a large
  refactor — reach for this shape from the start.

## The wasm lane's exact invocation, and the SELinux re-run

Moved out of `AGENTS.md` on 2026-10-15 when that file hit its 30 KiB cap — both are
*"only when you hit it"*, which is this file's criterion.

**`make wasm` runs this**; the list is here so a hand-run matches the lane:

```bash
cargo build --target wasm32-unknown-unknown -p entity-peer --no-default-features \
  --features "inbox,continuation,subscription,clock,revision,query,history,compute,handlers,identity,role,registry,discovery,type-system,content,signaling,network" \
  -p entity-wasm-worker-host -p entity-wasm-worker-proxy -p entity-wasm-worker-protocol \
  -p entity-session -p entity-local-files
```

- `websocket` is **excluded**: tokio-tungstenite does not compile for wasm32.
- ⛔ **`tls13` is excluded for the same reason** (added 2026-10-19): the binding is
  `tokio-rustls` over a TCP-shaped stream, which does not build for wasm32. The module is gated
  `#[cfg(all(feature = "tls13", not(target_arch = "wasm32")))]`, so the exclusion is enforced at
  the lib root and not only by the feature list. **This costs the wasm target nothing it is
  entitled to**: a browser peer's secure binding is `ecs`, *"the only secure binding a browser
  peer can complete"* (channel §5). ⚠ **In a build without it a TLS `ClientHello` falls through to
  *"opens no binding this responder serves"* and is closed with no byte** — the conformant answer,
  not a silent downgrade.
- `make wasm` always builds the three worker crates (since 2026-08-10), so there is nothing to
  add by hand.
- ⛔ **A new worker `Request`/`Response` variant bumps `PROTOCOL_VERSION`, even with no new wire
  type** (the v10 ruling, written above the constant: the handshake compares for equality, so
  an unbumped variant fails at decode instead). The crate's `CONTRIBUTING.md` step 7 said
  otherwise until 2026-11-05, when a sibling asked whose bump it was. That is "one rule, every
  statement" again: **the history paragraph above the constant is the ruling**, and anything
  else that states the rule restates it. Grep ``Bump `PROTOCOL_VERSION` `` before answering a
  bump question.
- `attestation` / `quorum` are **transitive via `identity`** — list them only when testing
  without identity.
- `local-files` MAY be enabled on wasm32 and is conventionally left out for clarity. ⚠ **Since
  K-12 (2026-11-05) the crate is NOT empty on wasm32**: its vocabulary (`types`,
  `domain_types`) is cross-target and the handler half is gated module by module, so the lane
  adds `-p entity-local-files` to build that half. A new module there is cross-target unless
  gated.
- A wasm check is owed for changes to **async/await, time, networking or spawn**, and is noise
  otherwise.

**The podman permission error that is not an error.** `could not parse/generate dep info …
Permission denied (os error 13)` is an **SELinux MCS relabel race** against the shared
`~/.cache/cargo-target-entity-core-rust` volume (`:Z` on a concurrently-used mount). **Re-run.**
⚠ It is not a signal about the diff, and reading it as one costs a bisect.
⛔ **With PARALLEL worktrees it is not a race, and re-running does not fix it** (2026-11-02:
three `make` runs from two agent worktrees and the main tree, all mounting the same caches with
`:Z`). Each container relabels the volume private to itself, so every other one fails, every
time. Give each tree its own caches on the command line (both are `:=`, so the override
wins), with a copied registry so no network is needed:
`cp -a ~/.cache/cargo-entity-core-rust ~/.cache/<tree>-registry` then
`make check CARGO_CACHE=$HOME/.cache/<tree>-registry TARGET_CACHE=$HOME/.cache/<tree>-target`.
⚠ **Separate caches do not help with ONE tree mounted twice**: the source mount (`$(CURDIR):/work:Z`)
is relabelled too (2026-11-18: a scratch-target `cargo test` beside a running `make test` failed
both, every time). **One container per tree at a time**: while a gate runs in the background,
do host-only work. ⛔ **Editing a file the gate compiles is NOT host-only work**: the gate then measures no commit
(2026-12-16 (c): a checkout fix edited during `make test` over two landed patches; caught, the run and its container
stopped, the fix committed first and the gate run once over the tip). Commit, then gate; write only `docs/` meanwhile.
⚠ Stopping the gate's task does not stop its `podman run`: `podman ps`, then `podman stop` the one you started. ⚠ **It also presents as ``Error: file `/work/…` does not exist``** from `cargo fmt`, with
every later verb exiting 2 (2026-11-22 (b): one targeted `cargo test` beside a background gate). ⚠ **A separate `CARGO_TARGET_DIR` alone is not separate caches**: the
REGISTRY volume is relabelled too (2026-11-18 (i): a baseline build in its own worktree with its own
target, sharing the registry, failed itself and the gate's `make lint`). Copy the registry, or wait.

---

## Adding a feature: the three places, and the one that is easy to miss

*(2026-10-19, adding `tls13`.)*

A new `entity-peer` feature is **not** done when `Cargo.toml` compiles. Three edits, and the
matrix is the one with no compiler behind it:

1. **`[features]` in `core/peer/Cargo.toml`** — and in `default` if it should be on. ⚠ A
   target-table optional dep (`[target.'cfg(not(target_arch = "wasm32"))'.dependencies]`) is
   nameable from a feature as `dep:<name>`, which is how a native-only binding is gated.
2. **`PEER_FEATURES` in the `Makefile`** — ⛔ **this is the edit with no compiler behind it.**
   `make features` clippies each feature *alone*; a feature absent from the list is simply never
   built in isolation, and the lane reports green. The symptom is a module that only ever
   compiles under feature unification, which is exactly the blindness the matrix exists for.
3. **`WASM_FEATURES`, if it belongs in the wasm lane** — and if it does not, say so at the
   exclusion and gate the module at the lib root as well, so the two cannot disagree.

**Measured cost of `tls13`:** no new crates in `Cargo.lock`. `rustls`/`tokio-rustls` were already
there transitively via `reqwest`'s `rustls-tls`; `ml-kem`, `x25519-dalek` and `ed25519-dalek` were
already direct edges elsewhere in the workspace. All five became direct edges of `core/peer`.

⛔ **`aws-lc-rs` was deliberately NOT taken.** It is where `rustls` keeps its own
`X25519MLKEM768`, and it would put `cmake` plus a C toolchain in the build image for one key
exchange group — and break the pure-Rust property the `ecs` suite's `ml-kem` choice rests on.
The group is instead composed from the primitives already in the tree through `rustls`'s public
`SupportedKxGroup` seam (`core/peer/src/tls13/kx.rs`), and the composition is checked against the
published cross-stack vectors rather than trusted.

## `entity-sdk`'s features are not built one at a time by any lane (2026-12-10, candidate)

**Symptom:** `entity-shell-port` named `entity-sdk` `features = ["compute", "identity"]` and the SDK did not compile:
`identity.rs` uses `crate::attestation`, gated on a feature `identity` did not enable. Every consumer (Godot, the
browser, the worker host) named `attestation` beside it, so no build ever had `identity` alone. **Fixed:** `identity`
enables `attestation`. **Why nothing saw it:** `make features` walks `entity-peer`'s matrix only (`-p entity-peer`),
and every other lane builds the SDK at a consumer's unified set. **Candidate check** (once more and it earns a lane):
`cargo check -p entity-sdk --no-default-features --features <f>` for each feature in its `[features]` table.

## A helper whose every caller is feature-gated is dead code only `make features` sees (2026-11-07)

**Symptom:** `make features` fails at `--no-default-features` with `function … is never used`,
on code no recent change touched.

**Mechanism.** `bootstrap_registered` (K-21) had five callers, each inside an extension's
`#[cfg(feature = …)]` block, and no cfg of its own. `make test`, `make lint`, `make godot` and
`make wasm` all build default or wider feature sets and stay green; only `make features` builds
the narrow arms. It sat red from its introduction until a later session ran the verb.
**Rule:** a helper is gated on the union of its callers' features. **Run `make features` whenever
a change adds a helper called only from cfg'd blocks**, not only when it adds a cfg itself.
**Enforcement:** `make features` (the `--no-default-features` arm).

## The browser stores have their own lanes, and `make features` reaches neither (2026-11-17)

**Symptom:** a change to `core/store/src/{idb,opfs,journal,write_behind}.rs` or the SDK's disk
barrier is green under `make test` · `make lint` · `make godot` · `make wasm` and wrong in a
browser. `idb.rs`/`opfs.rs` are `wasm32` behind features nothing native enables;
`write_behind.rs` and `journal.rs` also build natively under `cfg(test)` (over the fault-injecting
fake), and that is all `make test` sees of them.

- **`make test-browser`** runs `idb_browser`, `idb_worker_browser`, `opfs_browser` and the SDK's
  `idb_barrier_browser` in headless Firefox (`BROWSER_TEST_CRATES` / `BROWSER_TEST_SDK`). Its image
  apt-installs Firefox and fetches geckodriver, so it needs the network. It is in `make check`. Since
  step 5 (e) it runs **the store contract suite** on IndexedDB (page and worker) and OPFS
  (`the_shared_suite_runs_on_*`), and both stores are one core (`write_behind.rs`) over two media.
- ⚠ **An OPFS store's journals stay locked while ANY clone of its core lives** — a checkpoint handle
  (`OpfsStore::checkpoint`), a drain in flight, a retry backed off after a failed batch. A reopen of the
  same root in that worker then fails `createSyncAccessHandle: NoModificationAllowedError`, which reads
  like a leaked `JournalHandle`, not like a held handle in the row's own scope (2026-11-19: one row's
  `cp` outlived its store). Checkpoint, drop every handle, then reopen. Enforcement: the doc on
  `OpfsStore::open`, and `a_full_disk_is_storage_full_and_loses_nothing`, which drops its handle.
- **`make lint`** clippies `entity-store` for wasm32 three times: all three features unified with
  the browser tests, then `wasm-idb-persist` alone and `wasm-persist` alone (`--lib`). The unified
  lane cannot see a helper gated for one store that the other does not build (`js_error`).
- **`make features` covers only `entity-peer`**. `entity-sdk`'s `wasm-idb-persist` and
  `subscription`, and `entity-store`'s `testing`, are in no per-feature lane; build the
  combinations a change touches by hand (`cargo build --target wasm32-unknown-unknown -p entity-sdk
  --no-default-features --features …`, with and without `wasm-idb-persist`).
- ⚠ **A wasm panic does not unwind**: a `Drop` guard that resets a `testing::` fault hook never runs
  when the row fails, and the hook then fails the NEXT row. Reset the hook straight after the
  faulted call, before any assertion (`an_upgrade_that_cannot_carry_the_v1_headers_upgrades_without_them`).

Provenance: `PLAN-2026-11-17-a` W-A4, after 26 store commits landed with these lanes in the
`Makefile` and in no doc.

## An "unused import" from `cargo check --all-targets` can be used by the TEST build (2026-11-18)

- A `use entity_store::{.., LocationIndex}` reported unused names the **library** target; the file's
  `#[cfg(test)] mod tests { use super::*; .. }` still used it. Removing it broke `make test` and `make lint`
  across seven crates. **Move the import into the test module** (`use entity_store::LocationIndex;`) rather
  than deleting it, then re-run `cargo check --all-targets` **before** the gate: the warning is per target,
  and the fix for one target is a break for the other.

## A workspace `clippy.toml` rule reaches `bindings/godot`, and the native census does not (2026-11-18)

- `clippy.toml`'s `disallowed-methods` (step 3's lock on `ContentStore::get`) applies to every package clippy
  runs on, and `make godot` runs clippy on `bindings/godot`, which is outside `default-members`. The census
  (`cargo clippy --all-targets`, default members) never saw its three sites, so the rule went in green on
  `make lint` and red on `make godot`. **A lint rule added at the workspace root owes every clippy lane in the
  Makefile, not just `lint`:** `lint`, `clippy-wasm` and `godot`.

## Splitting a migration across parallel worktrees (2026-11-18, step 3)

**Symptom:** a parallel agent's branch is based on an old commit, or every agent's gate is green and the merge is red.

**Mechanism.** (1) An agent worktree was created at an old release commit, not at `dev`'s tip. All three agents
found this only because their brief named the base SHA. **Name the base SHA in the brief, and tell the agent to
verify it before the first edit.** (2) A source-scanning gate over the whole workspace (`status_code_vocabulary.rs`,
the `*_sites.rs` gates) judges the **union** of the branches, which no agent ever built. One agent's test tuple
`(STATUS_OK, "fast_forward")` read as an emitted code only once merged. **Each agent gets its own caches**
(`CARGO_CACHE`/`TARGET_CACHE` copies), **its own crates and a disjoint `core/*` rule** (add a sibling, never change a
shared signature), and **the full gate runs once, on the merge, before anything is pushed.** While agent worktrees
live under `.claude/worktrees/` in this tree, no container may mount the main tree (`:Z` relabels them too).
**Enforcement:** the full gate on the merge commit. There is no check for the base SHA; it is a brief line.

⛔ **The Agent tool's `isolation: "worktree"` is created from the DEFAULT branch (`master`, the last release), not
from `dev`** (2026-11-18, step 4: all four agents' worktrees were at the `0.10.0` cut, 339 commits behind; the brief's
base-SHA line stopped every one before an edit, which is the line paying for itself). **Create the worktrees
yourself** — `git worktree add -b step4-a /tmp/step4-a <sha>`, outside the main tree so no container's `:Z` mount
reaches them — and hand each agent its absolute path with the instruction to use it for every read and command.

⚠ **`Cargo.lock` is not committed, so a fresh worktree resolves a fresh one**, and that is not a no-op: on
2026-11-18 it floated `wasm-bindgen` to 0.2.130 while the `wasm-test` image pins its runner to 0.2.129, and
`make test-browser` failed with *"rust Wasm file schema version: 0.2.130 / this binary schema version: 0.2.129"*
before any test ran — a failure of the worktree, read at first as one of the change. **Copy the main tree's
`Cargo.lock` into a gate worktree before `make`**; every other lane passed on the floated lock, so only the browser
lane shows it.

⛔ **A `CARGO_TARGET_DIR` shared between worktrees serves you ANOTHER tree's build as `Fresh`** (2026-11-21,
G-20c-2). Cargo hashes a workspace member's artifact by its path *relative to the workspace root*, so every worktree
of this repo writes `libentity_query-<same hash>.rlib`; a sibling agent's newer build of its own tree is then
up-to-date against your older mtimes, and your crate fails with *"cannot find function … in crate"* for code you can
see — or, worse, a row passes against code that is not yours. `cargo test -v` shows `Fresh entity-query (…your
path…)`. **`touch` every file you changed before a run you will cite**, and re-run after a mutation restore (the
`touch` in `TESTING-AND-EVIDENCE.md`'s mtime entry). A private target dir avoids it at the disk cost the shared one exists to save.

## A function-level clippy allow hides every NEW lock entry; the census is the compiler (2026-11-18, step 5)

K-63 put 42 more items into `disallowed-methods`, and clippy reported **31** new sites. The compiler then found
**224** production uses of the same items. Steps 3 and 4 had left `#[allow(clippy::disallowed_methods)]` on
whole functions, and one allow silences **every** entry, past and future. So a lock widened over a tree that
already carries allows prints a short list that reads as the whole one. It stays the right instrument for a tree
with no allows (browser-rust's), and for stopping a new use in a function that has none.

**The census for "who still calls X" is a scratch worktree:** put `#[deprecated(note = "step5")]` on every item;
strip `#[allow(deprecated)]` / `#![deny(deprecated)]` (a `deny` stops the crate, and with it every dependent);
run `RUSTFLAGS="--cap-lints warn" cargo check --message-format short` for production and `--all-targets` for
everything, with its **own** `CARGO_TARGET_DIR` so it does not hold the gate's lock; then count the
`use of deprecated` lines by item and file. ⚠ **Renaming or deleting the item is not a census**: the first
crate that fails to compile hides every crate downstream of it. ⚠ `--all-targets` counts in-file
`#[cfg(test)]` modules as part of `src/` files, so only the second run separates production from test.

⚠ **A crate-scoped run cannot see a file gated on a feature the WORKSPACE turns on** (2026-11-18, step 5 (c)):
`core/peer/tests/restart.rs` is `cfg(feature = "sqlite")`. An agent's `cargo clippy -p entity-peer` left the
feature off, never built the file, and dropped a file-level allow it still needed. `make lint` (workspace feature
unification) caught it at the merge. Brief an agent to run `--features` its crate's feature-gated test files need,
and run the workspace lint on the merge, never only the agents' green runs.


## ⛔ A wasm32-only crate is linted by no lane unless a lane names it — and clippy cannot see `drop(guard)` (2026-11-19)

**Symptom:** the worker host carried `#![allow(clippy::await_holding_refcell_ref)]` as "known debt" while four of its
handlers held `state.borrow()` across an await (a concurrent `borrow_mut` panicked the worker), and nothing in the
gate would have said so had the allow been deleted: `bindings/wasm-worker-host` is `#![cfg(target_arch = "wasm32")]`,
so the native clippy compiles an empty crate, and `make lint`'s wasm lane linted only `entity-store`.

**Rule:** a wasm32-only crate is in a wasm clippy lane by name, or its lints are unenforced (`make lint` now lints
`entity-wasm-worker-host`). ⚠ **`await_holding_refcell_ref` does not recognise an explicit `drop(st)` before the
await** (the four handlers that already dropped it were flagged too): scope the borrow in a block that YIELDS the
owning future, and await outside it. **Enforcement:** the `make lint` lane, which names the worker host, proxy and protocol crates (proxy and protocol
joined 2026-12-04, once the two `entity-sdk` warnings that kept them out were fixed in a build without
`continuation`).

## os error 13 from ANOTHER PROJECT: a container mounting the parent directory (2026-11-19)

**Symptom:** `could not parse/generate dep info … Permission denied (os error 13)`, or `could not find Cargo.toml in
/work`, recurring on re-run, with no container of ours running in parallel. **Cause:** another project's container
mounting a parent directory that contains this tree relabels `/work` under ours; seen with an
`entity-workbench-go` `golang` container running `make test-each-native`. **Check:** `podman ps`, then
`podman inspect <id> --format '{{range .Mounts}}{{.Source}} {{end}}'` for a mount of the parent directory; wait for it
to exit, then re-run. ⚠ **A project that starts a fresh container every minute or two never "exits"** (2026-11-19: a
stream of `golang:1.25` runs, seen in `podman events --since 45m --filter event=start`, which also shows the `--rm`
ones `podman ps -a` has already forgotten). Then run our lanes **unlabelled**, the same verbs:
`make <verb> CAP_CPUS="4 --security-opt label=disable"` — podman neither relabels our volumes (so we stop
disturbing theirs) nor is blocked by their labels. A local choice for one gate run, not a Makefile default. ⚠ Also check for a HUNG container of our own image from an earlier session (one sat 38 h idle
in `cargo test`, holding `/work` and both caches): process killing is denied, so name it to the operator.

**Symptom:** a native `cargo` build in a worktree fails with `cannot find function X in crate Y` / `no method named X`
for a symbol you just added, then passes on a re-run, or a test run "passes" a change you know it cannot.
**Cause:** several worktrees sharing one `CARGO_TARGET_DIR`. Cargo hashes a workspace member's path relative to the
workspace root, so every worktree's `entity-protocol` is the SAME artifact, and a sibling seat's build of its own
source is "fresh" against yours by mtime. **Check/remedy:** `touch` every file you edited (and the crates downstream of
a changed signature) immediately before each `cargo` invocation, and re-run once before believing an error or a pass.
A mutation harness has to touch before every mutant, or it measures the other seat's tree. (2026-11-21.)

## ⛔ A CARGO_TARGET_DIR shared between WORKTREES reuses another tree's artifacts (2026-11-21)

**Symptom:** `cargo check` in a worktree fails on code that is not in it — *"missing field `nonce` in
initializer of `CapabilityToken`"*, *"variant `Issuance::Records` has no field named `held`"*, or a field you
just added *"does not exist"* — while `grep` shows your source is consistent. **Mechanism:** cargo hashes a
path dependency by its path **relative to the workspace root**, so every worktree of this repo produces the
same artifact names, and freshness is by mtime: another checkout's newer build of a crate you did not touch is
"fresh" for you, built from its source. **Rule:** one target directory per worktree
(`CARGO_TARGET_DIR=<worktree>/target`, or `/target` inside it, which `.gitignore` covers), never the main
checkout's when another agent may build concurrently. A parent-commit A/B build from `git archive` needs its
own directory too.

## ⛔ Merging parallel agent branches: a rule one branch MOVED and another EDITED (2026-11-21)

**Symptom:** a merge conflict in the OLD home of a function, where one side is a one-line call into a new shared
home and the other side is a rewrite of the old body. **What happened:** the subscription branch moved the
standing-principal verifier from `core/peer` (`standing_principal_pass`) to `core/protocol` (`standing.rs`), so the
boot re-arm could ask the same predicate. The -K DRAFT 3 branch rewrote the old copy so the issuance record became
its own step after revocation. Taking either side would have been wrong. "Ours" drops -K's order from the shared
verifier, so the boot re-arm keeps the DRAFT 2 order. "Theirs" brings back a second statement of the rule.
**Remedy:** apply the edit in the NEW home, keep the old site as the call, and re-pin every site gate that counts
the rule's call (`issuance_record_sites.rs` failed on exactly this: `connection.rs 2 → 1, standing.rs 1`). The
gate failing is how you know the move was recorded. ⚠ The same merges also left **new test literals from one
branch missing a field another branch added** (`CapabilityToken.nonce` at 6 sites, across three merges): the
compile catches those, so `cargo check --workspace --tests` in a target dir no worktree shares, after each merge.
**Merge order that worked:** one branch at a time, the full `make` gate after the first four and again at the end,
and no merge while a gate runs over the tree.

## ⛔ An agent worktree is cut from `origin/HEAD`, which is `master` — the RELEASE CUT, not `dev` (2026-11-22)

**Symptom:** an agent in an `isolation: worktree` reports a file you can see on `dev` missing (`admit.rs` *"does
not exist"*), or its fix lands against code that was replaced weeks ago. **Mechanism:** the worktree is created at
`origin/HEAD`, and `origin/HEAD -> origin/master`, which here is the last release cut (2026-11-22: `0.10.0`, **500
commits behind `dev`**). Nothing in the agent's view says it is old: the tree builds and the tests pass, against
the wrong code. All four agents of the 2026-11-22 build caught it only because each happened to compare against
`dev`. **Rule:** every worktree-agent prompt says *"first: `git merge-base --is-ancestor <dev tip> HEAD` or
`git merge --ff-only <dev tip>`"*, and **before merging an agent branch, check its base**
(`git merge-base --is-ancestor <dev tip at dispatch> <branch>`): a branch cut from `master` merges into `dev`
as a 500-commit revert attempt, not a fix.
⚠ **Same build: parallel podman runs sharing the cargo REGISTRY** (`~/.cache/cargo-entity-core-rust`, `:Z`) hit
`os error 13` repeatedly, and once had source files vanish mid-build, as each container relabelled the shared
mount. A private `TARGET_CACHE` is not enough; one agent copied the registry too. Expect re-runs; it is not code.

## Our target cache grows without bound and filled the host disk (2026-12-04)

**Symptom:** podman fails at the image commit with `database or disk is full`, and every seat's build on the host
stops. **Cause:** `~/.cache/cargo-target-entity-core-rust` (the Makefile's `TARGET_CACHE`, also written by
meta's oracle runs) had reached **194 GB**: cargo never evicts, and every feature set, profile and target
accumulates. Cleared with nothing running, a cold `make lint` took 91 s and left 2.6 GB. **Rule:** it is a cache
we create. When the disk is tight, check its size first (`du -sh`), and delete it if no `cargo`/`rustc` is
running. Do not hand that to the operator. A cache per checkout multiplies the problem: another checkout passes
its own `TARGET_CACHE` and deletes it after.

## `make test` runs `--release`, so a dependency's `debug_assert!` never fires in the gate (2026-12-06)

**Symptom:** a native `cargo test` (debug) panics *inside tokio* — `read_to_end.rs: assertion left == right` — on
a row `make test` passes, and the panic is there with your change stashed.

**Mechanism.** The gate is `cargo test --release`. tokio states `AsyncRead`'s contract — *an `Err` advances
nothing in the buffer* — as a `debug_assert!`, so only a debug build checks it. `preauth::Counted::poll_read`
returned its §4.10(g) refusal after the inner read had already filled the buffer; release builds never noticed.

**Enforcement:** none in the gate by construction. **Run the crate you touched natively in debug at least once**
(`cargo test -p <crate>`); a panic inside a dependency there is a contract we broke, not noise. Fixed by rolling
the buffer back (`buf.set_filled(before)`) before the `Err`.

## ⛔ A host runs our code UNOPTIMIZED, and `--release` hides what only a debug build costs (ratified 2026-12-10)

**Second time, different shape** (the entry above is the first): K-85/K-86 (browser-rust `-09-l`). Their two-peer
tests aborted with `has overflowed its stack` at our `dev` while every row of ours was green. `881a7769` and
`59b05bc6` each added awaits to `make_execute_fn_marked`, and an unoptimized build gives every future built inline,
and every `builder = builder.x(..)` temporary, its own slot in the poll frame: **~560 KiB per nested dispatch**
(gdb, frame `sp` deltas: the body 273 K, `scope::run` 155 K, the outer block 129 K), and a folder run nests two.

**Fix shape:** `connection.rs::in_own_frame` builds a large future in a frame of its own and keeps only the box; the
handler context is built in an immediately-called closure. **Measure, don't guess:** run the overflowing binary under
host `gdb` and rank frames by `sp` delta (`~/.cache/scratch/entity-core-rust-k86/frames.py` was the script: walk `newest_frame().older()`
reading `sp`). Named locals were all small; the cost is anonymous temporaries.

**Enforcement:** `make test` now runs `make test-stack` after the release suite:
`a_two_peer_run_fits_a_test_threads_stack.rs`, unoptimized, on a **named** 2 MiB thread (so `RUST_MIN_STACK` cannot
hide it). Red at `f8ede7da` (measured), green after. ⚠ The row's own harness frames are ~1.3 MiB (unboxed test
futures, on purpose: a host awaits a run in place), so its headroom is the kernel's and SDK's, not a constant.


## ⚠ `Cargo.lock` is not committed, so a green `make lint` is the lockfile's (browser-rust K-84, 2026-12-09)

**Symptom.** A clean checkout (`git archive`) failed `make lint` with `use of deprecated function
rustls::crypto::ring::default_provider`, and this checkout lints `rc 0` on the same commit.

**Mechanism.** `.gitignore` lists `Cargo.lock`, so a fresh resolve takes the newest semver-compatible release.
`rustls` 0.23.48 deprecated the `ring` provider, and `-D warnings` makes a deprecation an error. Our on-disk lock held
0.23.45.

**Fix and enforcement.** `core/peer/src/tls13/mod.rs`'s `provider()` takes the call under a scoped
`#[allow(deprecated)]`, because it replaces the one part the note is about (`kx_groups`). To reproduce a fresh-resolve
red: a scratch worktree, copy the lock, `cargo update --offline -p <crate> --precise <ver>`, then `cargo clippy
-D warnings`. ⚠ No gate resolves fresh; the next upstream deprecation will reach a new clone first.

## Parallel build agents: the worktree base, and a warm target per worktree (2026-12-09)

**Symptom.** A spawned agent reads code weeks old, or each agent spends 25–50 minutes cold-building the workspace.

- ⛔ **The Agent tool's `isolation: "worktree"` cuts from the DEFAULT branch (`origin/HEAD` → `master`), not `dev`.** On
  2026-12-09 five agents started on `master` (the 0.11.0 release era, 70 commits behind). Create the worktrees yourself
  (`git worktree add -b <branch> ~/.cache/scratch/entity-core-rust-<run>/wt-<name> <dev sha>`), have each brief state the path and the
  expected `git log -1`, and tell agents to work only there.
- ⭐ **A warm target per worktree costs five seconds:** `~` is btrfs, so `cp -a --reflink=always target
  ~/.cache/scratch/entity-core-rust-<run>/target-<name>` shares every block until written. Native builds embed the worktree path, so
  workspace crates rebuild once and third-party deps do not. Each agent's first `entity` build took ~35 s, against 25–53
  minutes cold the round before. Never share one target dir between worktrees (the entry above).
- Name `scripts/mutate.sh` in the brief (`TESTING-AND-EVIDENCE.md`).

## Where the gate spends its time (measured 2026-12-09)

`make check` + `wasm` + `features` at `CAP_CPUS=16 CAP_MEM=8g`, incremental on the container cache after a five-slice
merge: **lint 49 s · test 192 s · godot 45 s · test-browser 116 s · wasm 11 s · features 117 s, about 8m50s**. The
previous round's `make check` alone was 12m45s at the default `CAP_CPUS=4` (not a controlled A/B: different deltas).
Inside `make test`, the release compile is 2m27s and running 4486 tests is under a minute; one binary,
`a_dial_into_a_silent_counterpart_ends` (20 s, it waits out a real establishment deadline), is a third of the run.
`CAP_CPUS ?= 4` is a fleet guard on a shared host, so raise it per run or in `caps.local.mk`, not in the default.

## `make lint` runs wasm clippy over the SDK convention crates (2026-12-09)

`WASM_SDK_CLIPPY` names every `bindings/sdk-conventions/*` crate with a `cfg(target_arch = "wasm32")` arm. The native
clippy never compiles those arms; before the lane, the Worker dispatch arm failed `unnecessary_fallible_conversions`
twice with every gate green (entity-browser-rust B-348). A new convention crate with a wasm32 arm joins the list.

## ⛔ `:Z` mounts made concurrent builds kill each other; the Makefile mounts unlabelled now (2026-12-10)

**Symptom:** `Permission denied (os error 13)` on the registry or `/target`, in our build or a sibling's clone of ours,
whenever two containers ran at once (browser-rust's scratch clone, agent worktrees, this checkout). **Mechanism:** `:Z`
relabels a mount private to ONE container; the second container's relabel took it from the first. **Fixed:** every
`podman run` in the Makefile uses `--security-opt label=disable` with no `:Z`, and `TARGET_CACHE` is keyed by the
checkout's path (`CHECKOUT_KEY`), so two trees never share a target. A hand-written `podman run` (agents, probes) must
do the same: `--security-opt label=disable`, its own target dir.

## ⛔ Two seats, one tree: isolation, landing, ownership (decided 2026-12-10)

browser-rust writes `bindings/` in this repo and lands on our `dev`. Collisions came from three causes, none of them
git's: commits made **in our checkout** and left for us to push (`-09-d`/`-09-e`); our batch landing **while theirs was
being gated** (their rebase and second gate run, `-10-e`); and **nobody owning the seam crates** (`ceb259fc` →
revert `133ae713` → reapply `9036ea41`, 25 minutes, 12-09). The design has two halves.

### 1. Isolation while working: one writer per checkout

- **`entity-core-rust/` (this checkout) is ours alone.** Nobody else commits in it, and we commit in no one else's.
- **browser-rust works in its own CLONE of this repo**, not a `git worktree add` on ours: a worktree shares our `.git`
  (refs, objects, locks), which is writing a sibling's git. A clone isolates the same and touches nothing of ours.
- **Our parallel agents use worktrees** (`isolation: worktree`; cut from `dev`, see *the worktree base* above) and are
  removed at close — a worktree's target is ~30 GB once wasm and the e2e lanes have built.
- Builds are already isolated: one target per checkout path, a shared registry cargo locks, unlabelled mounts
  (`73e9c20c`). `Cargo.lock` is not committed, so it is never a conflict.

### 2. Landing: `dev` is the one integration branch, and every push is a fast-forward

1. **Start a unit with `git pull --ff-only`.**
2. **Before pushing, `git fetch`.** If `origin/dev` moved, `git rebase origin/dev` — only commits that were never
   pushed — and **run the gate again at the tip you will push.** The gate a landing cites is the gate of the exact tree
   pushed (browser-rust already checks the diff hash of what it gated against what it commits).
3. **A rejected push is step 2 again.** Never `--force`. If the rebase would touch anything already pushed, stop and ask.
4. **Shared-file conflicts are mechanical:** `CHANGELOG.md`, keep both lines (each lander writes its own); the
   workspace `Cargo.toml`, keep both member lines.
5. **Every landing in the other seat's tree carries a packet** naming its commits and the gates run (both seats do).

### 3. Ownership: who writes where

| lane | writes |
|---|---|
| `core/*`, `extensions/*`, `cmd/*`, `conformance/`, `docs/`, `Makefile`, the workspace's config beyond member lines, `bindings/{godot,ffi}`; **the supervisors in `bindings/sdk-conventions/{process,workload}`** (agreed, browser-rust `-16-b` CR-16b-1) | **core-rust** |
| `bindings/sdk-conventions/*` except `port` and those supervisors; `bindings/wasm-worker-*`; `bindings/{shell,shell-port}` (the operator, 2026-12-14, browser-rust `-14-c` CR-14c-1) | **browser-rust** |
| a **caller-side** addition in `bindings/sdk-conventions/{process,workload}` (a client fn, `review`) | **either seat, named in a packet** |
| **seams:** `bindings/sdk` (`entity_sdk`), `bindings/sdk-conventions/port` | **the seat that has CLAIMED it** |

- **Outside your lane, send a patch; the owner lands it.** One exception: a **mechanical call-site follow-on of your own
  change** (a rename, a new required argument), in the same commit, named in the packet. A behaviour change in the
  other lane is never a follow-on.
- **A seam is claimed by packet** (*"claims `bindings/sdk-conventions/port` for step 4 C1"*) and released by the packet
  that lands the work. One claimant at a time; the other seat sends patches meanwhile.
- **An UNCLAIMED seam is landed by the seat that needs it**, from its own clone, gated at the tip, with a packet (added
  2026-12-10, the first time a patch reached a seam just released). A claim serializes concurrent work in a seam; it
  is not ownership, and between claims nobody waits on the other to land.
- **The lander owns the green tip, every workspace caller it broke, and its CHANGELOG line.**
- **A placement disagreement is a packet, never a revert.** The placement rule is `-09-h` §2 as `9036ea41` reads it:
  host-neutral convention code lives in `sdk-conventions`; the browser keeps what touches the DOM, its composition
  and its product choices. Revert only to fix a red tip.
- **Review is after the fact:** the owner reads the other seat's landing in its lane at the next inbox run, and a
  defect goes back as a packet.

⚠ **Enforcement:** the forge enforces fast-forward (a push without `--force` cannot be anything else); **the lanes
are prose — a candidate.** If a landing crosses a lane a second time, it earns a check over `git diff --name-only`
against this table.

## ⚠ `cargo test -p entity-sdk` compiles none of the identity code: the feature is off unless the workspace unifies it (2026-12-11)

**Symptom.** An ad-hoc run of the SDK's identity rows reports `1 passed`, with the new row missing, though it is in
`identity_bootstrap.rs`.

**Mechanism.** `identity`, `identity_bootstrap` and `identity_bundle` sit behind the SDK's `identity` feature, which
is not in its `default`. `make test` runs the workspace, where another member turns it on (feature unification).
A `-p entity-sdk` run does not.

**Do.** Run `cargo test -p entity-sdk --features identity`, and read the pass count against the rows you expect.
**Enforcement:** `make test` covers it; this is about ad-hoc runs only.

## ⚠ `make test` stops at the first failing test BINARY, so one red hides the rest (2026-12-13)

`cargo test` without `--no-fail-fast` stops after the first test binary that fails. A change that trips a
source-scanning gate in `entity-handler` therefore never reaches `entity-peer`'s gates in that run: the host/filesystem
move needed **two** gate runs (~40 min each) to find two pinned lists, one behind the other. **After any red in
`make test`, run the workspace once with `cargo test --release --no-fail-fast`** in the toolchain container (the same
`podman run` `make -n test` prints, with that command), fix everything it lists, and only then re-run the gate. It is
the same time as one gate run and finds every red at once.

## The one host-native lane: `make test-workload-podman-native` (2026-12-13, G10)

`host/workload`'s first driver is rootless podman, which does not run inside the toolchain container, so the rows that
start real containers are `#[ignore]`d in `make test` and run by this verb on the host (needs `cargo` and rootless
podman; image = `make build`'s, by manifest digest). **Run it for any change to `bindings/sdk-conventions/workload`'s
driver, bundle presentation or supervisor end path** — `make test` covers the supervisor only against a scripted
driver. It names every container `wl-*` and removes it; `podman ps -a --filter name=wl-` empty after is the check.

## ⚠ `make fmt` then `make lint` fails on formatting: rustfmt is not idempotent past an over-long string (2026-12-15)

*Candidate, bit once.* A `match` arm whose `format!` literal could not fit the width: `cargo fmt` rewrote the arm as
`=> return Err(refused(…))`, and `cargo fmt --check` then asked for the block form. Each run flips it. **Fix the input:**
shorten the literal, or bind it to a `let` first, so one form fits. Do not run `make fmt` twice and hope.

## ⚠ Below 60 GB free the build refuses to make a target key: a second worktree needs one, and so does a key you deleted (2026-12-17; second shape 2026-12-19)

**Symptom:** `make test` in a fresh worktree exits 2 at once: *"reclaim: 21 GB free, below the 60 GB floor: not
creating …cargo-target-entity-core-rust-<key>"*. Every `make` verb exits the same way, which can read as four red
lanes. **Cause:** the target key is per checkout path (`CHECKOUT_KEY`), so a worktree is a new key, and
`scripts/reclaim.sh --auto` refuses to create one below `FLOOR_GB` (meta BND §3.6). That is the guard working. **Do:**
run the gate in the main checkout and hold source edits until it ends, since `make test`'s later steps (the per-file
lane, the stack row) and `lint` recompile what changed mid-run. Draft edits as patch scripts in
`~/.cache/scratch/entity-core-rust-*` and apply them after. Read `make reclaim` for what is ours before assuming
there is room.

**Second shape (2026-12-19): deleting the LIVE key to make room.** At 1.3 GB free, the session removed its own
14 GB key to fit a one-off measurement build. That freed ~6 GB (the rest of the disk was other seats'), and every
`make` verb then refused: the floor refuses *creating* a key, and a deleted key is a new one. A build **reusing** the
key had been running fine below the floor. **Do:** below the floor, never remove the live key. It is the one cache
the floor still lets you build in. Narrow the extra build instead (`-p` the packages it needs), or hand the operator
the disk picture (`make reclaim` and `du -sh ~/.cache/*`, with what is ours named). *Candidate, bit twice in two
shapes, so it is ratifiable once it has a check:* reclaim refusing a key it **saw live** at its last run reads the
same as the guard working, so the check would have to say so in its message.

## ⛔ Windows is a host we ship to, and only `make windows` builds for it (2026-12-20)

browser-rust ships a Windows desktop on `process`, `workload`, `repos`, `duties` and `builds-handler`. From 12-13
(`process`, B-375) to 12-20 `process` and `workload` called unix APIs with no other arm, so none of those crates,
and so neither browser-rust's backend nor our `entity` binary, compiled for Windows, with every lane green. Found
only when the operator asked what Windows would do. **`make windows`** (Dockerfile stage `windows`: the
`x86_64-pc-windows-gnu` target and MinGW, because `ring` and SQLite compile C) runs clippy `-D warnings` over every
native crate's lib and bins; red under a removed `#[cfg(unix)]` on `exec.rs`'s `ExitStatusExt` import, green
restored. ⚠ **It compiles and runs nothing, and lints no test**: our tests call `std::os::unix` freely. Every
Windows behaviour (the `taskkill` tree end, `windows_holds`, `host_fs`'s modes) is unmeasured until a row runs
on Windows. Where a unix call goes, write its Windows arm in the same edit. The pattern is a small platform module
with both arms (`workload/src/host_fs.rs`, `process/src/pty_none.rs`), never a gated module that leaves a
consumer's call dangling: browser-rust calls these crates unconditionally.

## ⚠ Release readiness: what the guide's checks cannot see here (2026-12-21, the 0.12.0 prep)

*Candidate (bit once each); no check yet.* The release checks read **absences** (a version line, a verdict, a
declaration), so each of these passes them:

- **`docs/STATUS.md` goes stale below a current version line.** The check reads the version; our Backlog /
  Waiting on / Done recently / Next had last been swept 2026-08 and shipped that way in 0.11.0 (Done recently opened
  with *v0.8.0*). Re-read the whole file as a stranger at every prep; archive what is history.
- **A sibling's release item can land in OUR tree.** browser-rust's BLD-2 is a change to
  `entity-sdk-builds-handler` (its lane, our workspace), and both its domain peer and its AppImage build read it from
  our tag. So our cut commit FOLLOWS it. Before naming a cut commit, grep every sibling's release items for a crate
  path in our workspace.
- **A changelog *Added* entry can name items removed later in the same cycle** (`ProcessStarted`, 2026-12-14). The
  `!`-commit audit finds it: for each breaking commit that did not touch `CHANGELOG.md`, grep the section for what it
  removed.
- **The full harness can be red on our default build and green on a feature build** when go scores a folded extension
  version that we build behind a feature (REVISION 4.0 behind `perfile`, until `cb357b83` made it the only merge and
  `perfile` a no-op). Before writing a cause, probe the feature image (`ENTITY_RUST_FEATURES=<f> peer-manager start
  --type rust --debug` + `validate-peer -category <c>`), and a folded version behind a feature is owed to the default
  (A-19h-1; arch `-21-g` W-21c-3: *"the cohort does not ship 3.21"*).
- **`make test` stops at the first failing test BINARY** (`cargo test` without `--no-fail-fast`), so a change that
  retires code under several site-scanning gates shows them one gate run at a time (2026-12-21: `merge_rule_reader_sites`,
  then `parent_reader_sites`, each a classified function that had retired). Sweep with `cargo test --release
  --no-fail-fast` in the toolchain image first, then run the gate. ⚠ **And never edit the tree while a gate runs**: the
  run then measures no single tree (stopped and re-run that day). browser-rust's `tools/tree-still.sh` is the check that
  would catch it here; ours has none.


## ⛔ A tag is a release, and only the operator's words make one (2026-12-21)

The standing authorization is **commit and push**; a tag is not in it ([ADR-0015]: *a tag is a release*). On 12-21 the
cut's gate and harness were green, the plan in three handoffs ended *"→ tag"*, and an angry *"get to work"* was read
as the go-ahead. `v0.12.0` was pushed, and deleted two minutes later at the operator's word: *"we're not even sure what
we're releasing yet"*. **What a release contains is the operator's to decide**, and a handoff's plan saying *tag* is
not the operator saying it. Ask once, in words that name the tag. Frustration, silence or *"keep going"* is not a
yes. Leave the candidate commit and its numbers ready.

