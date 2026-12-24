# Entity Core Rust — Backlog

Tracked items for future work. Ordered roughly by priority within each category.

---

## Capability & Authorization

### Per-write capability selection in handlers
Handlers currently pass the caller's capability for all writes via EmitContext. The spec (V7 §6.8, PROPOSAL-WRITE-AUTHORIZATION-MODEL W1) requires handlers to select the right capability per-write: caller capability for caller-specified paths, handler grant for handler-managed paths. The infrastructure is in place (handler_grant and handler_grant_hash on HandlerContext), but individual handlers need domain-specific logic.

**Affected handlers:** revision (mixed mode — binding writes vs metadata writes), inbox, continuation, subscription (all handler-authorized), clock engine, history engine (autonomous writes).

**Tree handler:** Already correct — pure caller-authorized, all writes to caller-specified paths.

### Handler-specific internal_scope declarations
All handlers currently get wildcard grants (all handlers, all resources, all operations). The `internal_scope()` default method exists on the Handler trait. Handlers should declare their actual needs for security hardening. Example: inbox handler should declare `{handlers: ["system/tree"], resources: ["system/inbox/*"], operations: ["get", "put"]}`.

**Reference:** Go's `local/files` handler declares specific scope in `Manifest().InternalScope`.

### system/capability handler
Not bootstrapped. Spec §6.9 lists it as a bootstrap handler. Needed for remote peers to request broader grants after connection. Operations: request, delegate, revoke. Low urgency while using `--debug-grants` for development.

### system/handler register operation with grant creation
Currently handler registration is bootstrap-only (PeerBuilder). The `system/handler` handler exists as a manifest but doesn't implement register/unregister with grant creation. Needed for dynamic handler registration over the wire.

### Connection grant storage
Connection grants are ephemeral (in handshake response only). Spec §8.2 mentions storage at `system/capability/grants/connection/{peer_id}`. Not implemented in Go either. Low priority.

### R-3 broader path-as-resource enforcement on identity ops
PROPOSAL-CROSS-IMPL-ACME-RUST R-3 / V7 §3.2 + EXTENSION-IDENTITY §6: all identity ops MUST require a resource target. `handle_create_quorum` was tightened (strict `path_required` + canonical-path validation). `handle_create_attestation`, `handle_supersede_attestation`, `handle_publish_attestation` still accept `(None, computed_canonical)` as a fallback. Tightening them to strict `path_required` requires updating existing harness tests that don't pre-compute the canonical attestation path. Defensive — does not affect cross-impl wire conformance because Go's SDK now always supplies the canonical path. Candidate to land alongside the next round of identity TVs.

### Loom-based concurrency permutation testing for SEC-2 race
PR-2 (PROPOSAL-ROLE-V2.0-PRODUCTION-READINESS §3) landed `pr2_tv_rd_race_ae_assign_vs_exclude_atomicity` in `extensions/role/src/tests.rs` as a multi-thread tokio iteration soak test (100 iterations × 4 worker threads). Verified 10/10 reliable detection of regressions. Per the proposal §3.3 race-detector guidance, the canonical guarantee shape is exhaustive thread-interleaving search — `loom` would explore the (`is_excluded`, `tree:put`) interleavings deterministically. Migration is a non-trivial dev-dep (loom requires the test harness to use `loom::sync::*` instead of `std::sync::*`); revisit when the substrate stabilizes.

**Reference:** Go's `TestSEC2_AssignExcludeRace` runs under `go test -race` (1000 race opportunities, 0 leaks); Rust's analogue is loom.

---

## Tree Handler

### ~~Snapshot returns flat bindings instead of trie root~~ DONE
Resolved — tree:snapshot at `core/tree/src/lib.rs:697-731` returns
`{root}` carrying the trie root hash (per EXTENSION-TREE v3.2 §3 +
I3 amendment that dropped `prefix` from the snapshot envelope).
`trie::build_trie` is invoked at handler-level; the fast path also
reads tracked roots from `system/tree/root/{prefix}` per §3.4.1.
Backlog entry retained as a historical pointer.

### mode:hash for hash-only reads
Tree get with `mode: "hash"` should return just the hash without fetching the entity from content store.

### Pagination
Tree listing should support offset/limit for large subtrees.

### ~~`merge` with `source_envelope` re-encodes instead of storing the received bytes~~ DONE
Closed 2026-09-15. The lead (`entity-browser-rust` K-4) was accurate and the boundary was **six
sites wide**, not one: `handle_extract`, `handle_merge`, both SDK `source_envelope` producers, the
continuation's `result_field` injection, the outbound EXECUTE builder, the receive-side dispatch
boundary (`extract_params_entity` — every handler's `ctx.params`), and `parse_execute_response`.
Every one carried an entity's `data` across a `ciborium::Value` / `entity_ecf::Value` round trip,
which §5.4 forbids and which `to_ecf` makes lossy (it sorts map keys, normalizes non-minimal integer
and length encodings, folds indefinite-length items to definite, and drops tags).
**Root cause worth keeping:** `entity_ecf::Value` is `ciborium::Value` and cannot hold raw bytes, so
every *inline an entity inside another entity's data* site reached for decode+re-encode. go is immune
by construction — its `Entity.Data` is `cbor.RawMessage`. `entity_wire::cbor_map_set_raw` is the
missing primitive; the two lossy helpers (`core/tree::raw_cbor_value`,
`core/protocol::decode_entity_from_value`) were deleted rather than left unused.
Measured by `core/peer/tests/merge_byte_fidelity_vector.rs` (two peers, a non-canonical fixture);
`validate-complete.sh rust` 1658 · 0F after.

### The remaining entity-inlining sites have not been swept
`cbor_map_set_raw` fixed the `extract`/`merge`/EXECUTE path. `grep -rn 'text("content_hash")'
--include=*.rs core/ extensions/ bindings/` still returns ~20 production sites that inline an entity
as `{content_hash, data, type}`, and the ones that pair it with a decoded `data` value carry the same
defect. Known: `connection.rs`'s inbox-delivery `result_inline`, `extensions/inbox`'s params inline,
`extensions/query` / `extensions/history` / `extensions/content` result inlines, and
`continuation::assemble_params_merge` (`result_merge` mode — a shallow key union, which needs a
key-level raw walk rather than a single splice). Each is only observable with a fixture whose bytes
our own codec cannot author, so the in-tree suite and every cross-impl vector are blind to all of
them. Sweep with the same primitive; the region that closes is that grep.

---

## Protocol Gaps

### Mutual authentication (6-message handshake)
Current handshake is 3+3 (hello+authenticate one direction). Full mutual auth needs both sides to authenticate. Validator doesn't test this yet.

### ~~On-receipt hash validation~~ DONE
Resolved in commit b9ad914 — `verify_request` now iterates
`envelope.included` after the root validation and calls `.validate()` on
each entity. Forging an included entity via envelope manipulation fails
the same way forging the root does (`ProtocolError::HashMismatch`).
PROPOSAL-CROSS-IMPL-STANDARDIZATION-CATCHUP §4 partial.

### Post-connect 409 (duplicate connection)
No duplicate connection detection.

### A dial loses the responder's refusal code (found building R4, 2026-12-11)
Every dial failure reaches an outbound sub-dispatch as `HandlerError::Internal(String)`
(`core/peer/src/connection.rs`, the `get_or_connect` arm). Below it, a responder's §4.7
refusal of `authenticate` is decoded (`refusal_detail`) and then flattened to
`PeerError::ConnectionError(String)` (`perform_connect_granting_unbounded`), and
`verify_responder_first_frame`'s structured `ProtocolError` is flattened the same way, against
that function's own comment; `adopt_transport_connection` wraps again. So KEPT §3o.1's middle
row (*"a responder refused the handshake: §4.7's code, as itself"*) cannot be answered: R4's
`pull` answers every dial failure `503 service_unavailable`. **Fix shape:** keep the refusal as
`PeerError::Protocol` (or a variant carrying status + code) through the dial, and let the
outbound arm answer it as a coded `HandlerResult`. ⚠ **Do not return `Ok(503)` for every dial
failure at the dispatcher**: `sdk-conventions/dispatch`'s `remote_execute` retries only on
`Err` (its `ESTABLISH_TRIES` ladder and `Unreachable` detection), and Godot's remote put
returns an `Ok` result as success without reading its status.

**The same gap, the other way round (KEPT §3p.2, our `R-11a-5`, ruled 2026-12-11):** the
outbound gate's own `403 capability_denied` (`connection.rs`, `if !authorized`) is an `Ok`
`HandlerResult` exactly like a remote's `403`, so `pull` reports it as `502 remote_refused`
where the ruling says *that refusal, as itself*. `HandlerResult` carries no origin and has ~88
literal constructions (a dozen crates, two in browser-rust's lane), so a field there is a wide
breaking change; one marker for *refused here, nothing sent* should serve both this and the
handshake refusal above. Row `a_pull_its_own_gate_refuses_is_refused_before_any_dial.rs` pins
the known limit and flips when this lands.

---

## Extensions

### Revision Phase 2 — recursive trie diff/merge
Current approach flattens tries for diff/merge (O(total_paths)). Phase 2 would use recursive descent with subtree skipping (O(changes x depth)). Functionally correct now, just slower for large trees with small diffs.

### History accessed events (audit mode)
Spec §5.2 (MAY). Tree handler get would need to fire events for read audit. Adds a write per read on audited paths — only for security-sensitive paths.

### History config caching
`find_history_config()` scans all configs on every tree event. An in-memory cache invalidated on `system/history/config/*` changes would improve high-frequency write performance.

### Identity §9.2 op-key confinement enforcement
EXTENSION-IDENTITY v2.2 §9.2 MUST: reject `public/` attestations carrying signatures from any currently-live operational peer of the trusted quorum. Current handler does NOT enforce. Subtle interpretation in three-key default (op = contact-face by structural collapse) — likely scope is "enforce only when a `contact-face` attestation exists" (4-key shape). Wire as a check inside `process_attestation_inner` for `public/`-bound kinds.

### Identity live-Op cache (per §5.4)
Informative SHOULD. To avoid repeated subtree scans during §9.2 enforcement and `find_live_attestations` calls, maintain an impl-private cache of `quorum_id → live_certification_paths`, invalidated by `process_attestation` on `kind="certification"` insert and `kind="retirement"` removal.

### Identity SyncTreeHook for tree-write boundary
EXTENSION-IDENTITY v2.2 §6.8 sync-hook contract. Local writes through `create_attestation`/`supersede_attestation` already fire `process_attestation` post-persist (the explicit-invocation route the spec accepts). L0 direct writes to the named subtrees and future Sync extension arrivals do NOT yet trigger `process_attestation`. Add an `IdentityEngine` (SyncTreeHook) that observes writes to `system/identity/{public,internal,relationships}/attestation/`, `system/identity/quorum/*/attestation/` and runs the post-state side effects (cache seed, cap mgmt). Note: signature re-validation requires access to in-flight signatures, which are not in `TreeChangeEvent` — Sync-extension integration will need to plumb that.

### Identity AttestationStore enforcement at verify_request
The `AttestationStore` trait is wired into `PeerBuilder` and exposed via `Peer::lookup_attestation()`, but `core/protocol/src/verify.rs` does NOT yet consult it. Wiring the consultation requires picking a default cache-miss policy (§10.1: `fetch-on-demand`, `reject-and-escalate`, or `embedded-only`) and a `cache_miss_policy` config option on `PeerConfig` so deployments can opt in.

### `system/content:get` does not check the namespace binding
EXTENSION-CONTENT §6.4.1 makes the namespace-scoped topology the production default for multi-party
deployments and single-trust-domain (serve any stored hash) a restricted opt-in. Under the default,
§6.4.2 has a receiver of `system/content:get` under `{namespace}` resolve through
`tree:get({namespace}/{hex(H)})`. `handle_get` (`extensions/content/src/handler.rs`) goes straight to
the content store and never checks that binding, so this peer behaves as single-trust-domain: a grant
on any content namespace reads any stored content by hash. **Held deliberately:** content saved through the tree rather than through content
ingest may lack that binding, so enforcing it now could break consumers that only read by hash (a
browser file-transfer app does). Land it together with (or before) any consumer narrowing its grants.
The fix needs the binding written on every path that stores user content, plus a test that reads a
tree-saved file by hash under a narrowed grant.

### A restarted peer keeps a stale `connected` status
ENTITY-CORE-PROTOCOL §3.13's `system/peer/status` is durable and every writer is driven by a live
connection, so a peer that stops while a remote is `connected` restarts still reading `connected`
with no connection behind it. In a browser, a page reload is a restart. The reset is a spec choice
(which status, which `reason`, and whether it fires lifecycle subscribers), logged in
`docs/SPEC-AMBIGUITIES.md` under §3.13. Implement once ruled; until then consumers should not
treat `connected` as reachable without a live connection.

### WebRTC answerer re-negotiates after its channel is already open (cause not established)
A browser consumer's two-peer meet-and-chat run showed the §6.5 answerer running further negotiations
after the first one succeeded. Each one answered the offer it had already answered, an answer no
offerer reads. That half is fixed: `find_counterpart_offer` now skips offers whose session carries an
answer this peer signed. **Open:** why the answerer started a new negotiation at all, and why this
appeared only after the carrier began redialing a lost node connection. The node cannot see who
triggered an attempt. After the fix those attempts should cost collects only, with no deposits.
Next step: re-measure with the consumer's rig and, if deposits still exceed one negotiation per side,
read the peer-side `§6.5 (direct): negotiation to …` console lines with timestamps through teardown.

---

## Storage

### No content-store sweep: unbound content is never collected (2026-12-13)
A tree removal unbinds a path and the bytes stay in the content store (`remove_async_impl`, `core/store`). Every
append-log page dropped below `oldest`, every rewritten head and record, every superseded version of any path, stays on
disk for good. The only removal is `entity_sdk::content_remove_if_unbound`, one hash at a time, driven by an app
(browser-rust's save-state ring). **Ours to build**: `GUIDE-GC` settles that collection is local (§1), defines the
live set as seven root categories plus the closure over references (§2), and lists the pitfalls (§3: walk references,
not paths; respect each extension's declared retention; a grace window). Trigger: periodic floor plus a manual verb
(§5.3, §5.4). A tracing mark over the location index, `Retentions` and the history/revision windows, then a sweep.
The tree half (records and logs an extension never removes) waits on arch `A-13m-1` (`-13-m`).

## Performance

Closed during the per-put perf regression sweep. Per-put cost dropped from
66.4 ms → 0.72 ms (debug, peer-manager `--debug`) — ~92× total. Items below were
considered and deferred because the wins shrank to single-digit µs once the
big-rock fixes (NODELAY + sync-hook caches + dev-profile crypto/CBOR opt
override) landed. Pick up only if a future profile shows `verify_request`
back on the hot path.

### Optimization B — defer full `CapabilityToken::from_entity` to permission check
`verify_request` decodes the entire token (grants, delegation_caveats, etc.)
just to read `grantee` / `expires_at` / `not_before`. Could extend
`decode_capability_chain_fields` with the two time fields and defer the full
decode until permission check. Saves one CBOR decode per RPC. Marginal at
current `verify_request` size (~57 µs release); revisit if the token grows.

### Optimization C — pre-index signatures by `target_hash` on envelope decode
`find_signature_for_target` is an O(n) scan + per-sig CBOR decode of every
`system/signature` entity in `included`. For a 1-hop chain (validator's case)
it fires twice per RPC; for deeper chains it scales per link. Build a
`HashMap<Hash, &Entity>` once at envelope decode time. No-op for 1-hop, useful
for chain depth ≥ 2.

### Optimization D — pass decoded tokens through `is_attenuated`
`is_attenuated` re-decodes both child and parent `CapabilityToken` per
non-root link (`verify.rs:336–339`). Decode once during chain collection and
pass through. 0 calls saved for 1-hop, 2 per non-root link otherwise.

### Optimization E — `Hash::to_bytes` allocation in Ed25519 path
`Keypair::verify` is called with `&content_hash.to_bytes()` which heap-allocs
a `Vec<u8>` per call. `Hash` already holds a `[u8; 32]` internally — exposing
it as `&[u8; 32]` (via Deref or `as_bytes`) makes the input borrowed. ~2
allocs/RPC saved. Sub-µs win in absolute terms.

### Capability validation cache (per-peer, by `capability_hash`)
Considered during the regression sweep, deferred as security-sensitive. The
validator reuses one capability hash for all 1101 puts → cache hit rate
~99.9%. A peer-wide cache keyed by `capability_hash` storing the validated
`CapabilityToken` would skip the chain Ed25519 verify on hit. Skipping *any*
signature work is the kind of optimization that needs an explicit security
review (replay safety, revocation invalidation, time-bound checks on cached
entries). Don't reach for this without one.

### `verify_request` microbench
`tests::verify_request_perf` in `core/protocol/src/lib.rs` (`#[ignore]`'d, run
with `cargo test -p entity-protocol verify_request_perf -- --ignored
--nocapture`). 1000 iterations on the validator's reuse pattern. Use to catch
future regressions on this hot path.

---

## Bindings & SDK Surface

Parked from the upstream-asks + peer-arm-architecture arc. Each has an
explicit fire trigger — none are active now.

### SDK and worker-host constructors hardcode the deprecated `debug_open_grants`
Every `PeerManager` constructor (`bindings/sdk/src/peer_manager.rs`) and three `wasm-worker-host`
build sites set `debug_open_grants: true`, and none lets an embedder pass its own policy. The kernel
already provides the replacement (`with_seed_policy` / `with_owner_identity`). **Not a drop-in swap,
so schedule it as a migration:**
- bare `*` resources drop foreign-namespace subtrees (`/*/*` is the open form);
- a seed-policy `default` entry also becomes the ceiling for `system/capability:request`;
- seeding is write-if-absent, so a profile that already stores a `default` entry keeps it, and
  narrowing later needs a decision about stored entries.

Add an embedder-supplied policy seam first, keep the SDK's default behaviour open, and only then
move the default. (Godot's `peer_node.rs` already takes it from a setting.)

### `PeerSurface` trait — formal arm-unification
`EntitySDK` and `WorkerProxy` ship two un-unified per-peer surfaces over
the same 17-op `L1_WORKER_MIRRORED_SURFACE`; the compile-time string
equality check (`L1_WORKER_MIRRORED_SURFACE ≡ REQUEST_VARIANT_NAMES`) is
a hand-rolled stand-in for a trait. The additive flat `EntitySDK` shape
pre-aligns the consumer-side collapse; the principled
end state is one async trait over the 17 ops, Direct wrapping sync L0 in
`ready()` futures. **Trigger:** the second mixed-mode consumer (Godot or
Python binding needing Direct+Worker hosting). Not before — one consumer
hand-rolling it is acceptable; lifting for one is premature.

### Detached-future rework for `get`/`list`/`remove`/`has`/`put_cas`
The flat `EntitySDK` ops `put`/`execute`/`query`/`count`/`discover`/
introspection are `fn -> impl Future + 'static` (owning). `get`/`list`/
`remove`/`has`/`put_cas` are still `async fn(&self)` (they delegate to
`PeerContext` methods that touch `self.peer.execute_with_options` — `Peer`
is not `Clone`). Making them owning futures requires reworking those
`PeerContext` methods to route through `make_execute_fn(shared)` like
`put` already does. **Trigger:** a consumer detaches those ops through a
`Pin<Box<dyn Future + 'static>>` boundary (regression guard:
`detached_futures_are_static_boxable` in `bindings/sdk/src/sdk.rs`).

**A live consumer already hits this — it is no longer hypothetical.**
`wasm-worker-host`'s eight dispatched ops (`handle_get`/`put`/`list`/`has`/
`remove`/`execute`/`query`/`count`) must hold `state.borrow()` across their
`.await`, because the SDK op borrows the `PeerContext` and `PeerContext` is
not `Clone` — so the borrow cannot be released before the await. This is a
**latent panic, not a lint nit**: `run_worker`'s `onmessage` `spawn_local`s
every request independently, so a concurrent `borrow_mut()` op
(`Init`/`CreatePeer`/`SetMetadata`) landing while one of these is parked at
its await aborts the worker with `BorrowMutError`. Tracked in place as a
crate-level `#![allow(clippy::await_holding_refcell_ref)]` in
`bindings/wasm-worker-host/src/lib.rs`; **removing that allow is the
acceptance test for this item.**

### Storage-concurrency posture docs + SQLite pool-split
cross-impl Ask 3. `SqliteContentStore`/`SqliteLocationIndex` use
`Arc<Mutex<Connection>>` — all reads serialize against all writes,
non-compliant with the cross-impl "reads must not block writes"
convention. Memory + OPFS hold the property naturally. Needs a
one-paragraph-per-backend concurrency doc in `core/store/`, and the
SQLite construction site to expose `busy_timeout`/`journal_mode`/
`read_pool_size` (mirroring Go's pool split). **Trigger:** src-tauri
SQLite persistence goes to production (per `PEER-IDENTITY-MODEL.md`).

### `Batch` / `Transaction` primitive
cross-impl Ask 4. Today every `PeerContext::put` is autocommit. A batch
guard accumulating N writes into one commit gives ~5× on SQLite (one
fsync vs N) and a real win on OPFS (one journal flush vs N). Emit
semantics (per-put vs post-commit cascade) is the open design question.
**Trigger:** the cross-impl `Batch`/`Transaction` shape design PR — adopt
and add the OPFS-flush amortization then.

---

## Code Cleanup

### Duplicate helpers across extensions
`error_result()` is identical in 4 extension crates (continuation, subscription, clock, revision). `spawn_task()` is identical in 3 crates (inbox, subscription/engine, clock/engine). Consider extracting to entity_handler.

### Dead code fields
Several handlers store `local_peer_id` but never use it (tree, inbox, continuation). QueryHandler stores `location_index` unused. All suppressed with `#[allow(dead_code)]`.

### Legacy snapshot format handling
`core/tree/src/lib.rs` handles 2 legacy snapshot formats alongside the current trie format. Removable if no persisted data uses old formats.

### persist feature in entity-store
`persist` feature and module are deprecated in favor of SQLite (`SqliteStore`). Module marked `#[deprecated(since = "0.2.0")]`. Remove when no external users remain.

### `test_relay_source_route_three_hop` is load-sensitive (fixed-sleep flake)

`core/peer/src/lib.rs::test_relay_source_route_three_hop` waits a **fixed
`sleep(150ms)`** for an asynchronous B→C→D relay chain and then asserts the payload
landed at D. Under a loaded machine that budget is not guaranteed, and the failure
presents as a hard assert — *"payload should be present at D's tree after 3-hop relay
delivery"* — not as a timeout, so it reads like a correctness break.

Observed once on 2026-08-04 during a `cargo test --workspace` run that shared the box
with a cross-impl punch matrix and a concurrent release build. Passed 3/3 in isolation
immediately after, and the next full workspace run was **2415 / 0 / 12**, the exact
baseline. Attribution rests on the mechanism rather than a bisect (an intermittent
flake cannot be bisected by single runs): the only native change in flight was
`punch_establisher::establish_live`'s `VerificationUnavailable` arm, which this test
never constructs, and the other change is `#[cfg(target_arch = "wasm32")]` and was not
compiled.

**Fix shape when picked up:** poll for the delivery with a deadline instead of sleeping
once — same pattern the other async-chain assertions here already need. Not fixed in
place because the flip that surfaced it was a minimal-diff change and this is a
different test's problem.

### entity-continuation fails `clippy -D warnings`
`extensions/continuation/src/lib.rs`, the `DEFAULT_CHAIN_TTL > MAX_CHAIN_DEPTH` assertion in the
depth-brake tests (was cited as `:5015`; the Python client's 2026-07-30 review found it now
reports at `:5672` — the line-number drift `AGENTS-STANDARD.md` warns about, so it is pinned by
symbol here instead) — `assert!(DEFAULT_CHAIN_TTL > MAX_CHAIN_DEPTH, ...)` trips `clippy::assertions_on_constants` (both operands are compile-time consts; clippy wants a `const { assert!(..) }` block). Predates the 2026-07-28 STANDING-MODEL §3 AT-1..AT-4 work (reproduced identically via `git stash` before that change landed) — flagged, not fixed, to keep that change minimal-diff.

---

## Completed

| Item | Notes |
|------|-------|
| Handler normalization (N1-N8) | Three-type architecture: manifest/handler/interface |
| Bounds + cascade_depth | cascade_depth field added per spec §3.11 |
| Path-as-resource hygiene | PROPOSAL-PATH-AS-RESOURCE-HYGIENE: compute (eval/install/uninstall) + continuation (install) + system/handler (register/unregister) read paths from `ctx.resource_target`; eliminated `system/compute/uninstall-request`, `system/handler/unregister-request`, `system/continuation/install-request` wrappers; `manifest.pattern` mismatch policy added. Role extension still pending. |
| EmitContext on TreeChangeEvent | author, capability_hash, handler_pattern, operation, request_id |
| History handler + engine | query/rollback ops, config-based recording, dual capability check |
| Peer-qualified paths | All LocationIndex keys are `{peer_id}/path` |
| Library bindings (C FFI + Godot) | cdylib + cbindgen, gdext 0.4 GDExtension |
| Bounds & chain_id infrastructure | Bounds struct, TTL decrement, chain_id propagation |
| Handler grants at bootstrap | create_handler_grant(), self-grants, wildcard scope |
| Execute closure on HandlerContext | make_execute_fn() in connection.rs |
| NotifyingLocationIndex + events | Callback-based, broadcast channel in PeerBuilder |
| All 7 extension handlers | inbox, continuation, subscription, clock, revision, history, query |
| WASM compatibility | 67 cfg annotations, all crates compile for wasm32 |
| Revision v3.0 path restructuring | Hash-addressed prefix subtrees, always-absolute prefixes |
| Cascade semantics | SyncTreeHook returns Result, 207 Multi-Status |
| Revision auto-version v2.5 | Per-write SyncTreeHook, tracking-config coordination |
| Continuation WASM fix | std::sync::Mutex → tokio::sync::Mutex |
| Per-put perf regression sweep | NODELAY + sync-hook caches + dev-profile crypto opt override + chain-fields decoded once. 66.4 → 0.72 ms/put debug (~92×). |
| Role extension v1.0 → v2.0 | EXTENSION-ROLE v1.0..v1.7 then PROPOSAL-ROLE-V2.0 PR-1/2/3/6 landed. 62 lib tests + 2 peer integration tests + 3 PR-3 protocol tests. Root-cap shape (PR-1), SEC-2 atomicity (PR-2), bearer-cap rejection (PR-3 / V7 v7.39 §3.6 + §5.5 / new `unresolvable_grantee` 401). |
