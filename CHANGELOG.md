# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

**Conformance is the contract, not the version number** ([ADR-0012]). Entries that
claim a wire behaviour name the cross-impl evidence; a green unit suite is not a
release. Published numbers are oracle-pinned and reproducible.

## [Unreleased]

Development lands on `dev`; `master` carries the last release.

- **A build input is pinned by its contents** (`APP-CONVENTION-BUILD-FILE` §3). A repository input in a build file
  takes `tree`, the bundle name of the files it hands, and `paths`, which hands only those paths as a tree of their
  own, beside `version`. A version and a tree that disagree are refused naming both; a tree with no version is
  answered by the newest version on the host that hands it, and a host that holds none refuses naming the tree. A
  step handed `paths` is reused when its repository changes elsewhere. `build` holds each input as the tree it hands.
- **A failure stops only the steps that read it, and a build may name its steps** (`APP-CONVENTION-BUILD-FILE` 17.3,
  17.4). The host's walk goes on past a failed step: a step that reads a failed one is recorded `not-run`, naming it,
  every other step runs, and the build ends `failed` naming each step that failed. `build` takes `steps`, a set of
  step names (`build_steps`; `repo build --steps a,b`): it runs those and every step they read, resolves only their
  inputs, and records the steps asked. A name that is no step is refused naming it, with nothing written; one key
  with other steps is refused `409`.
- **A build has a plan, one per target, and delivers by name** (`APP-CONVENTION-BUILD-FILE` DRAFT 3 D4, D4a, D4b,
  D7, D9). A build file may name its deliverables (`[deliver.<name>] step = …`, `file` optional). `build` computes,
  before any step runs, one plan per target (each step asked, else each deliverable; a file naming neither is one
  plan over every step): each step's stack by hash, each input as the tree its pin resolved to or another step's
  output, its reach and its `source_date_epoch`. The plan is an `app/builds/plan` entity bound by its hash at
  `app/builds/{H}/plans/`, named in the build record, and two hosts that read one file at one set of pins compute
  one hash. When the walk ends, one plan run per target is written at `app/builds/{H}/plan-runs/`: each step's state,
  run and outputs, and the version each pin resolved from. Every step now runs with `SOURCE_DATE_EPOCH` set (`0`,
  unless the file sets it), so each step runs once more before it is reused again.
- **The plan's bytes are `APP-CONVENTION-BUILD-FILE` D4c's.** A plan is `{format_version, steps, deliver?}`: each step
  holds its stack inline as lowered, its inputs (the source as `{tree}`, a pin with the labels the file wrote) and its
  reach as `{connect: "any"}`; `deliver` names the target alone. The epoch's one home is the lowered stack's `env`:
  `source_date_epoch` is written at the root of a build file or on a step (the step's wins), defaults to
  `315619200` (1980-01-02), and a file whose `env` sets `SOURCE_DATE_EPOCH` or a `MATRIX_` variable is refused.
  `paths` keep the order the file wrote. ⚠ **An image built from a step's `containerfile` under another digest than
  its stack names now refuses the step, naming both**, instead of running it on the image built (D3e): get the image
  by digest from a host that holds it.
- ⚠ **A static publication of builds carries only what a build delivers, whole** (`builds-handler`
  `publish::plan`). An output is published with its files only when a plan run of that repository names it as its
  `deliverable` (`[deliver]`); every other output is published by its hash alone, its files kept by the builder. It
  was every output no other step took as an input, so an image a step builds, which the steps above run on as their
  environment and never take as an input, was published whole (3.9 GB of build image for one repository). A build
  file that names no deliverable now publishes no output's files. `entity_sdk_repos::plan::deliverable_of` reads a
  plan run's deliverable.

## [0.12.0] — 2026-12-21

This section is the change from `0.11.0` to `0.12.0`. The protocol text this release implements is
`ENTITY-CORE-PROTOCOL` 0.8.4.20 (`specs/ENTITY-CORE-PROTOCOL.md`, sha256
`304338e21ae8ac10051eaf24795e2472bd8a990a153fff8063476438c4e582d0`). Whether a `0.11.0` peer and a `0.12.0` peer
interoperate has not been measured; treat them as not interoperating, and upgrade every peer you connect together.

**Revision:** this release implements `EXTENSION-REVISION` 4.2 as its only merge: each path is decided by its own writes, going in decides nothing, and an open conflict is a record inside the prefix, at `.conflicts/{path}`, that travels in the version, so every peer holding the version shows it and a settlement reaches every peer like any other write. `EXTENSION-REVISION` 3.21's merge and its peer-local conflict store (`system/revision/{H}/conflicts/`) are removed, with no compatibility mode. The entries below that describe 3.21's merge (`caller_side`, `merge_order`, cross-links, a merge base or a virtual base, conflicts stored per peer) record steps this release passed through and do not describe it; entries marked *per-file* describe every build. The `perfile` cargo feature is kept and does nothing, so a build that names it still builds.

The round below implements core `-F`, `-G`, `-H`, `-J` and `-K` and the `EXTENSION-COMPUTE` proposals *a
reactive re-evaluation verifies the authority it runs under*, *code that arrives as data runs with no authority* and *the
content-store allowance is `true`, and `install` admits what it allows*, which have since folded as
`ENTITY-CORE-PROTOCOL` 0.8.4.12 and 0.8.4.13, `EXTENSION-NETWORK` 1.25 and `EXTENSION-COMPUTE` 3.40 and 3.41, and core
`-L` (*the code names what the peer cannot do*), which has since folded as `ENTITY-CORE-PROTOCOL` 0.8.4.14, and core `-P`
(*a grant grants what each of its entries grants*, below), which has since folded as `ENTITY-CORE-PROTOCOL` 0.8.4.16,
and core `-N` (*a mint at a caller's request passes on no more than the capability could*), which has since folded as
`ENTITY-CORE-PROTOCOL` 0.8.4.18, and core `-M` (*what a reader verifies with travels to it, and two results are named*,
with Amendments 1–5) and `-C` rows 57–70 (*where a copy disagrees with its home, the home governs*), which have since
folded as `ENTITY-CORE-PROTOCOL` 0.8.4.19 and 0.8.4.20. This tree is pinned to `ENTITY-CORE-PROTOCOL` 0.8.4.20; 0.8.4.17's changes are
wording (how a key pair names its key type, and whose view the peer-namespacing example shows); 0.8.4.15 removed core `-I` (*a dispatch marked
`open_connection_only`*) from the protocol and from `EXTENSION-NETWORK` (1.26); the mode itself is kept, as the `SDK-OPERATIONS` draft *an open-only
`execute` begins no session for anything it causes* (§4.1.4, §12.6), below. It also implements proposals that have not yet folded: core `-E` DRAFT 2 (its E1 withdrawn by
Amendment 2), `-A` R4 and R8, `-38-D` D1–D3, the `EXTENSION-COMPUTE` draft *a closure's authority follows its road, never its bytes*, the
`EXTENSION-CONTINUATION` draft *a resume is judged before it consumes*, R2 of the `EXTENSION-ROLE` draft *ROLE
mints only under a caller's capability* (*`delegate` refuses at issue what C could never use*), and `EXTENSION-CONTENT` v3.9 (*the blob carries
its chunk sizes*; *one chunker for all content*; *a trie key is routed by its own bytes*; *a chunk size is the sender's
claim*).

### Changed in ways that can break an existing caller

**Breaking: yes.** The wire changed (`validate`'s request), a handshake no longer revokes, and several
requests now answer with a refusal where they were served. Three public structs gained a field
(`ExecuteOptions`, `HandlerContext`, `entity_relay::ForwardCtx`), which breaks a caller that builds one
with a struct literal and no `..Default::default()`. `PeerError` gained a variant (`RecvTimeout`), which breaks
an exhaustive `match`. Three public functions changed their parameters: `entity_compute::dispatch_entity_native_async`
takes the handler's recorded expression hash, `entity_handler::write_revocation_marker_async` no longer takes a
revoker or an expiry. With 3.21's merge, `entity_revision::merge::{merge_snapshots, merge_snapshots_with_rule,
normalize_merge_sides, store_conflict_async, find_merge_strategy, MergeResult, ConflictInfo}`,
`entity_revision::engine::DEFAULT_MERGE_ORDER` and `RevisionConfig::merge_order`, and `entity_sdk::{RevisionConflict,
ConflictSides}` are removed: a conflict is read with `entity_sdk::RevisionConflictRecord`. The published descriptors of
`system/revision/conflict` (now `{path, frontier, shown}`) and `system/revision/entry` (gains `derived`) changed shape. A
`system/revision` config carrying `merge_order` is no longer refused for its value, and the member is not read.
`entity_revision::dag::MergeBase::Base(Hash)` is now `Members(Vec<Hash>)`, every maximal
common ancestor, and `entity_revision::dag::find_common_ancestor` is removed: a criss-cross has no one held base.
`entity_revision::dag::check_relationship` returns `RelationshipAnswer`, so a walk cut
at a shallow boundary is no longer read as `diverged`. `CapabilityToken::to_ecf` and `to_entity` now fail on a decoded token whose
`delegation_caveats` hold anything they did not read, where they dropped it. A published type changed shape:
`system/capability/revocation`, `system/capability/multi-granter`, `system/handler/manifest` and
`system/protocol/error` are now exactly their core blocks, and `since` on `system/revision/fetch-params` and
`system/revision/pull-params` is now a list of hashes. `conflicts` on `system/revision/cherry-pick-result` and
`system/revision/revert-result` is now the paths (`array_of system/tree/path`), as the text types it, where it was a count. `system/continuation:resume` now runs the resumed
request under the resumer's capability, so a resume its caller's capability does not cover is refused. Two more public structs
gained a field: `entity_types::TypeDefinition` (`writes_empty_fields`) and `entity_peer::remote::PendingEntry`
(`audience`), and `entity_sdk_workload::driver::RunSpec` gained `reach`. `entity_types::TYPE_TREE_PUT_RESULT` is removed and the `system/tree/put-result` type is no longer
published, because `system/tree:put` now answers a `system/hash`. `system/type:validate` now checks each member's type,
so entities it called valid can now be invalid. `entity_sdk_process::authority::Authority` changed shape (`author`,
an optional `capability`, `allowances`; `Admitting` is removed) and `authority()` no longer takes an operation or a
path. `host/process`'s record and `host/workload`'s instance name their requester `author` where they named it
`owner`, on the wire too (a record stored as `owner` still reads). `host/process` now refuses a `run` or `spawn` whose
resource is not `host/process/` or a prefix beneath it with `400 invalid_request`, where an absent resource was served.
A `host/process` output log moved from beneath its record to `host/process-output/{prefix}{id}/output`, and
`entity_sdk_process::client::output_log` now returns `Option<String>`. `Bridge::run`, `spawn`, `input`, `resize`,
`signal` and `record_of` take the process's place beneath `host/process/` (`{prefix}{id}`) where they took its id. A
terminal's output log now carries a `resize` item (`{channel: "resize", cols, rows}`) where its size changed, and
`entity_sdk_process::BridgeConfig` gained `screen_scrollback_lines`; `records::decode_output_page` passes over a `resize`
item, and `decode_output_item` refuses one, so a reader taking the terminal's size reads `decode_output_page_items`. `system/role:define` refuses a definition with an
unreadable grant (a `peers` template such as `["{peer_id}"]` included) with `400 invalid_request`, or `400
unsupported_key_type` where the only defect is a `peers` peer-id in a form §1.5 does not admit, before RL2, where it
answered `403 scope_exceeds_authority` (ROLE Amendment 3).
The host filesystem moved from `local/files` to `host/filesystem` (below), so its handler, its types, its
configuration paths, `RootConfigData` (no `prefix`) and the `--files` flag all changed. A `system/connection` record is
now stored per session, at `system/connection/{peer}/{session}`, as `ENTITY-CORE-PROTOCOL` §3.13 keys it, where it was
one record per remote peer; `entity_peer::connection_state::ConnectionData::relative_path` is replaced by
`peer_prefix` and `session_path`, and `new_session` names a session. `entity_sdk_workload::client::kept_run_path`,
`inputs_prefix` and `runs_from` take an instance's group, and `host/workload` refuses an instance named `runs`, `ports`
or `offered`, which it served. `entity_sdk_chat::lobby::join` and `join_granting_and_following` take the joiner as a
`Signer` where they took its peer id, and `lobby::catch_up` no longer holds a lobby room entry its author did not sign.
A share's signature grant (`entity_sdk_files::share`) excludes its listing address, `/{owner}/system/signature/`
(`/*/system/signature/` for an any-author prefix; `share::signature_listing`), so a reader holding a share still fetches
a signature by its exact path and is refused `403` when it lists them (`APP-CONVENTION-CHAT` DRAFT 5 §6a.4).
`entity_sdk_dispatch::dispatch_handle::DispatchHandle::execute` renews once on a remote `403` (`connect:renew`) and
asks again, so a grant a peer gave after the link was opened is read over that link, on both arms; a refusal the renewal
did not cure passes straight through for `REFUSAL_QUIET_MS` (30 s) per pair of peers.

**The host filesystem is `EXTENSION-HOST-FILESYSTEM` 0.4 at `host/filesystem`, which supersedes `local/files`.** Its
handler, its types (`host/filesystem/file`, `…/directory`, `…/root-config` and the rest) and its paths move with it.
**A root is a name:** its configuration is `system/config/host/filesystem/root/{root}`, its tree prefix is
`host/filesystem/{root}/` by construction, and `RootConfigData` no longer has a `prefix` field (a stored one is
ignored). A root's name is one lowercase path segment; any other name is not configured, and every operation under it
is `404 root_mapping_not_found`. A root's watcher state is at `system/config/host/filesystem/watch/{root}`, a subtree
apart, and the handler's own grant reads root configurations and writes only watcher state. **A grant reaches a root
as it reaches any handler:** dispatch admits the request on the first entry that covers it, and the handler adds no
check of its own. **`watch` names its root by its resource**, `host/filesystem/{root}`; `WatchRequestData` has no
`root_name`, and any other target is `400 invalid_request`. A status write keeps the fields the owner wrote
(`confirm_hold`, `max_unbind_fraction`, `debounce_ms`); `WatcherConfigData` gains `hold`, `held_unbinds`,
`confirm_hold` and `max_unbind_fraction`. **`list` pages:** it takes an optional `host/filesystem/list-request`
(`ListRequestData {cursor, limit}`, default 256, at most 1000, `0` is `400 invalid_params`), orders entries by the
bytes of their names, and `DirectoryData` gains `total` and `cursor`. `DirectoryData::from_entity` returns every entry
that decodes with a report of each that does not (`MalformedEntry`), where one bad entry failed the whole listing. **An operation the operating system refuses answers `403 filesystem_refused`** (§4.0), on `read`, `write`, `list`,
`delete` and `get-request`, from the operation or from the path walk before it; `404` only where the OS said no such
file or not a directory (a path through a file is `404 file_not_found`, where it was `403 path_traversal_rejected`);
anything else `500 io_error`, where these were `400 io_error`. `resolve_fs_path` returns a `PathRefusal`
(`Escape`, `Fs`, `NotNfc` or `Collision`) in place of a `String`.

**The host filesystem keeps a record of its disk, and unbinds only on positive evidence** (HOST-FILESYSTEM 0.3–0.4
§2.5, §5.3–§5.6, §6.4, §8.5a). Each root has a disk-state record at
`system/config/host/filesystem/watch/{root}/disk-state`, written under the handler's own grant: the root's identity,
pending reverse writes, the last refusal, name collisions, names that are not UTF-8, and conflicts. It is bounded and
never evicts; a full record stops the root with `"error"`. **A watch starts only after the whole root was walked**:
an absent or unreadable root, a walk that fails anywhere, or another directory at the root's path answers `watch`
with `500 io_error`, `403 filesystem_refused` or `409 conflict` (`root_identity_changed`) and writes `"error"`, where
it answered `400 watcher_error`. `WatcherError` gains `IdentityChanged`, `Unenumerable` and `Record`. **A completed
rescan unbinds what is gone**, only a path whose entity this peer saw on its own disk and with no pending write the
disk still matches; one that would unbind every file, or more than `max_unbind_fraction` (default 0.5) of them,
holds instead (`"held"`, `held_unbinds`, `hold`) until the owner writes `confirm_hold` equal to `hold`. A rescan can
be asked for with `LocalFilesHandler::rescan_root`. **A deletion that arrives from elsewhere never unlinks**: the file
is kept for recovery in `.entity/host-filesystem/recovery/` (`with_trash_retention`, default 30 days; a path in which a
segment `.entity` is followed by a segment `host-filesystem`, at any depth, is the root's own state and is never served,
listed, watched or written, while the rest of a `.entity/` directory syncs as any file does; a trash an earlier build kept
at `.host-filesystem-trash` is moved there when the root is configured) only when the disk holds what the tree deleted, and otherwise stays as a recorded conflict and is bound
again. **A reverse write that cannot land is pending**: one waiting for its bytes runs when they arrive, that is
when the last of its blob and chunks has entered the peer's content store and is bound at `system/content/{hex}` where
the write's writer may read it (a hash that is held but not readable by the writer does not count). It also runs at
the root's next watcher start, on the next change at the path, or when `LocalFilesHandler::bytes_held` is called for
its path. A write restored from the record after a restart has no writer, so it waits for the next change at its path.
One the filesystem refused is recorded. A peer built with `PeerBuilder` wires the arrival itself, through
`NotifyingContentStore::observe_puts` (new; a `PutObserver` is told each new entity's hash after its write commits,
and copies no body) and `LocalFilesHandler::content_stored` (new). **Names are bound NFC**: a disk name in another form is bound and served
under its NFC form and a write reaches that file; a request naming a path that is not NFC is `400
malformed_resource`; a name the disk cannot hold apart from another entry is `409 conflict`; two disk names with one
NFC form bind the first by bytes order, the other kept and recorded; a name that is not UTF-8 is recorded and not
bound or listed.
A root can no longer be mounted at a person's folder (`files/{id}/`). The CLI's `--files` takes `name:/fs/path`, and
`--host-filesystem-grant <PEER_ID>=<ROOT>[,<ROOT>…]` grants one peer every operation, `watch` included, over the named
roots, in one entry.

**A delegate can no longer be answered more than its holder by adding a constraint** (core `-P` DRAFT 4 §1a and the
companion draft *every handler says what a request asks of a grant entry*, DRAFT 3). Core §5.6 lets a delegated entry
add a `constraints` key its parent lacks, which is sound only if a key's presence never admits more. Three readings
broke that, and each now answers differently for an existing grant:
- `system/query` opens the content store only to an entry carrying **`allowances.content_store_types`**, an id-scope of
  the types it may return without a path. An entry with `allowances.scope: "content_store"` and no
  `content_store_types` is refused `403 content_store_requires_types`, whatever its `type_scope`. The code
  `content_store_requires_type_scope` is no longer emitted. A pathless result is returned only for a type
  `content_store_types` covers. The `system/query/allowances` type descriptor gains the member, and the open grant
  `entity_capability::debug_open_grants` carries `content_store_types: {include: ["*"]}`.
- `system/query`'s `constraints.max_results` above `MAX_QUERY_LIMIT` (10,000) reads as 10,000.
- `system/compute`'s `max_compute_operations` and `max_compute_depth` above the peer's defaults (100,000 and 1,024) read
  as the defaults, for an `eval` and for a reactive re-evaluation. A peer that wants larger evaluations raises its
  default; no grant raises it.

**A grant grants what each of its entries grants** (core `-P` DRAFT 4 §5.2 and the companion draft *every handler says
what a request asks of a grant entry*, DRAFT 3 §1). A handler that reads an entry's `allowances` or `constraints` now
applies the first entry that admits the request as asked, where it applied the first entry that passed dispatch, so an
earlier entry that grants less no longer hides a later one that grants the access. `HandlerContext` gains
`passing_grants` (every entry dispatch passed, in order, read through `HandlerContext::passing`), which breaks a caller
that builds one with a struct literal; `entity_handler::authorizing_entry` states the selection and
`entity_capability::check_permission_passing` returns the entries. For `system/query`:
- **`entity-sdk-keep`: one keep declaration, and a repository kept as its publisher's** (browser-rust `B-408`;
  arch's keeping draft §8, Amendment 4 §9; build-file Amendment 6 §15). `app/keep` `keep`/`drop` write and withdraw
  `app/keep/declaration` at `/{keeper}/keeps/{kind}/{subject}/{from}`. A caller's capability must cover every need of
  the kind's pass, `put` where it binds included (§9.2); the keeper's own keep names a root capability it issues itself
  (§9.3). Only a declaration `keep` marked arms (`entity_sdk_keep::marks`, held outside the tree; `drop` releases it,
  so a re-bound record arms nothing, §9.4); a host passes a `MarkStore` (`FileMarks` natively) to keep the marks across
  a restart, and with none nothing arms after one until kept again. `entity_sdk_repos::kept`: the `repository` kind,
  subject the versioned prefix's `{H}`, holding the publisher's record, head, commit and every body at the publisher's
  address, live or from their static origin. `entity-sdk-duties` keeps it (`standard_kinds`, `install_keep`);
  `entity-shell` gains `repo keep`/`repo drop`. ⚠ **Break, `entity-sdk-builds-handler`:** `build` names its repository
  by the record's absolute path (`/{peer}/app/repos/{id}`), so a host builds one it keeps by the same call;
  `build(dispatch, host, whose, &Repo, version, key)`; every build record is filed at `app/builds/{H}/started/{id}`
  (`started_prefix`, `started_path`; `STARTED` is gone, `BUILDS` is the root) and the call's resource is that record;
  `Started` gains `subject` (`{H}`); `build_grants` takes an optional `{H}`. A step's instance is `{H}/{step}`
  (`entity_sdk_repos::build::instance_of`; the one step of a file with no `[steps]` is `{H}/build`), never the `repo_id`.
- **A build's runs are kept in its repository's space, `app/builds/{H}/`** (`APP-CONVENTION-BUILD-FILE` Amendment 6
  §15.1; browser-rust BLD-2). Each step runs as the grouped instance `host/workload/{H}/{step}`, so its ended run is kept
  at `app/builds/{H}/runs/{run_hex}` and indexed at `app/builds/{H}/inputs/`, and a grant over `app/builds/{H}/*` and
  `host/workload/{H}/*` covers one repository's builds and no other's. Runs kept before this change stay where they were
  and are still served. ⚠ **Break, `entity-sdk-builds-handler`:** `app/builds` serves `get-request` on a kept run in a
  group as well as a flat one, and `read_grant` is over `app/builds/*`, since a pattern cannot name `{group}/runs/` (the
  body serves nothing but a kept run); `kept_at(host, at, run)` and `run_bytes(dispatch, host, at, run, blob)` take the
  path the run was read at, which names its group. `entity_sdk_workload::client` gains `instance_of_run` and
  `kept_run_path_of`.
- **`entity-sdk-site`: a site carries its look** (browser-rust `B-413`; arch's `APP-CONVENTION-THEME` DRAFT 1 and
  Amendment 1). `blocks`: the `:::` container directive read from a page body, the floor reading that drops fences, and a
  block's `extends` walk (§2). `theme`: the `app/theme` record — core values, schemes, per-block values, ranked sheets,
  contrast — and its web projection (§3, §11). `web`: a themed page as its own document; `compile_sheet` confines a sheet
  to the site's own assets (an `@import` inlined, a `url()` made `data:`, anything else `data:,`), the values layer, and
  the policy the document carries (§4.2, §4.3, §11.3); `site_look` reads a site's theme and compiled sheet through a
  caller's reader. `SiteManifest` gains `theme` (a site-relative link, or a registered name as before) and `blocks`;
  absent, a manifest's bytes are unchanged. A sheet, a theme record and a font are typed by extension like an image.
- **`entity-sdk-notices`: a folder shared with me is a kind, and a notice can open a window at an address**
  (browser-rust's toolset model §6c, `B-392`). `records::KIND_SHARED_WITH_ME` (`"shared-with-me"`, default count) joins
  `KINDS`; `records::Opens::WindowAt { window, at }` (wire form `window-at:{window}|{at}`, `at` an entity reference's
  string form) is where opening a notice goes when its place has an address. Additive: an older reader decodes the new
  form as `Opens::Nothing`. ⚠ A `match` over `Opens` gains an arm; browser-rust, the one caller, moved in the same landing.
- **`entity-sdk-notices`: the person owns each kind's delivery, and `ops::raise` applies it** (browser-rust's toolset
  model §6c, `B-392`). `records::Delivery` (count · list only · off) is chosen per kind and kept at
  `/{peer}/app/entity-browser/notices/delivery/{kind}` (`delivery_prefix`, `delivery_path`; a reserved folder, never a
  kind); `ops::{delivery, set_delivery}` read and set it. ⚠ **`ops::raise` takes a new `default: Delivery`** (the
  kind's, from `records::KINDS` / `default_delivery`) and reads the person's choice before it writes: off writes
  nothing, list only writes the record already seen. Its one caller, browser-rust, moved in the same landing. `entity_sdk_notices::ops::raise` takes a `default: Delivery` (below).

- **A query names its scope.** `system/query/expression` gains `scope`: `"tree"` (the default) or `"content_store"`;
  anything else is refused `400 invalid_scope`. An entry's `allowances.scope` no longer makes a query a content-store
  query, so **a query naming no `scope` is a tree query whatever the grant**, answered with tree-bound results only
  (the open grant `debug_open_grants` included). A content-store query no passing entry opens is refused
  `403 scope_not_authorized`, or `403 content_store_requires_types` when the first entry opens it without types.
- A named glob `type_filter` that `type_scope` covers only in part, or for a content-store query that
  `content_store_types` covers only in part, is refused `403 type_not_authorized`, where it was filtered.
- **`host/process` and `host/workload` select the same way.** A start runs a program only if some passing entry names
  it (or `"*"`) in `allowances.programs`, with `terminal` read from that same entry, and an `apply` is admitted only if
  some passing entry names its payload kind (or `"*"`) in `allowances.payload_kinds`. An earlier entry with no
  `allowances`, such as a broad connection grant, no longer hides one that names the program or the kind.
  `entity_sdk_process::authority::Authority` replaces `allowances` with `passing`, and
  `entity_sdk_workload::supervisor::Authority::Caller` replaces `payload_kinds` with `passing`.
- **A `host/workload` caller supplies what it applies** (the `host/workload` draft, Amendment 9 §17.1). A caller's
  `apply` admits its description and the stack that description names only when their bytes arrive in the request's
  `included`. A description or stack the host already holds, for anyone, admits nothing by being named, and is
  refused `404 entity_not_found`, the same answer as one held nowhere, before any run record. The peer's own apply
  reads what it holds, as before. What a caller supplies is stored once the apply is admitted.
  `entity_sdk_workload::ApplyRequest` gains `admission` (`Admission::NotJudged` or `Admission::Supplied`).
  `entity_sdk_workload::client::JobAsk` gains `supplied`, which `apply_job` carries in `included`, and no longer
  implements `PartialEq` or `Eq`.
- **The owner's own `host/workload` apply is the peer's own act, and it may ask for reach** (the `host/workload` draft,
  §3 and §13.1; the runner draft 12.4). An apply dispatched by the peer itself is admitted whatever capability rides on
  it, as its admission already was, where the payload-kind step refused it `403 capability_denied` for naming no
  `allowances.payload_kinds`; its instance records the peer as author and no capability. A description's
  `requests.reach` of `{connect: "any"}` is served on the peer's own apply: the run gets podman's own rootless
  network instead of none, so a prepare step can fetch what a later, hermetic build takes as an input. A list of
  origins is refused `400 unsupported_mode`, since the runner cannot enforce one, as are `media`, `image`, `links` and
  `slots`; `requests: {}` is `400 invalid_params`. A caller's apply that asks for reach is served when the grant entry
  that admits its payload kind also admits the reach in `allowances.reach` (`{connect: "any"}`; the draft's Amendment
  12), and refused `403 capability_denied` otherwise: an entry with no `allowances.reach`, or one naming origins, admits
  none. `entity_sdk_workload::driver::RunSpec` gains `reach`.
- **A `host/workload` instance may be grouped, and a grouped build's records are filed in its group** (the
  `host/workload` draft, Amendment 15 §23.1 and §23.4). An `apply` may name `host/workload/{group}/{name}`, one level
  deep, so a grant over `host/workload/{group}/*` covers every instance in the group and nothing else. An instance's own
  segment is never `runs`, `ports` or `offered`, a group is never `offered`, and a group is never also an ungrouped
  instance's name, in either order: each is refused `400 invalid_params` before anything is written. An ungrouped
  instance named `runs`, `ports` or `offered` was served and is now refused. This host also refuses a group named
  `runs`, `inputs` or `provenance`, the flat names beside it under `app/builds/`. A grouped instance's ended run is
  kept at `app/builds/{group}/runs/{run_hex}` and found from its inputs at `app/builds/{group}/inputs/{input_hex}/`, so
  one group's runs are never in another's index. An ungrouped instance's stay where they were.
  `entity_sdk_workload::client::kept_run_path`, `inputs_prefix` and `runs_from` take the group (`Option<&str>`), and
  `client::instances` lists a group's instances as `{group}/{name}`.
- **A process is started under a prefix its caller's grant names, and its output is a subtree of its own** (the
  `host/process` draft, Amendments 7, 8 and 9). `run` and `spawn` name `host/process/` or a path beneath it ending in
  `/`, and the record is written at `host/process/{prefix}{id}`, so a grant over `host/process/bob/*` starts and drives
  Bob's processes and no others. The record's `id` is the one segment the bridge minted, never the prefix with it. A
  prefix that is, or lies under, a record's path is refused `400 invalid_request`, the bridge never mints an id already
  in use as a prefix at its level, and a repeated `idempotency_key` naming another prefix is refused `400
  invalid_params`. **The output log is at `host/process-output/{prefix}{id}/output`**, with nothing beneath the record,
  so a grant that lists processes (`get` over `host/process/*`) reads no terminal; `run`'s and `spawn`'s `log` names
  the new path, and a subscription watching a process names it too. A restart marks `lost` the records under every
  prefix. The client gains `record_under`; `output_log` maps a record's path to its log's, or `None` for a path that
  names no record. The `process spawn` verb prints the record under the prefix it was given.
- **`--host-process-grant …:terminal` also grants the read of the grantee's own terminals**: `get` and `subscribe`
  over `host/process/{grantee}/*` and `host/process-output/{grantee}/*`, as two entries, one per handler, so that the
  handshake mint keeps both. A terminal the grantee starts under the prefix that is its own peer id is one it can
  watch; it reads no other grantee's. The start-and-drive entry is unchanged.

For `system/compute` (companion §2 and Amendment 1):
- **An evaluation names the content store.** `eval` and `install` params gain `content_store_access` (`true` asks;
  anything else asks nothing). An evaluation that does not name it has no content-store tier, whatever its entry
  carries: a pathless `compute/lookup/hash` answers `not_found` at `eval`, and `install` refuses one with
  `400 no_authorization_path`, **where both were served under an entry carrying `allowances.content_store_access`**.
  One that names it and that no passing entry grants is refused `403 capability_denied`. The
  `system/compute/install-request` descriptor gains the member.
- **`eval` params gain `max_depth`**, the depth the evaluation asks for (absent: the peer's default). The budget is
  bounded at the ask: `entity_compute::init_budget` now applies `params.max_depth`, so an evaluation that names a
  smaller depth than its entry allows gets the smaller one.
- An entry whose limits are below the ask no longer hides a later one that admits it. When no entry admits the ask,
  the first passing entry's limits bound the evaluation below it.
- **`install` records its ask.** `system/compute/subgraph` gains `content_store_access` (`true`, or absent; its
  descriptor gains the member), and a re-evaluation re-derives install's entry from it, so the content-store tier a
  re-evaluation runs with is the one install asked for.
- Entity-native dispatch takes its compute limits from the passing entry that admits the request's bounds.

For the substitute chain (SUBSTITUTE §8, companion §2a): the consult declares `source_peer_id` (a `system/hash`) and
`substitute_types` (`[tstr]`) and applies them per source. **A consult entry carrying either key was refused before;
it now admits the sources it names**, and a grant for two publishers is two entries. A source no passing entry admits
is not consulted. Any other key, or either key in another shape, still makes the entry unreadable for the consult.
`entity_storage_substitute_sources::CONSULT_CONSTRAINT_KEYS` names the keys.

**An ask above the peer's default is read at the default when an entry is selected.** A `system/compute` `eval`
whose `bounds.budget` or `max_depth` exceeds the peer's default, and a `system/query` `find` whose `limit` exceeds
the maximum, were admitted by no grant entry, so the first passing entry, however narrow, answered:
`[{eval, max_compute_operations: 10}, {eval}]` ran 10 steps, reversed 100,000. The ask is now capped at the default
before selection, so the entry granting the default answers in either order. No budget or result limit changes under
any one entry.

**A tracked root leaves out the same bindings however it was built.** The root tracker skipped the published-root
publisher's and history's writes by their handler tag, which a full build (at startup, or when a tracking config is
written) cannot see. After a rebuild, history's heads and the published root sat in the trie at stale values, so a
peer tracking `system/` or `/` could publish a root that did not match its tree. Both roads now leave out, by path in
every namespace: `system/tree/root` and under, `system/history/` and under, `system/peer/published-root`, and a
signature over a published-root entity (`entity_tree::root_tracker::summary_excludes`). A history write made by
another handler is now left out, and a tracking-config write is now summarized on the incremental road as the full
build always did, so **the root a peer tracking `system/` publishes changes once**.

**A merge a person asks for that decides nothing answers the sync merge's state** (`EXTENSION-REVISION` 4.2 §4.4.4,
§5.1). A `merge` or `pull` carrying a per-call value whose values decided no path fell through to this peer's own
configuration, which could then resolve the path. It now answers `merged_with_conflicts` with the path open, as the
text says (*"Nothing decided, no version: the answer is the sync merge's"*); with no per-call value, this peer's own
configuration still resolves what it can.

**A folder's open conflict shows on every member, and settling it on one settles it on all** (`entity-sdk-files`;
`APP-CONVENTION-FILES` Amendment 20, `FILES-CONFLICT-ON-EVERY-DEVICE-1`). The conflict is the record in the folder's own
`.conflicts/`, so a member that pulls it shows it, and a person's choice is a version every member takes. A `keep-both`
merge now leaves the conflict open, with the other edit beside the file as its kept copy; deleting either closes it
(`folder_sync::keep_one_copy` commits, so the folder stops showing it at once). No sync holds its pull while the other
member has a conflict open: `Hold::Respect` pulls as `Hold::TakeAnyway` does, since a hold would keep a third member from
ever showing the conflict. `folder_sync::conflicts_prefix` names the folder's `.conflicts/`, and `folder_sync::open_conflicts` and
`Conflict::from_record` are new. **Keep mine still keeps this peer's own edit**: the record names no side, so when a sync
goes in this peer notes which of the conflict's writes it already held (`folder_sync::conflict_sides_path`, read with
`decode_conflict_sides`), and a `Conflict`'s `ours` is that write; for a conflict that arrived already open it is the edit
the folder shows. Keeping an edit the folder shows nowhere (under *Let me choose*) binds it at the name and commits.

**A revision 4.0 conflict record can be read without the merge** (`EXTENSION-REVISION` 4.0 §4). Added:
`entity_types::RevisionConflictRecord`, re-exported as `entity_sdk::RevisionConflictRecord`: the
`system/revision/conflict` a per-file merge leaves at `{prefix}.conflicts/{path}`, decoded and encoded. It holds the
path, the frontier writes as `(version, entity)` pairs (`entity` absent for a delete) and the entity `shown`, and it
names no caller's side. It is the type the merge itself writes the record with, and it replaces `entity_sdk::RevisionConflict`, which is removed.

**A revision conflict names the caller's side** (`EXTENSION-REVISION` 3.18 §2.2, §4.4.4). `system/revision/conflict`
gains the required `caller_side` (`"local"` or `"remote"`; its descriptor gains the member), and its `version_local`
and `version_remote` are now the merge's ordered versions, as its `local` and `remote` already were. Before, they
were the caller's head and the version merged in, so **an entity a `merge` or a fast-forward wrote under
`merge_order: "deterministic"` from the higher of the two heads now carries the two versions the other way round**.
`entity_sdk::RevisionConflict::decode` reads `caller_side`, so its `version_local` is still the caller's head for an
entity written either way.

**A stale `merge`, `cherry-pick` or `revert` applies nothing, and every writer of a revision head waits for the
others** (`EXTENSION-REVISION` §4.4.4 invariant (2), as the amendment folding as 3.19 restates it). Auto-version, a
transcription (`merge`, a fast-forward, `cherry-pick`, `revert`, the completion of an interrupted apply), `checkout`
and `commit` now each run from their read of head to their advance with no other head writer between, one at a time
per peer. A transcription checks that head is still the version it read before its first binding, so
`200 stale_local_head_retry` now means nothing was applied. Before, an auto-version that had read head first could
advance it after the check: the answer was `stale_local_head_retry` while the bindings stayed live, and the next
write's version took them into history. **A write made to a prefix while it is being merged is now versioned once the
merge ends**, descending from the merge's version; before, it was left unversioned until a later write. `commit`'s
head write could orphan a concurrent auto-version's version, and no longer can.

**`fetch` returns each version after every version it returns that names it as a parent** (`EXTENSION-REVISION`
§4.4.6, as the amendment folding as 3.19 restates it). The walk was breadth-first, so over a history with merges a
page could return a version while one of its descendants stayed unreturned; a follower continuing with `frontier`
from that descendant was sent the version again. The order within a page changes for a history with merges; the set
of versions does not. `entity_revision::dag::fetch_walk` reads the whole walked set before it returns the first.

**`merge` no longer answers `oscillation_detected`, and a revision config's `oscillation_depth` is not read**
(`EXTENSION-REVISION` §4.4.4, the amendment folding as 3.19 retires the branch). A merge candidate names the local
head as a parent, and a version is named by the hash of content that includes its parents, so no ancestor of the head
can share its identity: the check could not fire. A result with an existing version's root and other parents is a
cross-link and is committed, as before. Removed: `entity_revision::dag::detect_oscillation`,
`entity_revision::engine::RevisionConfig::oscillation_depth`, and the `400 config/oscillation-depth-below-minimum`
a config `set` answered for a depth below 2. A config carrying `oscillation_depth` is stored as before; the member is
not read.

**Two diverged heads with one root now go to one version named by the content versions under them, and
`converged_identical` names it** (`EXTENSION-REVISION` §4.4.4, the `FOLLOWING` amendment folding as 3.20). A
*cross-link* is a version with two or more parents that all share its root; every other version is a content version.
`merge` now moves head to the version whose parents are the newest content versions under the two heads, `{root,
parents}`, storing it if it is new, or to that one content version when there is only one. Before, head moved to the
larger of the two hashes, which dropped the other head's content versions from history: a third peer still holding
them then merged against an older base and could conflict where it should have merged cleanly. Two peers whose heads
cover the same content versions now hold one hash, so peers following each other settle with every lineage kept.
`converged_identical` now carries `version`, the head after the merge; under `dry_run` it names the same version and
nothing is stored or moved. A version this peer cannot read through answers `409 shallow_history`, as any merge does.

**A merge no longer reads a version hash to choose anything at a path, and a criss-cross merges against a virtual
base** (`EXTENSION-REVISION` §2.2–§2.4, §3.3, §5.1, the `FOLLOWING` amendments 11 and 12, folding as 3.21). Under the
default `merge_order: deterministic`, where both sides changed a path, the entity whose content hash is the smaller
(compared in the SHA-256 format, as unsigned bytes) is the one kept at the path: at an unresolved conflict, as the
side `target-wins` takes, and, where `keep_both_order` does not decide, as the side `keep-both` keeps while the other
goes beside it; `source-wins` takes the other. Before, each of these went to the side whose version hash was the
smaller, and a version hash records the order merges ran in, so three or more peers meeting the same writes in
different orders could keep merging without settling. A conflict entity's `version_local` is now the version holding
the entity at the path, and `caller_side` says which side the caller's was, for each path. A delete against an edit
left open by `deletion_resolution: three-way-fallthrough` now keeps the edit at the path, with the edit as the
conflict's `local` and no `remote`; before, it bound whichever side the version order gave, so the document was hidden
in about half of such merges; under `keep-both` it keeps the edit and records no conflict. Where two heads have more
than one newest common ancestor, the merge now runs against a virtual base: those ancestors combined in the order of
their roots, each step deciding nothing — at each path the entity both bind, else the one that changed, else what
their own common base binds — so no strategy, field merge or merge handler runs inside it and every peer computes one
base whoever asks. `find-ancestor` answers that base's name, the hash of `{root, parents}` over those ancestors, which
is not a stored version. Before, the base was whichever of them had the smallest hash. A path both sides changed and
both resolved the same way can still show a conflict, or under `keep-both` a second copy, and every peer shows the
same one. `RevisionConflict::caller_sides` now reads the entity's `caller_side`; it
read the version order, which no longer says which side was the caller's.

**A version is now placed in history by the content versions under it, and `fetch`'s `since` is a list**
(`EXTENSION-REVISION` 3.21 §3.4, §4.4.6, §4.4.8; the `FOLLOWING` amendment 15). When a peer that learned more moved
from a cross-link `{A, B}` to `{A, B, C}`, the new head did not descend from the old one. So `merge` read a peer that
held everything the other held as `diverged` instead of fast-forwarding, and a `pull` that passed its remote pointer as
`since` named a version the remote could no longer place, and was served the remote's whole history. Now
`check_relationship` places each head by the content versions under it. A `pull` with no `since` passes those content
versions under its remote pointer, never the pointer itself. `fetch-params.since` and `pull-params.since` are `array_of
system/hash` (the published type descriptors changed), sent as an array and read as an array or as 3.20's one hash, and
a member the responder cannot place is dropped alone. A version is behind `since` when a member is it or descends from
it, so a cross-link the caller may not hold is still served. Added: `entity_revision::dag::is_set_node`,
`content_reached` and `content_under`. `entity_revision::dag::fetch_walk` takes `since` as a slice.

**An `entity://` URI with no peer names no peer anywhere** (`ENTITY-CORE-PROTOCOL` §1.4's grammar
`entity://{peer_id}/{path}`; §5.2 `extract_peer`). `EntityUri::qualify_path` no longer cleans an `entity://` URI, so
`entity:///{peer}/x` (an empty authority) and `entity://{peer}//x` (an empty segment) reach §1.4's rules and are
refused, `400 invalid_path` on a request, where they were read as `/{peer}/x` and served. `EntityUri::parse` refuses
`entity://` and `entity:///x` instead of answering an empty `peer_id`. A chain-error `lost` marker leaves
`target_peer_id` out when the URI it records names no peer, where it wrote `""` or the authority as given.
`system/network:status` and the reconnect restore of subscriptions now read a deliver URI's peer from its
`/{peer}/…` spelling too, which is the same address. Added: `EntityUri::extract_peer_strict`, the peer a URI names
or none, never the local peer.

**A continuation, a join or a `network` reconnect graph advances only if this peer's own operation stored it** (the
binding-admission draft §20.1, §22.1 and §22.2). `system/continuation:install`, each rebind of a continuation's
`remaining_executions` and of a join's round, and `system/network:maintain-peer`'s graph each arm the record they bind
(`entity_handler::armed`). A record bound any other way, such as by `system/tree:put` over an installed one, is read as
absent by the forward advance, a join-slot advance and the deadline sweep: it dispatches nothing and mints no
`deliver_to` token. A one-shot that ran, bound again byte for byte, does not run again. A `network` graph that
survived a restart is a relationship only if it is armed. A `ContinuationHandler` or `NetworkHandler` built without
`with_arm_signer` arms nothing: `install` answers `500`, and `maintain-peer` cannot install its graph. The peer wires
both. `system/continuation:resume` is unchanged: it runs under the resumer's capability, and a suspended entry names
no stored authority.

**An installed `compute` subgraph re-evaluates only if `system/compute:install` stored it** (the binding-admission
draft §20.1, §22.2, row COMPUTE-PLANT-1). `install` arms the subgraph record it binds, over the whole record, so its
`result_path` and expression are covered. A record bound any other way, such as by `system/tree:put` over an installed
one, is read as absent: a dependency change neither evaluates nor freezes it, so nothing is written at the result path
it names, and the start-up index rebuild does not register it. `uninstall` and a freeze each disarm the record they
end, so its bytes bound again do not run. A subgraph record that names no `installation_grant` now freezes
`installation_grant_invalid` instead of evaluating with no capability. A `ComputeHandler` built without
`with_arm_signer` answers `install` with `500`, and a `ComputeEngine` built without it re-evaluates nothing. The peer
wires both.

**A `peer-config` configures this peer only if `system/identity:configure` stored it** (the binding-admission draft
§20.1, §22.2 and §23.4, row IDENTITY-CONFIG-PLANT-1). `configure` arms the record it binds and disarms the one it
replaces. A record bound any other way configures nothing, for every reader. It arms no controller-capability mint and
is no agent anchor, so it anchors no recognition, and ROLE's recognize-on-attestation mints no initial role from its
quorum. The arrival mint now takes its grants from the same record its anchor came from. The SDK reports such a peer
as not bootstrapped (`BootstrapStatus::bootstrapped`). `IdentityOps::bootstrap` without `force` and
`IdentityOps::restore_from_bundle` refuse to write over such a record and report it as unproved (§24.2); `restore_from_bundle`
used to restore over it. The owner replaces it explicitly with `force` or with the new
`IdentityOps::restore_from_bundle_replacing`. `IdentityCtx` gains `local_identity`, `entity_role::PolicyResolverDeps`
gains `local_identity` (with `None`, no `peer-config` is configured), and `entity_handler::is_armed_over` decides the
same predicate inside a read-ahead pass.

**A stored subscription is re-armed at start only if `system/subscription:subscribe` stored it** (the
binding-admission draft §20.1 and §22.2). `subscribe` and a renewal arm the record they bind. The start-up load
re-arms only an armed record. Re-deciding from the capability a record names is not enough, because its
`deliver_uri` and `deliver_token` are parameters that capability does not check. `unsubscribe`, a renewal, a
subscription's liveness or limit end, and the SDK's removal of a previous session's subscriptions at start each
disarm the record they end. An `entity_subscription::engine::Engine` built
without `with_arm_signer` re-arms nothing, and its `subscribe` answers `500`. The peer wires it.

**An unfinished `revision` apply completes only if its own apply recorded it, and only once.** The
`system/revision/{H}/applying` record now carries the same proof as every record above. It used to be signed alone,
and that signature outlived the record. A finished apply's record, bound again while head was back at its `from`,
completed again and rebound its version over the tree. Every end of the record (completed, withdrawn, or ended after
head moved) now disarms it.

**Any committed write or removal at an armed record's path ends its proof, whoever makes it** (the binding-admission
draft Amendment 12, §25.1). Each record above used to be disarmed only by its own operation's ends, so an owner who
replaced or removed an armed continuation with `system/tree:put` could have the cancellation undone: binding the old
bytes back armed them again. The peer now ends the proof of whatever a path bound before on every committed write
there (`entity_handler::ArmedEndHook`, the first consumer on the peer's write pipeline), and never touches what the
path binds now. A deployment with no write pipeline (`entity_store::Unhooked`) has only the operations' own ends.

⚠ **A record stored by an earlier release carries no proof and reads as absent**: a continuation, a `network`
graph, a `compute` subgraph, a `peer-config`, a subscription or an unfinished apply's `applying` record. Run the
operation that writes it again (`install`, `maintain-peer`, `configure`, `subscribe`). An unfinished apply is
withdrawn and completes nothing. For an SDK peer whose `peer-config` predates this release, restore the identity from its bundle with
`IdentityOps::restore_from_bundle_replacing` (`restore_from_bundle` refuses to write over the old record).

**A root the `local/files` handler's grant does not cover is not mounted** (the local-files draft *writing a root
is administration, and the handler's grant covers every root it serves*, LF-2 and LF-3). A root is mounted only where
the handler's own grant covers `system/tree` `get` and `put` and `system/subscription` `subscribe` and `unsubscribe`
on its prefix. Otherwise its configuration is kept, nothing of it is served or written in either direction, its
watcher configuration reads `status: "error"` naming the prefix, and `LocalFilesHandler::add_root_async` (and so
`PeerContext::add_local_root`) answers `Err` saying so; a root that loses its cover on a reload is unmounted. At start, roots are judged by the grant that start installs, after a stored grant that no longer matches the declared scope is minted again. A reload, like `add_root_async`, mounts no root whose prefix overlaps one already mounted. Before,
such a root mounted and every write into it was refused, one direction at a time. The default grant covers
`local/files/*` and `files/*` for all four (subscription gained `files/*`) and gains `get` on
`system/config/local/files/*` and `put` on `system/config/local/files/watch/*`. The command line's `--files` with a
prefix outside both trees now stops the peer at start with that message. `RootCover`, `root_cover_entries` and
`LocalFilesHandler::with_root_cover` are new.

**No `local/files` root reaches the peer's own state, and a peer that has not said where that state lives configures
no root** (the local-files draft's L-10, a security fix). A root at `/`, a home directory or a data disk could contain
the peer's key, its store and its configuration, so `read` on the root was the peer's identity and `write` reached its
store beneath every capability check. Every operation now refuses a path that resolves, symlinks and all, to the
peer's state or beneath it with the same `403 path_traversal_rejected` as a path outside the root, naming no reason; a
`list` omits it, the watcher never indexes it, a reverse write never touches it. The kernel is handed a keypair and
stores, never the files they came from, so the deployer declares them: `entity_local_files::OwnState` is a new
required parameter of `LocalFilesHandler::new` and of `RootMapping::from_config`, `RootMapping` gained an `own_state`
field, and `PeerBuilder::own_state` and `PeerContextBuilder::own_state` are new. **A peer built without the declaration
configures no root**: `add_root_async` (and so `PeerContext::add_local_root`) answers `Err` saying so, and a stored
root is not mounted at start. A peer that keeps nothing on disk declares `OwnState::nothing_on_disk()`. The command
line declares every peer's and identity's directory under its home (`peers/`, `identities/`) and any store or seed
policy outside them, so a root beside them (`~/.entity/share`) still serves.

**An operator can keep more out of every `local/files` root than the peer's own state.** `OwnState::keep_out` takes
paths and `OwnState::keep_out_named` takes glob names (`*.pem`, `.env`) matched against every component of a path, so
a secret's copy or hard link is kept out by its name wherever it sits; both are refused, omitted from listings and
never watched exactly as the state is. This is local configuration, not a wire setting. The command line reads
`keep_out` and `keep_out_names` from a `[local_files]` section of the peer's `config.toml` and always keeps out
`~/.ssh` and `~/.gnupg`; a keep-out name that is not a valid glob stops the peer at start. A root's `exclude` is
unchanged: it filters listings and the watcher, and does not refuse a `read`.
A SQLite store declared outside a declared directory now keeps out its `-journal`, `-wal` and `-shm` files too: they
hold the store's pages. `OwnState::sqlite_files` names all four, and the command line declares a store by them.

**A merge, cherry-pick or revert is one version** (the kept-version draft's H-11, items 1, 2 and 4). `merge` (fast-forward
and three-way, and so `pull`), `cherry-pick` and `revert` now apply their bindings with auto-version suppressed for
their prefix, and move head and the active branch once, after the last binding, by a compare-and-swap from the head
they read. Under auto-version a merge of N paths left N intermediate versions, each binding the paths not yet applied
to the deletion marker, and head on a version nobody made; it now leaves the one version it names. Each binding is
conditional: it is written only where the path still holds what the head being replaced binds there, so a write made
since that head is kept rather than overwritten, and a merge no longer diffs against the live tree. A path is unbound
only where the version applied binds the deletion marker; a path the replaced head binds and the applied version does
not mention is kept (absence is not deletion). A head that moved answers `200` with status `stale_local_head_retry`;
for `cherry-pick` and `revert` that answer carries no `version`, since nothing was adopted (`source` and `reverted` are
still the version the request named), and `version` is optional in both result types. `revision` operations on one
prefix named bare (`data/`) and absolute (`/{peer}/data/`) now exclude each other, which they did not. A program that
builds `RevisionHandler` and `RevisionEngine` itself must hand both the same `Transcribing`
(`with_transcribing`), or each binding a merge writes is versioned. `Transcribing` and both `with_transcribing` are new.
An auto-version a live write began just before the apply never versions the tree half applied, and the apply holds its
prefix until head has moved.

**An apply that stops partway is finished before the folder is served again** (the kept-version draft's H-11 item 3,
with its §3j, §3l, §3n.1 and §3o.2). Before its first binding, a `merge`, `pull`, `cherry-pick` or `revert` now
records itself at `system/revision/{H}/applying`: the absolute `prefix`, the `version` applied, `from` (the head it
replaces, absent for none) and `capability` (the one its bindings were checked against). It removes the record once
head has moved. The record is a new type, `system/revision/applying`, and is signed by this peer. A peer-root apply,
such as an SDK host's own `pull`, has no caller's capability, so it records a standing capability this peer grants
itself for the purpose: `put` on that prefix in `system/tree`, recorded at issuance. If the peer stops partway, the
apply is completed at the next start (before the peer reports `ready`) or before the next `revision` operation on the
prefix. Completion runs under the recorded capability, re-verified at that time, and each remaining binding is
conditional and checked against it. It completes nothing more, removes the record and leaves head where it is when
any of these holds: the record was not signed by this peer; it names no capability; the capability no longer verifies
or does not cover a binding (it was revoked, for instance); or head is neither the version applied nor its `from`.
While a record this peer signed is pending, no automatic version is taken of that prefix, so a half-applied tree is
never recorded as a version; a record bound there by anyone else stops nothing. `RevisionHandler::with_signer`,
`RevisionEngine::with_identity`, `RevisionHandler::with_retentions`, `RevisionHandler::complete_every_pending`
and `OwnAuthority` are new; a program that builds `RevisionHandler` itself and gives it no signer records nothing, as
before.

**A read a handler makes on its own behalf is judged by that handler's own grant** (the binding-admission draft
§16.4, confirmed §22.4). Where a request names a hash and no caller's capability is presented — a handler's
sub-dispatch — whether the binding is readable is now judged by the grant of the handler executing the operation, never
by the grant of the handler that dispatched to it. `system/content:get` with no caller admitted every hash bound in the
namespace; it now admits only what `system/content`'s own grant may `get`, which as compiled is nothing, so such a
`get` answers those hashes as `missing`. `system/attestation:supersede` and REVISION's reads (`log`, `fetch`, `diff`
and the rest, and every version a request names) judge the same way; their own grants name no tree `get`, so they
admit what they did before. A peer-root dispatch is not judged by this rule even when it presents a capability, at
every one of these reads and at `system/tree`'s `merge` and `diff`: ATTESTATION judged such a dispatch as that
caller's, and `system/tree` refused it a hash bound nowhere. `HandlerContext::check_readable_under` and
`HandlerContext::readable_is_judged` are new.

**A mounted path binds a file-bundle entry** (`APP-CONVENTION-FILES` Amendment 14, the disk bridge's half). The
`local/files` bridge now binds `app/file-bundle/file` `{content, ? executable: true}` at every file it indexes (the
watcher's seed, events and rescan, `read`, `write`), `app/file-bundle/link` `{target}` at a link, read as written and
never followed, and `app/file-bundle/directory` `{}` at an empty directory, where it bound `app/files/file`. A reader
that decodes only `app/files/file` reads nothing at a path the bridge has indexed since. `size` leaves the bound
entry (it is the blob's `total_size`); `modified_at` and a declared `media_type` move to an `app/files/declaration`
bound beside the entry at `files/{id}/.folder/declared/{entry_hex}/{declaration_hex}`, written only inside a person's
folder. `executable` is the owner-execute bit from a fresh stat on a file system a probe finds to keep modes, and
otherwise the bound entry's flag. The bound `content` is always the canonical blob: a content-mode `write` naming a
blob chunked otherwise binds the re-chunked one, while its result still names the blob the caller named. A stored or
pulled `app/files/file` or `local/files/file` is still read and still reaches the disk, and is rebound once as an
entry when the bridge next indexes its file. `entity_local_files::AppFileData` and `file_record_content` are deprecated;
they still read the retired records. `read`, `write` and `delete` of a path at or below a folder's `.folder` answer
`400 invalid_params`, and nothing there is indexed or written to a disk. `entity_local_files::atomic::atomic_write`
and `finish_stream_tmp` now keep the mode of the file they replace. The `local/files` handler's own grant now also covers `get` and
`put` on `files/*`, so a root mounted in a person's folder (`files/{id}/`) binds its entries and declarations there;
a peer installed earlier is given the wider grant at its next start.

**Content v3.9 changes every blob hash once.** `system/content/blob` gains a required `sizes`, and every producer
writes FastCDC at 1 MiB, so every blob hash, and every hash built over a blob (a file tree, a site root), changes; a
blob without `sizes` is refused for reassembly and chunk selection. `entity_content::VerifyError` gained two variants
(`MalformedBlob`, `ChunkSizeMismatch`), which breaks an exhaustive `match`. `entity_peer::PeerLink` gained a required method, `own_code_execute`. `entity_compute::ComputeValue` gained a variant (`Placed`, hidden from the docs and never returned by `eval::evaluate`,
`dispatch_builtin` or `dispatch_builtin_alias`), which breaks an exhaustive `match`, and
`EvalContext::constructed_in_flight` is removed. `entity_compute::types::ClosureValue` gained a private field, so it is built with `ClosureValue::new`
and no longer with a struct literal. `HandlerContext::caller_capability` changed its documented meaning at a
sub-dispatch: it is the sub-dispatch's own authority, no longer the chain initiator's. Several refusals changed their
code: a chain link, leaf token or granter identity that does not decode is `403 capability_denied` (it was
`400 verification_failed`); a `local/files` path with no root mapping is `404 root_mapping_not_found` (it was
`no_root_mapping`); a `resume` at a path holding nothing is `404 not_found` (it was `500 internal_error`). `system/revision:merge` with no local head is no longer `400 no_head`: it fast-forwards from the empty trie when the version is admitted, and is `404 version_not_found` when it is not; `cherry-pick` and `revert` with no head are `400 no_head` (they were `400 invalid_params`). In
`entity-sdk-files`, `file_offer::ChunkLengths` is removed and `file_offer::read_range_in` and
`person_files::read_range` no longer take one: a blob's `sizes` say which chunks a range covers.

- **A file's past version is read through its folder** (`entity-sdk-files`, `entity-sdk-content-handler`;
  browser-rust `B-371`, `APP-CONVENTION-FILES` A18-1). `folder_sync::hold` takes the version that named the record
  as a last argument (`None` for what is bound now); `file_offer::Holder::Record` has a `version` field, and
  `Holder::file_at(peer, path, blob, version)` builds one with it. `share::Share` has a `settled_at` field.
- **A pointer body's bytes are read through the record that names them** (`entity-sdk-exchange`,
  `entity-sdk-files`; browser-rust `B-364`, CONTENT §4.1). `TreeSource::blob_closure` takes the naming record's
  relative key before the blob hash; a source that serves by hash ignores it. `file_offer::Holder::File` is now
  `Holder::Record { handler, peer, path, blob }`, built for a folder's file with `Holder::file(peer, path, blob)`.
- **The shell's binding is two halves, and its write and remove are always awaited** (`entity-shell`,
  `entity-shell-port`, `entity-sdk-port`):
  - `entity_shell::PeerBinding` is now `PeerSession + PeerData`, implemented for every type that has both. A binding
    implements the two halves, never `PeerBinding` itself; a host writes `PeerSession` and runs
    `entity_shell_port::ShellBinding`, which implements `PeerData` once.
  - `PeerData::put_entity` and `remove_entity` are the awaited forms (they were `put_entity_awaited` and
    `remove_entity_awaited`); the fire-and-forget forms are removed. So are the verb-ops `put_op` and `rm_op` that
    used them, and `put_op_awaited`/`rm_op_awaited` take their names.
  - `inspect dump` reads a body a store keeps on disk: `PeerData::load_entity_by_hash` is new, and
    `entity_shell::verbs::inspect` takes a spawner.
  - `entity_shell_port::execute_with` takes the `ExecuteOptions` it sends on every attempt.
  - `entity_sdk_port::port::HostPeer::header` has no default; an implementor reads its store's header or delegates to
    the port it wraps. The default read the body, so a cold body was *not found*.
- **A `host/process` client call answers a typed error** (`entity-sdk-process`, `entity-sdk-dispatch`; browser-rust
  `CR-14e-2`). Every operation in `entity_sdk_process::client` returns `entity_sdk_dispatch::op_error::OpError`
  where it returned `String`: `Answered { status, code, message }` when the host refused, `Dispatch` when no answer
  came, `Invalid` when nothing was sent, `Malformed` when the answer could not be read. `OpError::status` and
  `OpError::code` are what to branch on, and `From<OpError> for String` keeps `?` working for a caller whose error is
  still text. The text reads `403 capability_denied (…)` where it read `403 (…)`, so the `process` verb's `✗` line now
  names the code. `read_record` and `read_output` on a path holding nothing answer the host's `404` (they answered
  `no such process` and `no output log`).
- **A disk file named `.merge-rule` at a person's folder's top is not a file** (REVISION DRAFT 2 R-4 §4.3 item 1).
  The `local/files` bridge reserves it as it reserves `.folder`: a disk entry of that name is reported and never bound,
  so it cannot replace the folder's rule record, and `read`, `write` and `delete` at it answer `400 invalid_params`.
  `notes/.merge-rule` is an ordinary file. `entity_local_files::types::is_folder_reserved` answers `true` for it;
  `MERGE_RULE_RESERVED` is new.
- **Following another peer is `fetch`; `pull` reads every page, starts from what it last took, and deepens rather
  than guess; `push` answers `501`** (REVISION DRAFT 2 R-1 and Amendments 1–2; the binding-admission draft's client
  mode, §14.1 and §15.1; the kept-version draft's H-12, H-14, H-15 and §3o):
  - `fetch` with `remote` follows that peer: it fetches its versions of the prefix, takes every trie they name, and
    writes the pointer `system/revision/{H}/remotes/{peer_id}`, the remote's peer id verbatim (it was the hex of its
    identity hash). It binds nothing in the live tree and does not move `head`; going in is a later `merge` of the
    pointer's version. It is authorized as `pull`: a caller holding only `fetch` is refused `403` before anything is
    dialled. A `remote` that is not a canonical peer id is `400 invalid_params`.
  - What a transfer receives is kept only once every trie is whole, and only what the pointer makes reachable; a
    transfer that fails keeps nothing and writes no pointer. Remote pointers now admit what they reach, as head,
    branches and tags do, so a followed version can be merged, diffed and served by name.
  - `fetch` takes `frontier`, the versions its walk starts at, and answers within the response frame budget, setting
    `has_more` when it stopped short. `since` now excludes everything behind it by any parent (a history with a merge
    lost versions on the merge's other branch), and a `since` the responder does not hold is ignored. An empty
    answer omits `versions` and `head`, where it wrote `versions: []`.
  - `pull` reads every page; with no `since` it starts from its pointer for that remote. A merge base past what it
    holds makes it fetch the missing ancestors and merge again; a remote that does not serve them is `502
    incomplete_walk`. So is a `404 version_not_found` to any page whose `frontier` the remote's own versions named, a
    deepen's or a later page's; only a `frontier` the caller supplied is the remote's refusal when it is not held.
  - **A failed `pull` says which party failed.** `502 remote_fetch_failed` is retired. No session is `503
    service_unavailable`; a failed send keeps the transport's own code (`connection_broken`, `recv_timeout`,
    `no_open_connection`); the remote's error is `502 remote_refused` with `remote_status` and `remote_code`; an answer
    that is not the declared envelope, or an error with no code, is `502 protocol_error`; a trie the remote does not
    complete is `502 incomplete_walk` with `missing_hash` and `declared_by`. A refusal the responder makes during the
    handshake is reported as `503 service_unavailable` for now, because the dialer does not yet keep its code. A
    `pull` this peer's own outbound gate refuses is refused before anything is dialled, but is reported for now as
    `502 remote_refused` with `remote_status` 403 and `remote_code` `capability_denied`, where it should be `403
    capability_denied` itself, because the dispatcher's refusal reaches `pull` shaped like the remote's.
  - `push` answers `501 unsupported_operation` and writes nothing. It bound the pointer to this peer's own head and
    answered `pushed` without sending anything, so the pointer named a version the remote never received.
  - `system/revision/fetch-params` (with `remote` and `frontier`) and `system/revision/fetch-result` are published type
    descriptors. `RevisionOps::fetch_from` is new.
- **A prefix's rule record decides its merge, read from the merge base** (REVISION DRAFT 2 R-4 and Amendment 1, and
  `keep-both` as amended by H-8). A `merge`, or the `pull` that wraps one, whose merge base binds a
  `system/revision/merge-rule` at the prefix's top-level `.merge-rule` decides each path both sides changed by the
  record's first entry whose `pattern` matches it, and a path no entry matches by the default three-way. The
  peer-local per-type and per-path configs are not read for that merge, so two peers configured differently make one
  version; a per-call `strategy` or `deletion_resolution` still outranks the record. An entry is skipped when the
  `merge-config` write would refuse it, when its `strategy` is absent or not a built-in one, and when it names a
  handler (`strategy: "handler"`, a `handler` member, or a `deletion_resolution` that is not one of the four named
  values), so a record another peer wrote never chooses a local handler. An entity of another type at `.merge-rule`,
  or a `.merge-rule` below the top level, is no record. A base that binds a record this peer does not hold answers
  `409 shallow_history` with `version` the merge base. A fast-forward, a first sync, unrelated histories,
  `cherry-pick` and `revert` read no record. `keep-both` now merges the two entities field by field first and keeps
  both only where a field the record's `keep_both_fields` names (every field when it names none) changed two ways;
  where both are kept, the side whose version has the smaller hash keeps the path, which under the default
  `deterministic` merge order is the side it already was. `system/revision/merge-config` and
  `system/revision/merge-rule` are published type descriptors. `entity_revision::merge::merge_snapshots_with_rule`
  takes the base's rule record (`Option<&BaseRule>`), which breaks a caller; `BaseRule` and `MERGE_RULE_PATH` are
  new.
- **`merge` and `pull` take `keep_both_fields` and `keep_both_order` per call** (the kept-version draft's H-8, items
  2 and 3). `keep_both_fields` names the fields `keep-both` keeps both sides for, ahead of the merge base's rule
  record's list; an empty list, or one holding a name that is not a string, means every field, as in a record.
  `keep_both_order` names a field: where both sides are kept, the entity whose value there is the greater unsigned
  integer keeps the path, and so wins each conflicting field the field merge leaves; where either side lacks it,
  holds anything else, or the two are equal, the smaller version hash does. `pull` forwards both to its merge. A member
  of the wrong type (`keep_both_fields` not an array, `keep_both_order` not a string) is `400 invalid_params`. The
  `merge-params` and `pull-params` descriptors declare both. `PerCallRule` and the SDK's `PerCallMergeRule` gained
  the two fields, which breaks a caller that builds either with a struct literal; `PerCallRule::with_keep_both` and
  `merge::keep_both_fields_of` are new.
- **`keep_both_order` can be read from a declaration beside the entry, and a folder's rule record carries it** (the
  kept-version draft's §3r.1; the following draft's Amendment 5). `keep_both_order_beside`, a path relative to the
  prefix ending in `/`, makes each side's rank the order field of the entity that side's own head binds at the
  smallest key under `{beside}{entity_hex}/`, where `{entity_hex}` is the colliding entity's SHA-256 hash, so a
  convention that keeps a file's time beside it (`.folder/declared/`) ranks by that time. Any other value of it is
  read as absent. `system/revision/merge-rule` carries `keep_both_order` and `keep_both_order_beside` again, so both
  peers merging one pair of heads read one order from their merge base; a value given per call decides first, field
  by field. `merge` and `pull` take `keep_both_order_beside` per call, and `pull` forwards it. The `merge-rule`,
  `merge-params` and `pull-params` descriptors declare the new members. `PerCallRule` and the SDK's
  `PerCallMergeRule` gained `keep_both_order_beside`, which breaks a caller that builds either with a struct
  literal; `PerCallRule::with_keep_both_order_beside` and `merge::beside_path_of` are new.
- **A `keep-both` copy keeps its file extension** (the kept-version draft's H-8, item 4). The copy is named
  `{stem}.keep-both-{hex8}{ext}`, where `{ext}` is the last path segment's final `.`-suffix: `notes.txt` is kept as
  `notes.keep-both-{hex8}.txt` (it was `notes.txt.keep-both-{hex8}`). A segment with no `.`, or whose only `.` is its
  first character (`Makefile`, `.profile`), keeps the old form. A reader that recognised a kept copy by its old name
  no longer recognises one with an extension. `merge::keep_both_name` is new.
- **A folder recognises a `keep-both` copy by the engine's new name, and by the old one** (`entity-sdk-files`). The
  original a copy was made beside is now read through `merge::keep_both_name`, so `notes.keep-both-{hex8}.txt` is a
  copy of `notes.txt` again; a copy made before, `notes.txt.keep-both-{hex8}`, still is. `person_files::
  keep_both_original` now returns `Option<String>` (it returned `Option<&str>`, borrowed from the name, which the
  new form no longer contains).
- **A folder pull no longer suspends the folder's versioning, and a `stale_local_head_retry` is pulled again**
  (`entity-sdk-files`; REVISION R5a). The engine now versions no write under a prefix it is applying, so
  `person_files::pull_folder` runs the pull with versioning on. A folder an older suspension left unversioned is
  turned back on before the pull (`PullVersioning::resume_if_left_off`, new). A pull that answers
  `stale_local_head_retry` (this folder's head moved during the apply) is pulled again, up to `PULL_ATTEMPTS` (3)
  times in all; if it still answers that, it is `PullOutcome::Refused` with that code. Before this, it was reported
  as `Merged`.
- **A member carries the other member's settlement of a conflict both recorded** (`entity-sdk-files`; kept-version
  §3f.1, §3f.2). After a pull that leaves this peer at the other member's head (`fast_forward` or `already_in_sync`), if
  that member's own share of the folder, read after the pull, says it has no conflict open, each conflict here whose path
  still binds the merge's bound side is resolved to that side and committed. A settlement that keeps the bound side
  rebinds nothing, so no version carries it, and before this the other member's record stayed open and its share held
  every pull. A share that cannot be read resolves nothing. Sound only with §3f.2's first sentence (a member that follows
  a conflicted merge records it), so it lands with that.
- **A folder's rule record carries the keep-both order, so the later edit keeps a file's name** (`entity-sdk-files`;
  FILES Amendment 17, FOLLOWING Amendment 5, kept-version §3r.1). `MergeRule::to_record` now writes
  `keep_both_order: "modified_at"` and `keep_both_order_beside: ".folder/declared/"`, so of two kept versions the one
  whose declaration is later keeps the path. A new folder's record has different bytes from before. A folder whose
  record is this package's own earlier shape is given the order by `person_files::ensure_rule_record` after its next
  pull; a record of any other shape is left alone. No host passes the order per call.
- **A kept feed holds a long post's body, and reads it back with the origin gone** (`entity-sdk-feed`,
  `entity-sdk-exchange`). A post over EMBED §3's inline ceiling is a blob and its chunks; a pass kept the entry and
  dropped them, so a held long post read as its title. The blob and chunks a leg served are now kept by hash before the
  entry, and `current::read_held` reassembles them. `TreeSource::blob` is replaced by `TreeSource::blob_closure`, which
  answers the blob and its chunks rather than their bytes (the reader reassembles them through `read::reassemble`);
  `read::Obtained` gained `body`, which breaks a caller that builds one with a struct literal. `origin::
  fetch_closure_over` is new. The live and mirror legs still serve no closure, so their long posts read as before.
- **`system/revision` merges on one merge base, and never across a history it does not hold** (REVISION DRAFT 2 R-3
  and Amendment 1). The base of a three-way merge, and `find-ancestor`'s answer, is now the common ancestor that is not
  an ancestor of another common ancestor, the smallest such hash as unsigned bytes where there are several, so two
  peers merging one pair of versions choose one base. A merge or `find-ancestor` whose walk meets a version whose
  parents are not held, before that base is known, answers `409 shallow_history` with member `version` (it merged on
  no base, and every path both sides held conflicted). That includes a version both sides hold whose missing parents
  could hide another common ancestor below it. `fetch` with no `depth` answers the whole history (it answered
  50 versions). `entity_revision::dag::merge_base` and `MergeBase` are new; `find_common_ancestor` returns the same base,
  and `None` for a shallow walk as for unrelated histories.
- **`system/revision` merges into a prefix with no head, and the default three-way merges by field**
  (`EXTENSION-REVISION` 3.17 §4.4.4, §5.1, §5.2). A `merge` or `pull` into a prefix with no head is the first-ever sync:
  a fast-forward from the empty trie, which binds the version's paths and leaves every other live path alone. An entity
  both sides changed, of one type on all three sides, is merged key by key against the merge base's: a key one side
  changed takes that side's value, and a key one side removed is left out (a key bound to `null` is not a removed one).
  Two different changes to one key, a type that differs between the sides, data that is not a map with text keys, or
  data that is not in canonical form still give a conflict entity, and a dry run stores no merged entity. This applies on every road to the `three-way` strategy (the default, a per-type or per-path
  config, a per-call `strategy`, `pull`, `cherry-pick`, `revert`), so a merge that answered `merged_with_conflicts`
  can now answer `merged`. A dry-run fast-forward answers `fast_forward` (it answered `would_merge`).
  `entity_revision::merge::merge_snapshots` and `merge_snapshots_with_rule` document the new behaviour; their
  signatures are unchanged.
- **`system/tree:put` answers the hash now bound at the path.** A successful `put` answers `200` with a `system/hash`
  entity whose data is that hash as a byte string: the written entity's content hash, or the zero hash after a removal.
  That is the value a following conditional `put` names in `expected_hash`. It used to answer a
  `system/tree/put-result` record (`{content_hash}`, or `{removed: true}`) that no specification defines; read the
  result as `TYPE_HASH` (core `-M` M4).
- **`system/type:validate` checks each member against its declared type.** Primitives are checked by CBOR major type;
  records (fields included through `extends`), arrays, maps and unions are descended. A failure inside a member is
  reported under the top-level member's name, never a dotted path. Before, only a member's presence was checked, so a
  string where a record is declared answered `valid: true` (core `-M` M3). Descent is bounded and fails closed: a
  nested type that does not resolve, an `extends` cycle, or nesting deeper than 64 levels is a violation.
- **A response to a request addressed to another peer is accepted only under that peer's key.** When a request's
  `audience` is not the session's peer, the caller accepts a response only if it verifies under a carried
  `system/peer` whose derived `peer_id` is that `audience`; the session peer's own answer to such a request is
  discarded and counted, and no longer ends the wait (core `-M` M2). `entity_protocol::verify_response_for_audience`
  is the check.
- **A response this peer sends to a second author, or under `deliver_to`, carries this peer's `system/peer`** in
  `included`, so the author can verify it without having met this peer (core `-M` M2). Every other response is byte for
  byte unchanged.
- **New refusal codes on the request path** (core `-L`):
  - a `params` whose `content_hash` is under a hash format this peer does not run is refused `400
    unsupported_content_hash_format` at member types, after every other member is type-checked (was `400
    invalid_request`);
  - an `author`, or a single-signature capability `granter`, whose `key_type` this peer cannot verify (for example
    `ml-dsa-65`) is refused `400 unsupported_key_type` (was `400 verification_failed`, a code no specification
    defines). In a multi-granter, such a signer is not counted.
- **A capability chain link whose `granter` or `grantee` does not decode is refused where the chain verifier looks it
  up**, so an address elsewhere in the chain under an unrun format answers `400 unsupported_content_hash_format` first
  (was `403 capability_denied`). An unrepresentable time in a link is refused in the structural pass, after the chain is
  collected (`-K` CHAIN-PASS-3, `-C` row 60).
- **`system/continuation:resume` honours `resume-request.bounds`** (for example `{budget: 1}` bounds the resumed
  evaluation), with `chain_depth` rooted at 0. A `bounds` that is not a `system/bounds` is refused `400
  invalid_params`, and the continuation stays suspended (`EXTENSION-CONTINUATION` §2.6, §3.7).
- **Published types:** `system/handler` declares `expression` (core `-J`, folded at 0.8.4.13), and
  `system/deletion-marker` and `system/continuation/abandon-request` are published with `fields: {}` as their homes
  write it, so their content hashes change (`-C` row 57).

- **A dispatch can be made open-only, and then it opens no connection** (`SDK-OPERATIONS` draft §4.1.4; the code
  `503 no_open_connection` is §12.6's, an SDK code that a peer never answers with on the wire). Set
  `ExecuteOptions::open_connection_only` where a dispatch starts (`Peer::execute_with_options`, the SDK's
  `PeerContext::execute`), or on a sub-request a handler makes. The dispatch and every sub-dispatch it
  causes on this peer are carried by a session already open with the target, in either direction,
  including a session the target opened to this peer. With no session open they fail `503
  no_open_connection`: nothing is dialed, no traversal or relay fallback is tried, and no peer status is
  written. A send that fails over a session believed open marks the peer `suspect` and answers the
  transport's code, as without the mark (see below); nothing is resent. A sub-request inherits the mark whatever options it is
  given, and the mark is never sent: a peer serving a marked request opens its own connections as usual.
  It is honoured on each road that could connect: a handler's remote sub-dispatch, the delivery of a
  marked dispatch's own `deliver_to` result, a relay's forward to its next hop (refused `503`, never
  stored for later), and `system/network`'s `maintain-peer`, `reconnect` and close notice. A handler
  reads the mark as `HandlerContext::open_connection_only`. New: `entity_handler::CODE_NO_OPEN_CONNECTION`,
  `entity_handler::no_open_connection_result`, `RemoteState::open_session`, a provided
  `PeerLink::open_session`, `ForwardCtx::open_connection_only`.
- **An open-only dispatch with no session open is `503 no_open_connection` before this peer's own outbound check**
  (the open-only draft's Amendment 2; the kept-version draft's §3r.2). A handler's sub-dispatch under the option, to a
  peer with no session open, was refused by this peer's own `403 capability_denied` first when its grant did not
  reach that peer, and a `pull` reported that as the remote's `502 remote_refused`. It now answers `503
  no_open_connection`: nothing was attempted. A send over an open session is checked as before.
- **Behaviour: code that arrives as data runs with no authority.** An expression `compute/lookup/tree` reads is
  evaluated with no capability, no dispatch, no content-store allowance and no sealed set, in an empty scope, and admits
  only what the evaluation itself created; a cell holding a literal still reads as its value. A closure runs with the
  applying frame's authority only if this evaluation built it from code that has authority (keyed by its content
  hash), in `compute/apply` and in `map`, `filter`, `fold` and `group-by`; any other closure runs with none. A `store`
  or a closure body reached that way answers `not_found`, a bare tree read `permission_denied`. Recursion by
  self-application is unaffected. A `store` whose `path` does not resolve answers `not_found` (it was
  `invalid_expression`).
- **Behaviour: an installation runs the expression it audited.** A re-evaluation runs `root_expression`; a root path
  rebound to another hash writes `compute/error{root_expression_changed}` at the result path and freezes the
  subgraph. The root path is a dependency of its own subgraph, so the rebinding triggers the freeze. Re-installing runs
  the new expression.
- **Behaviour: an entity-native handler runs the expression `register` recorded.** `register` stores the hash bound at
  `expression_path` as the handler's `expression`; a dispatch whose binding has another hash, or where none was
  recorded, is `403 permission_denied` and nothing is evaluated. An unbound `expression_path` is `501
  unsupported_operation` (it was `404 handler_expression_missing`). Changing a handler's body is a `register`. The
  field is stored and not yet published in the `system/handler` type.
- **Behaviour: a delegation caveat binds delegation from its carrier, and never the carrier.** A link whose own
  `delegation_caveats` hold an unknown key, a mistyped value or a non-map is admitted for its grants; every link
  delegated from it is `403 capability_denied`.
- **Behaviour: the chain step runs its passes in one order.** After the leaf's grantee tests and the collection: the
  structural pass over every link (type, the multi-granter rules, a scope pattern that can match nothing: `403
  capability_denied`), then the address format of every link (`400 unsupported_content_hash_format`), then the root's
  trust, then link by link from the leaf. A link whose granter does not resolve is `403 capability_denied`; `401
  unresolvable_grantee` is the leaf's only. Some inputs with faults in two passes change code.
- **Behaviour: a negative or out-of-range `created_at`, `not_before` or `expires_at` on a presented token is `403
  capability_denied`** (it was `400`). A bignum is refused at the frame, `400 non_canonical_ecf`, as before.
- **Behaviour: a mint whose `peers` value does not decode as a peer-id is `400 invalid_request`** (it was `400
  unsupported_key_type`, which stays for a value that decodes in a form the protocol does not admit).
- **Behaviour: a send that fails over an established session answers `503 connection_broken`, or `503
  recv_timeout` when its deadline fired**, whether or not the dispatch was marked `open_connection_only`. An unmarked
  one surfaced an internal error; a marked one answered `no_open_connection`. New:
  `entity_handler::send_failed_result`, `CODE_CONNECTION_BROKEN`, `CODE_RECV_TIMEOUT`.
- **Behaviour: whose authority an act runs under is read from the dispatch, never from its author.** A request authored
  by this peer's own identity that presents a capability is bounded by that capability; a handler's in-process
  sub-dispatch with no principal is bounded by the handler's own grant. This moves `system/signature:keep` (an
  in-process `keep` was unbounded), `system/continuation:install` and `resume` (`deliver_to` is bounded, and `resume`
  now honours it), `system/capability:configure` and `system/handler:register` at an in-process principal's request
  (minted under that principal's capability; `register` refused it, `configure` recorded nothing), `request` and
  `system/role`'s assign, define and re-derive (attenuated from the act's authority, not from the capability an
  earlier hop presented), `system/identity:configure` on a handler's own behalf (minted under its grant; it was
  refused), and the tree's admission of a handler's own-behalf read. New: `entity_handler::ActAuthority`,
  `HandlerContext::act_authority`, `HandlerContext::attenuation_floor`.
- **Behaviour: a session proof whose `role` is absent, mistyped or not spelled exactly is `401
  authentication_failed`** (it was `400 invalid_request`).
- **Behaviour: a frame cut by the counterpart's `CLOSE` on an established session ends it with no byte sent**; a frame
  cut by the transport is still answered `400 invalid_request`.
- **Behaviour: a revocation marker is `{token, reason?, revoked_at}`.** Markers written by `system/role`, by
  `system/identity`'s cascade, by the peer and by the SDK carried `revoked_by` and could carry `expires_at`, so one
  revocation had two encodings; they now match what `system/capability:revoke` writes.
- **Behaviour: a withdrawal's naming is incomplete over an entity at an authority home whose `data` is not
  a map, whatever its type.** Such an entity was read as resting on no root when its type declares no
  `minted_under`; it is now listed as unjudged in `IssuedRoots::Incomplete`, and every root the naming
  could judge is still named.

- **Behaviour: a handshake mint revokes nothing.** A token minted at `authenticate` or `connect:renew`, at
  either end of a connection, leaves every earlier token of that identity live; neither is revoked nor its
  issuance record dropped because another was minted. Earlier releases revoked the token a fresh mint
  replaced, which reached past its own connection: a `renew` on one connection ended the token another was
  using, with what had been registered or configured under it. An identity can now hold several tokens,
  each ending at its `ttl_ms`, its revocation, or the drop of its record. **A complete withdrawal is the
  policy write, then `revoke` of every root issued to the identity**, which `Peer::issued_roots_for` (and
  `entity_handler::issued_roots_for_async`) names: from the issuance records, and from the chain the
  authority this peer stores rests on (the handler grants, policy entries and identity `peer_config`
  read by their `minted_under`), whether or not that root's record is still held and whatever the state
  of the chain's other links. An entity elsewhere that carries a `minted_under` field is not read. It
  names every unrevoked root, expired or not, and reads no clock: a root skipped as expired would be
  honored again after the clock stepped back. The tokens `authenticate` and `renew` delivered and those
  `request` minted are named alike. It returns `entity_handler::IssuedRoots`: `Complete`, or
  `Incomplete` with every root it could judge and each record or stored entry it could not (one that
  does not decode, whose chain does not resolve, or whose bound entity is not held). A withdrawal
  revokes every root named either way, and is not complete while such an entry is stored. Only a
  listing that cannot be read is an error. `minted_under: null` is absent, not an entry that cannot be
  judged.
- **Security: every link of a capability chain must be a `system/capability/token`.** A chain link of
  any other type is refused at the chain step with `403 capability_denied`, before any signature, on a
  request's chain, on stored authority and on a chain verified directly. A holder's signature over an
  entity of another type whose fields read as a token (a signed document, a message) verified as that
  holder's delegation: a one-link chain verified directly was accepted, and a stored handler grant whose
  persisted chain held such a link was dispatched. A presented capability of another type, and such a
  link inside a request's chain, were refused `400 verification_failed`; both now answer `403
  capability_denied`, after the leaf's grantee tests.
- **Security / behaviour: a policy entry that does not decode is dead, never absent and never live.**
  What is bound at `system/capability/policy/{key}` and does not decode as a policy entry (another type,
  data that is not a CBOR map, `grants` missing or malformed, or `ttl_ms`, `expires_at` or `minted_under`
  present with the wrong type) now matches and grants nothing at the handshake, `renew` and `request`
  alike: it suppresses `default`, and its `ttl_ms`, where that field still reads, sets the lifetime.
  The handshake read an entry whose `minted_under` was not a hash as live, its grants applied; both
  readers read the other cases as no entry, so `default`, which may grant more, applied. A
  `minted_under: null` is absent: `request` read it as dead. **A policy path bound to an entity this peer
  does not hold is dead too**: both readers read it as no entry, so losing an entry's bytes fell back to
  `default`. A `ttl_ms` that does not decode is absent, so a dead entry's token then carries no
  `expires_at`. New: `entity_capability::read_stored_policy_entry`, `PolicyEntryReading`,
  `StoredPolicyEntry`.
- **Security / behaviour: a capability token whose `minted_under` is not a hash does not decode.**
  `CapabilityToken::from_entity` read a `minted_under` that was present, not `null` and not bytes as
  absent. A stored handler grant carrying one was therefore dispatched as resting on nothing, and the
  withdrawal naming passed over it rather than failing. Both decoders of a chain link now refuse it,
  and `null` stays absent. A stored grant carrying one is refused at dispatch with `403
  permission_denied`, and the naming fails, naming its path. A presented capability, or a link in its
  chain, carrying one answers `403 capability_denied`: a text or integer value used to verify, and
  bytes that are not a hash were refused `400 verification_failed`.
- **Security / behaviour: a revoked compute installation stops.** A reactive re-evaluation now
  verifies its installation token before it runs, from what install kept: every link's signature,
  validity and revocation marker, and the issuance record of its root. A failure writes
  `installation_grant_invalid` at the result path and freezes the subgraph, which writes nothing more.
  It checked the token's expiry only, so a subgraph installed under a token that was later revoked, or
  whose root's record was dropped, kept reading and writing under it on every change of its
  dependencies. New: `entity_protocol::stored_authority_verifies`, the one check of a stored capability
  whose identities are read from the store (subscription's re-arm and delivery use it too).
- **Security / behaviour: a handler a `register` installs on another handler's own behalf is bounded
  by that handler's grant.** A handler that sub-dispatches `system/handler:register` with no caller
  now mints the new handler's grant within its own grant and under it (`minted_under` names it), so
  the new handler ends with the registering handler's authority. Such a `register` was refused `403
  capability_denied` whatever it asked for; one asking beyond the registering handler's grant is now
  `403 scope_exceeds_authority`. A `register` that serves an in-process principal without naming its
  capability is refused `403 capability_denied` rather than minting a grant that rests on nothing.
  **API:** `HandlerContext` gains the public field `dispatching_grant` (the grant the sub-dispatch's
  check ran against, with its hash) and the builder method of that name, so a struct expression
  building a `HandlerContext` must set it. New: `connection::make_execute_fn_under`, which
  `make_execute_fn` calls with no hash.
- **Security / behaviour: the creator check reads every link's type.** `check_creator_authority`
  (continuation `install`, subscription `subscribe`, compute's install audit) treats a chain holding an
  entity of another type as no chain: the writer is not found, the operation answers `403
  embedded_cap_unauthorized`, and nothing is persisted. It found the writer at such an entity and
  persisted a chain no verifier accepts. The type test is exact everywhere: a type that extends
  `system/capability/token` is not one.
- **Behaviour: a reactive compute re-evaluation's budget comes from the grant entry that authorized
  the install.** It used the first entry of the installation grant that carried a `system/compute`
  constraint, even one scoped to another peer or another handler. Such an entry, placed first with a
  looser budget, outran the installer's budget for this peer. The entry is now the one an `install`
  request at the root expression path matches. With none, the peer defaults apply.
- **Security / behaviour: a path check matches a grant's `peers` against this peer.**
  `check_path_permission`, `check_caller_path` and every listing filter built on them now require the
  grant that admits a path to include this peer in its `peers` scope (absent means this peer), in the same
  grant as its other dimensions. A capability holding one grant scoped to another peer beside a grant that
  passes dispatch had that grant's paths listed, read through `extract` and written through `merge` here,
  while a `get` naming the path was refused. The HTTP live surface's listing-descent applies the same match.
- **API:** new `entity_capability::grant_admits_local_peer`, `Peer::issued_roots_for`,
  `entity_handler::issued_roots_for_async`, `entity_handler::IssuedRoots`,
  `entity_handler::require_single_listing_path` and `InboundReentryEndpoint::with_channel`.
  `entity_protocol::PersistedChain::RootUnrecorded` is removed; an exhaustive `match` must drop it.
- **Behaviour: a stored authority no longer reads its root's issuance record.** A policy entry, a
  handler grant or an identity `peer_config` recorded under a capability (`minted_under`) ended when
  that capability's root record was dropped. It now ends when the capability is revoked, expires, or is
  no longer held. Dropping a record ends the token itself, as before.
- **Behaviour:** a grant whose `peers` holds a value that is neither `*` nor a peer-id now admits no
  path in a handler's path checks or listing filters, as at dispatch. A listing could show a child,
  with its content hash, that only such a grant covered.
- **Wire: `system/type:validate` names its type `type_name`**, optional (it was `type_path`); absent, the
  entity's own `type` is used, and with both absent the answer is `400 invalid_request`. A sender still
  writing `type_path` is validated against the entity's own type.
- **Behaviour:** `system/capability:request` and `:delegate` refuse a mint whose interval would be empty
  (`ttl_ms: 0`, or a parent or caller capability already past its end) with `403 capability_expired`,
  storing nothing. They minted an already-expired token.
- **Behaviour:** an operation that requires a resource answers a single target ending in `/` with
  `400 malformed_resource` (a trailing `/` names a listing). `tree:get` and `local-files:list`, which ask
  for listings, are unchanged.
- **Behaviour:** the live tree no longer hides a path bound to a `system/deletion-marker` from listings;
  the marker is an ordinary binding. Live deletion is `put` with a null entity.
- **Behaviour:** a request whose author, or a chain link whose granter, uses a key type this peer cannot
  verify is `400 unsupported_key_type` (it was `401 authentication_failed` and `403 capability_denied`).
- **Security, behaviour:** `system/continuation:resume` dispatches the resumed request under the capability the
  resumer presented (or, for a handler resuming on its own behalf, that handler's grant), as `EXTENSION-CONTINUATION`
  §3.7 requires. It ran under the continuation handler's own grant, which covers the whole store, so holding `resume`
  on a suspended path was enough to run its target. A resume whose authority does not cover the target is refused
  `403 capability_denied`, and one with no authority at all is refused before the suspended continuation is consumed.
  The peer's own resume is unchanged.
- **API (`entity-sdk-dispatch`):** a `DispatchFuture` ends in `DispatchError`, not `String`: `Peer` (the SDK's
  failure, keeping its §12 `status` and structured `code`), `Worker`, `Decode`, and `Unreachable`, which
  `remote_execute` now returns when its establish ladder gives up. `RemoteReadError::Unreachable`'s `detail` is a
  `DispatchError`, and `RemoteReadError::is_unreachable` and `is_no_open_link` answer from the variant. Every message
  reads as it did (`Display` is unchanged), and `From<DispatchError> for String` keeps a `?` into a `String` error
  compiling. A caller that matched on the error as a `String`, or built `Unreachable` from one, changes.
- **API (`entity-sdk-exchange`, `entity-sdk-feed`, `entity-sdk-chat`):** a `TreeSource` fails with `SourceError`, not
  `String`: `Remote(RemoteReadError)` for a live peer's read, kept typed, and `Other(String)` for every other source.
  `SourceError::is_no_open_link` and `is_unreachable` answer from the variant; `FeedReadError::NoIndex`'s `detail` is a
  `SourceError`, and the chat and feed legs classify by it. `remote_read::is_no_open_link`, which matched a sentence, is
  removed. Every message reads as it did. A `TreeSource` implementation changes its two signatures (`From<String>` and
  `From<&str>` let its `Err(…)` take `.into()`, and `?` converts).
- **API (`entity-sdk-files`):** a byte walk fails with `HoldError`, not `String`: `Unreachable` (the establish ladder
  gave up), `NotFound` (the holder answered `404`), `Missing` (it answered and left the blob out), `Refused` (`403`),
  `NoOpenLink` (an open-only walk asked nobody) and `Failed`. `file_offer::hold_into`, `hold_from` and `pull_file`,
  and `folder_sync::hold`, return it, and `SyncReport::missing` carries it. `HoldError::is_unreachable`,
  `is_not_served`, `is_refused` and `is_no_open_link` answer from the variant, and the folder sync's byte pass branches
  on them. `file_offer::is_not_served(&str)` and `is_refused(&str)`,
  which matched a sentence, are removed. Every message reads as it did, and `From<HoldError> for String` keeps a `?`
  into a `String` error compiling.
- **API (`entity-sdk-files`, `-duties`, `-chat`, `-exchange`): a kept folder is kept by the shared duty, and
  `KeptSync` is removed.** `entity_sdk_files::kept::FolderKind`'s pass is the folder's sync from one member
  (`folder_sync::sync_member_once`: the pull, then the byte pass) under `KeptCurrent`, with its triggers, spacing and
  connection events; `Duties` holds no folder duty of its own. `FolderKind` is built with `new()` (or
  `without_doorbell()`) and holds its bells, so a caller naming the unit struct changes. Removed with
  `KeptSync`: `folder_sync::FIRST_SYNC_MS`. The doorbell is every kind's: `entity_sdk_chat::doorbell` is now
  `entity_sdk_exchange::doorbell::Doorbells`, which takes the pattern it watches per pass.
  `folder_sync::within` is `entity_sdk_dispatch::dispatch_handle::within`, re-exported at its old path. **A behavior
  change:** a folder's pass dials by the walker's rule (only the timer is open-only), where `KeptSync` also kept a
  doorbell's run and a connection event's open-only. `KeptCurrent` (`entity_sdk::keep`) watches
  `/{me}/system/subscription/` (`keep::subscribers_prefix`): a peer subscribing to ours is a `ConnectionEvent` pass
  over every kept peer whose link is open, for every kind (`KeptSync` had it for folders). entity-browser-rust's lane
  and the released seam (`B-358`; arch `-10-o` ask 4).
- **A person's folder carries its merge rule as a `.merge-rule` record, and a folder `pull` passes no rule**
  (REVISION DRAFT 2 R-4, built at R3; FILES F-13). `entity_sdk_files::person_files::create_folder` binds
  `files/{id}/.merge-rule`, a `system/revision/merge-rule` (`MergeRule::to_record`: `.folder` and `.merge-rule` keep
  both field by field, then `*` is the folder's rule; `keep_both_fields: ["content"]`), so every merge base holds it;
  `pull_folder` builds `build_pull_params`, so the base's record decides. A folder from before this gets its record
  after a pull that merged or found nothing to bring (`ensure_rule_record`, from the folder record's old `merge`, else
  the default). A conflict at the folder's own records (`.folder`, `.merge-rule`), which only a merge with no rule
  record in its base can raise (two unrelated histories of one folder), is resolved to what the merge left at the path
  (`folder_sync::settle_records`) and is not reported as the person's. `.merge-rule` at a folder's top is refused as a
  file name and skipped by `is_folder_reserved`;
  `rule_keeps_both` reads the record through `entity_revision::merge::BaseRule`. **Breaking for a caller:**
  `person_files::agreed_rule` and `folder_sync::agreed_rule` are removed, `pull_folder` takes no rule, `Folder` has
  no `merge` field (a record's `merge` is kept as an unknown field and read only by `legacy_merge`), and
  `MergeRule::effective`/`keeps_both` are removed. entity-browser-rust's lane (`B-362` R3; core-rust `CR-10u-1`).
- **A folder pull's failure is classified by `revision:pull`'s codes, and the pull sends no depth and no `since`**
  (KEPT H-14 and §3p.2, REVISION H-15; R4). `PullOutcome::Refused` carries a `person_files::Refusal`: the sentence,
  `pull`'s status and `code`, and for `remote_refused` the remote's own. `folder_sync::Failure::of` reads only those:
  `service_unavailable` and the transport codes are *unreachable*, `remote_refused` with the remote's 401/403 is
  *refused*, everything else is *failed* (a `403` of the pull's own is this peer's, never *they refused*).
  `folder_sync::record` writes nothing for a pass that asked nobody (`503 no_open_connection`,
  `SyncReport::asked_nobody`). `pull_folder` drops `PULL_HISTORY_DEPTH` and its own head as `since`: `pull` starts
  from its pointer and deepens. **Breaking for a caller:** `PullOutcome::Refused(String)` is `Refused(Refusal)`, and
  `entity_sdk_dispatch::remote_read::is_unreachable(&str)` is removed (its last caller read the sentence).
  entity-browser-rust's lane (`B-362` R4; core-rust `CR-11a-2`).
- **A person's file is written as a file-bundle entry, and nothing writes `app/files/file` any more** (FILES
  Amendment 14, A14-1/A14-2/A14-3/A14-6). `entity_sdk_files::person_files::place_bytes`/`place_stream` bind
  `app/file-bundle/file` `{content, ? executable: true}`, keeping the bound entry's flag on a content edit, and
  write the writer's `media_type`/`modified_at` as an `app/files/declaration` at
  `.folder/declared/{entry_hex}/{declaration_hex}`, once per entry (a re-save, or the same bytes at a second name,
  adds none); an empty directory is `app/file-bundle/directory`. The same bytes saved apart at two times are one
  entity and no conflict, under either merge rule. `copy_peer_folder` carries the flag, links and the writer's time;
  `read_peer_level` reads a bundle file's declaration and sizes it from its blob's manifest
  (`file_offer::declared_size`, no chunk). **Breaking for a caller:** `FileRecord::to_entity` (the legacy
  encoder) and the files handler's own `BundleFile`, `bundle_link_target` and `bundle_directory` are removed; the
  handler re-exports `entity_local_files`' codec (`BundleEntry`, `DeclarationData` as `Declaration`, the key
  functions), byte-identical to what it replaced. entity-browser-rust's lane (`B-328` step 3; `CR-10s-1`).

### Added

- **A peer names itself** (`entity-sdk-feed` `profile`): its alias for itself, core's `system/peer/alias`
  `{name, peer_id}` with `peer_id` the peer, at `/{peer}/system/peer/self/alias` (core's post-0.8.5 `-A`
  draft, DRAFT 1 §1). `name_self` writes or renames it; `read_profile` reads it from that peer in one attempt
  with no establish ladder; `self_name(alias, of)` is what a view may show of it, bounded and without control
  characters, and nothing when its `peer_id` is not `of`. `FeedCollection::new` and `from_entity` are no
  longer test-only. Binds and resolves nothing.
  Additive. entity-browser-rust's lane (`B-441`).
- **A published repository version is listed from its trie alone** (`entity_sdk_repos::bundle::version_bindings_in`,
  `entry_in`): each path and the hash of its entry, the trie's nodes read a level at a time and each level together, and
  one entry read when its file is shown. A reader listing a version of 1,571 files from a static origin made ~1,700
  requests, one after another, before its first folder; listed this way it makes 133. `version_files_in`, which checks
  every entry and computes the bundle's name, is unchanged. Additive. entity-browser-rust's lane (`B-450`).
- **Every peer a peer admits may read its name** (`entity-sdk-files` `share::policy::standing_grants`): the share
  reconcile adds one grant, `system/tree` `get` on `/{owner}/system/peer/self/alias` and nothing else, to every policy
  entry it writes, so it survives every pass and the last share withdrawn from a peer leaves that grant, never an
  empty entry. A host with no other writer of `default` opts in to having it kept as well
  (`ShareSync::owning_default`, `Duties::owning_default`); one that writes its own
  `default` adds the grant there. `entity_sdk_convention::peer::self_alias_path` is the path both crates name.
  Additive. entity-browser-rust's lane (`B-441`).
- **A builder's builds, planned for a static publication** (`entity-sdk-builds-handler` `publish::plan`):
  for each repository `{H}` named, every kept run and its inputs index, the `build-provenance` records about
  each output with their signatures, and by hash each run's log and each **final** output's closure: what
  `published` reads back. An output another kept run of the same repository takes as an input (a `deps` step
  feeding `app`) is carried as its digest only, named in both runs' records; `Group::digest_only` counts them.
  A build's own record (`started/`, which names who asked) is not carried. A run whose output is not held
  refuses the plan. Writes and signs nothing. Additive.
- **A builder's builds, read from its publication** (`entity-sdk-builds-handler` `published`): the runs
  it kept under each repository's `{H}`, the `build-provenance` records about an output, an output's
  files and their bytes, from a static origin's signed root and content route, with no peer answering.
  Every body is checked against the hash that named it, a run against the hash it is kept under, an
  output's files against its name, recomputed. A walk is bounded and says when it stopped short.
  `pointed` reads what a link under `app/builds/` names (a kept run, or `provenance/{P}/…`), and
  `runs_that_made` finds the runs that made P. `Road` and `run_bytes_over` read a run's bytes live or
  published. Beside it: `OriginFeedSource::enumerate`, `Published::{get, enumerate, content, blob}` and
  `entity_sdk_repos::bundle::bundle_files_in` (a bundle read by its name). Additive; no signature changed.

- **`entity peer start --files-event-drop-modified N`**: a test fault for conformance suites. The reverse write loses
  the first N tree changes that modify a file under a root, each reported as a lost change, so a suite can check that
  a lost change is found from state and never rolled back. Off (`0`) by default; the same flag as the Go peer's.
  `ReverseWriteSink::lose_modified` is the same fault in process, and `Peer::reverse_write_sink` reaches it.
- **`entity peer start --serve-cap-scope INCLUDE[,INCLUDE...][:EXCLUDE[,EXCLUDE...]]`** (`EXTENSION-NETWORK` §6.5.6
  Amendment 5): the HTTP poll routes serve what a capability granting `get` on those resource patterns covers, judged
  by the same permission check the live surface uses, so an excluded path answers `404`, as a path not held does. A
  bare pattern is this peer's. It needs `--http-poll-addr` or `--http-poll-mount-on-live`, is exclusive with
  `--serve-namespace` and `--serve-closure-root`, and refuses an empty include set. The same flag as the Go peer's.
- **The peer network** (`entity-sdk-peer-network`, and the shell's `network` verb). Any connected peer says what it
  serves: its handler roster, read over the link under the default connection grant, with nothing else shared.
  `classify` turns a roster into *native access* (it serves a `host/` handler) or *a browser peer*, and what it
  offers: its disk, a terminal, builds, a meeting point, keeping a shared folder. `network` lists every connected
  peer that way, native ones first; `network <peer>` lists everything one serves.
- **Windows builds.** Every native crate now compiles for Windows, checked by a new `make windows` lane
  (clippy for `x86_64-pc-windows-gnu`; it compiles, and runs nothing). `host/process` starts programs with pipes
  there, and ending one ends its process tree; a `spawn` asking for a terminal is refused `403 os_refused`, since
  the host has no pseudo-terminal. `host/workload`'s bundles read no mode bit on Windows and make no links, each
  reported *not presented*. `host/filesystem` refuses, `409 conflict`, a tree name a Windows disk would hold as
  another entry or as a device (a trailing dot or space, `\`, `:`, `CON`, `NUL`, `COM1`…). Nothing changes on unix.
  No test has yet run on a Windows host.
- **`entity_capability::unissuable`: core §3.6's readability rungs at a mint, in their order** (`Unissuable`: an
  unreadable entry, a `peers` value that is not a peer-id, one in a form §1.5 does not admit). `system/capability`'s
  mints and ROLE's `define` both call it, so `define` judges a proposed grant readable before RL2 measures it, as the
  core's mint does (ROLE Amendment 3 §10.3).

- **The lobby room: a named `open` conversation every host joins, kept current along admissions** (`entity-sdk-chat`,
  `lobby`; `APP-CONVENTION-CHAT` DRAFT 3 §6a). Its id is computed from its name (`named_genesis`, `lobby_room_id`: a
  genesis of exactly `{policy: "open", title}`), so every peer agrees on it with nobody to ask. `join` is a self-add
  in the joiner's own namespace, bound into its roster too; `grant` shares `/*/app/chat/{id}/*` with the peers given;
  `catch_up` reads a holder's roster, then each member's messages at that holder, and stores each checked entry at
  its author's path, create-only, so a peer in the middle forwards because it reads. `FollowKind`
  (`named-room-follow`) is one of `entity_sdk_duties::standard_kinds`, so a host keeps the room current from each
  holder it follows, and a holder that is away delays nobody. `join_granting_and_following` is the three as one op,
  which a host's default and the `chat lobby [peer…]` shell verb both call. Every entry is
  signed by its author (DRAFT 4 §6a.3 step 3): `join` signs the self-add, `records::compose_signed` a message, each at
  the author's own pointer. `catch_up` fetches that signature from the holder, holds no entry it does not attribute to
  its author, and keeps the signature beside its copy, so a peer in the middle can omit an entry and never write one
  in another member's name. A share over a `/*/` prefix grants `get` over `/*/system/signature/*` to match
  (`entity-sdk-files`), and `chat send` signs where the shell holds the peer. `Signer` moved from `entity-sdk-repos`
  to `entity_sdk_records::signer` (re-exported), beside `detached`, the signature it binds: it takes the entity,
  re-hashes its bytes and refuses a `system/` type (S-11), and is a row of `signing_oracle`'s inventory.

- **`entity-sdk-process`: a terminal has one screen, and the bridge keeps it** (the `host/process` draft, Amendment 11).
  When a `resize` changes a terminal's size, the bridge's reader applies it between two reads and appends
  `{channel: "resize", cols, rows}` to the output log, so the bytes before it were written at the old size and those
  after at the new one; a `resize` to the size in effect appends nothing, and the record keeps the size the process
  started at. An emulator with no display, fed each page of the log as it is bound, answers the program's questions to
  its terminal (`CSI c`, `CSI > c`, `CSI 5 n`, `CSI 6 n`) once, as the program's input, whoever is attached. A
  `host/process/screen` entity at `host/process-output/{prefix}{id}/screen` holds the screen as VT bytes that rebuild it
  in a fresh terminal (the alternate screen and the normal one beneath it, the cursor, the pen, the scroll region,
  modes, mouse modes, bracketed paste, charsets, tab stops, the title and up to `screen_scrollback_lines` lines above),
  with the position in the log it is the state after; it is bound before the log drops the page it names and when the
  log ends. The bytes are 7-bit control functions from one named set (Amendments 12 and 13: CR, LF, SI, SO; SCS, HTS,
  DECSC, DECKPAM; CUP, DECSTBM, SGR, SM/RM 4 and 20, TBC, REP and DECSET/DECRST of modes 1, 6, 7, 25, 1049, 2004 and the
  mouse modes; OSC 2) and nothing else, so tab stops are set without CHA, the alternate screen is entered without ED,
  and new-line mode is written as `SM 20`; a character or sequence a read cut ends them, and the log's next bytes
  complete it. A cell an erase, a scroll or a buffer switch filled shows its
  background alone, as the terminals that read a screen fill it, where the emulator keeps the whole pen: a second
  emulator fed the same functions with a background-only pen tells a filled cell from a printed blank. Both are checked
  by rebuilding the screen in a second terminal and by reading every control function back against the set, with
  `named_set::first_outside`, which knows only the set and which a reader of another bridge's screen may use too. A reader attaches with `client::read_screen` and
  `records::decode_output_page_items` (`Item`, `Screen`); the append log binds a page and its head separately
  (`bind_page`, `bind_head`, each answering a typed `BindError`) for a writer that binds something between them. The emulator is asciinema's `avt`, with the
  state it does not keep read beside it by `vte`.

- **A closed group conversation can be held, found, joined and used from the shell** (`entity-sdk-chat`, `room`;
  `APP-CONVENTION-CHAT` §2, §6 `closed`). `room::hold` holds a room on a member's peer: the genesis at
  `/{member}/app/chat/{conversation_id}/genesis/{conversation_id}`, a share of it naming every other member, and the
  conversation's default for each of them (our messages shared, theirs kept). `rooms_shared_with` finds the rooms a
  person shared with us by listing their share records, as a shared folder is found, and verifies each genesis (it
  hashes to its id, is `closed`, names the reader and the holder); `join` is the two together. `keep::apply_default_to`
  applies a conversation's default to several members under one claim: called once per member, `apply_default`
  stopped at the first. `Conversation::titled` sets a room's title. `chat rooms | group | shared | join | send` is the
  shell verb over the same ops. CHAT §2 does not say where a genesis lives or how a member finds it; this is one answer,
  asked of the convention's authors.

- **`entity peer start --repo-dir <REPO_ID>=<DIR>`: a repository kept in step with a host directory at every
  start.** Created from the directory when this peer holds no repository by that id, a new version when its files
  changed, nothing when they did not (`entity_sdk_repos::dir::sync_dir`). Each version is the host's own commit, so
  `--serve-repos` serves its files. Repeatable; a value that names no directory refuses the start.

- **Per-file (`--features perfile`): a `commit` brings the live tree's `.conflicts/` records to its head's.** A
  record the new version does not bind is unbound, one it binds with other bytes is replaced, each as the caller's
  write. A caller who may not `put` one of those paths is refused `403 capability_denied` before anything is
  written. Auto-version leaves them as they are.

- **`entity-sdk-notices`: a person's notifications as records in their tree, and the ops every face uses on them**
  (browser-rust's toolset model §6b, `B-392`). A record lives at `/{peer}/app/entity-browser/notices/{kind}/{key}`
  (type `app/entity-browser/notice`); `ops::raise` is the one call a producer makes, and raising the same address
  again is the same record, counted and new again. `ops::{mark_seen, dismiss, delete, set_mark}` are bound
  read-modify-writes (`entity_sdk_port::write`), `async fn(&DispatchHandle, …)`, so a page, B and a test run the
  same body. Pure parts (`records`): the merge, a producer's *new since its mark* (the first look is quiet), the
  history's bound. New package; nothing existing changed.

- **Every shell verb is one record in a command registry** (`entity-shell`, `registry`; `GUIDE-SHELL-FRAMING` §5.2,
  *every verb declares its parameter schema*). `SHELL_COMMANDS` gives each verb and each sub-op its name, aliases,
  tier, one-line summary, parameters (path, peer, hash, choice, flag…), effect class (`Navigate`, `Act`, `Destroy` —
  consent, never authority) and what it needs to be available (a handler, a host capability, a screen). `Registry`
  is the crate's commands plus a host's: `register` takes Tier A only and refuses a name or alias already taken
  (§4.3, *never rename*); `complete` offers verbs then sub-ops; `help` is derived from it. `help <verb> [<sub-op>]`
  shows one command. Bare `open` shows each window's one-line description where the host supplies one, through
  `AppActionSink::window_description` (default `None`, so an existing sink is unchanged). Gates hold the registry,
  `dispatcher::VERBS`, the dispatcher's `match` and every verb's sub-op `match` equal. Deriving `help` fixed three
  drifts in the hand-kept list: `inspect` had no row, `workload log` and `workload cat` were missing, and `query`
  advertised a `[limit]` its parser ignores. Dispatch is unchanged: the `match` still routes.

- **A `host/workload` run's log can be read while the run runs** (the `host/workload` draft, §3.6). The supervisor
  writes an append log at the run's path plus `/log` from before its inputs are laid out, follows the console as it
  grows, and ends it with the run's state once the run record is kept; the whole console is still the run's `log` at
  the end. A live log that cannot be written stops with a warning; the run goes on. `workload log <run> [<from>]`
  reads it from a page.
- **`entity shell` runs the shell's verbs as lines of text, with no window.** `ls`, `cat`, `put`, `query`, `exec`,
  `compute`, `process` and the rest run over a peer of the command's own, from `-c '<line>'` (repeatable) or one line
  per line of stdin, and exit 1 when any line failed, with the reason on stderr. The peer is in memory, under a fresh
  key or `--identity <name>`'s, so a running peer's grants can name it; `connect tcp://…` or `ws://…` reaches a
  running peer, and `process` drives a terminal there across separate invocations. These are the same verbs, over the
  same code, that the Godot and browser shells run.

- **The `entity` peer can serve `host/process` and `host/workload`, each only when its operator says so.**
  `entity peer start --host-process` installs the process bridge (off by default: it starts programs as the account the
  peer runs as). `--workload-runner <repository>@sha256:<digest>` installs `host/workload` on rootless podman, probes
  the runner with a no-op job before admitting any `apply`, and prints that job's description hash, which needs no
  inputs and can be applied under another name. A peer started with neither flag is built and served exactly as
  before.
  - `--host-process-grant <PEER_ID>=<PROGRAM>[,<PROGRAM>…][:terminal]` grants one peer the five operations over every
    process on the peer, for the programs named by absolute path or `*` for any, and optionally a terminal. Repeated
    for one peer, each flag is one grant entry, in order.
  - `--workload-grant <PEER_ID>` grants one peer `apply` and `stop` of a `container-stack` job.

  Both are §6.9a seed entries, so the grant reaches the caller in the connection grant the peer signs at the handshake.
  The seed-policy file cannot express them, because `allowances` has no agreed JSON form. Like any seed entry, they
  are written only where none is stored, so on a `sqlite` peer a changed grant does not replace a stored one. A grant
  flag without its bridge's flag refuses to start the peer.
- **`entity-sdk-process`'s wire builds for `wasm32`, with a caller's half**, so a browser peer can drive a native
  peer's process (a terminal pane over `spawn`, `input`, `resize`, `signal`) from the same code as the bridge. The
  bridge and the handler stay native. Added for the caller: `Answer` (what `run` and `spawn` answer), `InputAnswer`,
  `decode_output_item`, `decode_output_page`, the operation names at the crate root (`handler::OP_*` still resolves)
  and the signal names (`SIGNAL_INTERRUPT` …). The crate joins `make clippy-wasm`.
- **`entity_sdk_process::caller`: a process's caller as two state machines, so a pane and a command line drive the
  same logic.** `InputQueue` numbers input in the caller's own sequence and sends up to a window without waiting for
  answers (§5.3, 15.4); a request with no answer is sent again under the same `seq`, and a caller that gave up recovers
  its count with the 15.4 no-op. `OutputFollower` shows a page that arrives inside its notification and asks for a read
  on anything else (a bare ring, a gap, a head past what is held); a page at or below what is held is dropped, so a page
  is never shown twice. No I/O and no clock; builds for `wasm32`.
- **`entity_sdk_process::client`: a process's caller over dispatch, so every client runs one code.** Start a terminal
  (`spawn_terminal`, cut for interactive use, `INTERACTIVE_CUT`), `send_input`, `resize`, `signal`/`hang_up`,
  `read_record`, `read_output`, and `next_output`, the step every client repeats to follow the output with an
  `OutputFollower`; each answers the host's refusal in its own words. Over `entity_sdk_dispatch::DispatchHandle`, so a
  native peer and a page call the same functions; it holds no state and starts no task. Moved out of browser-rust's
  terminal pane, where a command line could not reach it.
- **`process`: the `host/process` shell verb, so a terminal is reachable by a line of text** (`GUIDE-SHELL-FRAMING`
  §4.2, Tier E). `process spawn <prefix/> <program> [args…]`, `input <path> [-n] <text…>`, `resize`, `signal`
  (`interrupt`, `terminate`, `hangup`, `kill`), and the reads `show` and `output`. Every sub-op names the process by
  path, so the host is the path's peer and `cd`, relative paths and `@alias` work as for any verb. The verb calls
  `entity_sdk_process::client` directly, over the `DispatchHandle` that `entity-shell`'s new
  `PeerSession::dispatch_handle` supplies (`entity-shell-port`'s `ShellBinding` supplies it from the host's port), so
  Godot, a page and a command line over a `DirectPeer` run one code. The client gains what a one-shot caller needs:
  `spawn_terminal_at` (a start under a named prefix, with arguments, per process Am. 7 §18.2), `send_input_once`
  (learns its `seq` as 15.4 says), `host_of`, `output_log`, `fresh_key` and `IDLE_HANGUP_MS`.
- **A terminal's output page closes when the output goes quiet, not at the time cut** (append log Am. 2 §10.1: the
  cut's limits are upper bounds). `Log::close_now` (`entity-sdk-append-log`) closes the page being filled; the
  process bridge calls it once a terminal's output has been quiet for `BridgeConfig::terminal_quiet_ms` (2 ms by
  default; `None` keeps close-at-the-cut), so a keystroke's echo is bound when its burst ends. Pipes and `run` are
  unchanged.
- **`HostPeer::subscribe_remote_payload` (`entity-sdk-port`)**: a remote subscribe with `include_payload`, the changed
  entity handed to a `PayloadRing` with its path. The default is `None` (the caller keeps `subscribe_remote`), so no
  implementor changes; `DirectPeer` and `WithBytes` implement it. Measured on a terminal's echo from a native caller over
  WebSocket: ≈ 50 ms less per keystroke than a ring followed by reads.
- **`PeerContext::from_peer`** (`kernel-access`): an SDK context over a kernel `Peer` its host built itself, finished
  exactly as `PeerContextBuilder::build` finishes one. Refused for an Ed448 peer.

- **`entity-sdk-process`: `host/process`, a host's processes reached by grant — first build, `run`** (the
  `host/process` draft DRAFT 1 + Amendments 1–5). A grant is read as the core reads it: dispatch admits the request on
  the first grant entry that passes, and the bridge applies that entry's `allowances` and adds no rule of its own. The
  entry names the programs it starts in `allowances.programs`, each the exact string or `*` for any; an entry naming
  none starts none, so `{*, /*/*, *}` with no `allowances` starts nothing, and a program only a later entry names is
  refused. `run` and `spawn` name `host/process/` as their resource. **The peer's own act starts nothing**: it holds no
  grant entry. `program` runs directly with `args` as its argument vector, never through a shell,
  in its own process group, with a cleared environment holding only the request's variables plus `PATH`, `HOME`,
  `USER` and `LANG`, in `cwd` or else the host account's home directory, never the peer's working directory. The
  record's `author` is the request's author, never the connection that carried it; it authorizes nothing. The process record
  at `host/process/{id}` (128 random bits) is written before the start and ended from what the OS reports; a program
  the OS refuses to start is `403 os_refused`, never a capability denial. Both pipes are drained concurrently as bytes,
  into an append log at `host/process/{id}/output`. `timeout_ms` is required and bounded by the peer; at the timeout the
  process group is terminated, then killed, and the record says `ended_by: "timeout"`. A repeated `idempotency_key`
  starts nothing and answers the record it caused; different parameters under it are `400 invalid_params`. Native
  hosts only.
  A `run`'s output log keeps at most the peer's `run_retain_bytes` (64 MiB by default), dropping its oldest
  pages, and a `max_output_bytes` above the peer's bound (1 MiB by default) is `400 invalid_params` before any record.
- **`entity-sdk-process`: `spawn`, `input`, `resize` and `signal` — a long-lived process, with pipes or a terminal.**
  `spawn` answers at once with the record `running` and its output log, and supervises the process to its end. With
  `terminal: {cols, rows, term}` (all three required) the program runs on a pseudo-terminal in a session of its own,
  given `TERM`; its output is one `terminal` channel. A terminal needs `allowances.terminal: true` in the grant entry
  that authorized the request, beside the program. `input` carries bytes, or the end of standard input for pipes (never for a
  terminal); each caller numbers its own input from 0, a repeated `seq` is accepted and not applied again, and one
  ahead of the caller's next is held for a bounded time, then refused `409 input_gap`. `input`, `resize` and `signal`
  reach a process for whoever's grant covers its path, whoever started it: a grant over `host/process/*` reaches every
  process, and a grant naming one process's path shares that one. `signal` (`interrupt`, `terminate`, `hangup`, `kill`) reaches the process group; one
  that ends the process is recorded `ended_by: "caller"`. A spawn with `idle_hangup_ms` that has neither input nor a
  live subscription on its output for that long is hung up (`ended_by: "hangup"`). Output is retained with
  `drop-oldest`; `pause` is refused on a spawn. A bridge that starts over records it does not hold marks them
  `lost` and asserts nothing else; an orderly `shutdown` ends every process it holds (`ended_by: "bridge"`). `input`
  to a process that has ended answers its state.
- **`entity-sdk-append-log`: the append log, one writer for every instance** (the append-log draft DRAFT 1). Pages
  written once and numbered densely from 0, closed at a byte or time cut declared on the head, a `retain` bound that
  drops the oldest pages or pauses the writer, and an end that binds the last page and then one `ended` head carrying
  the instance's end record. A reader recovers a missed page by its number and never reads silence as an end. It is
  pure (the caller drives its clock), so `host/process`'s output and `host/workload`'s live log share it.
- **The person's files stored before CONTENT v3.9 are placed again** (`entity-sdk-files`; browser-rust `B-373` half 2).
  `person_files::rechunk_pre_v3_9` re-points each current file of this peer's own folders whose blob has no `sizes` at
  the blob the same bytes make today, through `place_bytes`: delivered before the record, the flag and the declaration
  carried over, and a synced folder sends it as any edit. Two members that convert the same file bind the same entry
  and record no conflict. Idempotent; a file whose bytes are not held is reported, not an error. Past versions, posts,
  sites and other peers' copies keep their old blob. `file_offer::own_blob_is_pre_v3_9` answers which shape one of our
  own blobs is.
- **`entity-sdk-workload`: `host/workload`, a job run under a supervisor, with its run and build records** (the
  `host/workload` draft DRAFT 1 + Amendments 1–8, the runner draft's Amendments 1–11, `EXTENSION-PACKAGE` §2, A3-3 and
  A6).
  A job is applied by description hash and admitted before any run record is written, in this order: the payload kind
  the authorizing grant entry names in `allowances.payload_kinds` (`*` admits every kind, and none named admits none); the runner this host offers for the
  stack's environment, by identity; the idempotency key; the runner's ceilings; and every input bound, held and
  readable by the caller. The run record is written before the attempt. The ended run is kept at
  `app/builds/runs/{run_hex}`, and a build step mints one signed `build-provenance` attestation per output at
  `app/builds/provenance/{attested_hex}/{attestation_hex}`. Outputs are file-bundle names, derivation 1, in the floor
  format, held by name, and inputs are presented by the runner draft's 12.1 table. The first runner is rootless
  podman for a `container-stack` on an image named by OCI manifest digest. It is offered only after a no-op run on it
  passed, and only where podman is rootless with its cgroup controllers delegated. The host's half runs on native
  hosts only. **`client`, the caller's half, builds on every target**, a page included: `apply_job` (`202` a new run,
  `200` a repeated key), `stop`, `runs`, `read_run`, `records_about` an output and `runs_from` an input, each answering
  an `OpError`. A prefix with nothing under it reads as empty, and a refusal stays a refusal.
  Under a `{kind}-stack` format (`container-stack`) the stack is the request (the runner draft's Amendment 11,
  `host/workload` Amendment 8): `apply`'s `build` names no `request`, the record's `request.hash` is the run's
  `container_stack`, and its `target` is `""`. A stack format with a `request`, one naming a kind other than the
  payload's, a `target` other than `""` under it, and any other format with no `request` are each refused `400
  invalid_params` before any run (`BuildStep::request` is an `Option`). Under any other format the request is a bound
  one-file input, and where the format states no spelling of `target`, the caller's is required. Every kept run is
  also bound at `app/builds/inputs/{input_hex}/{run_hex}` for each input it was handed, failed runs included, and a
  record carries the run's `isolation` and `instance` (`EXTENSION-PACKAGE` A6-2, A6-3). No runner offered is `503 no_runner_offered`; a limit or reserve above a ceiling is `503 insufficient_capacity`. A
  stack is closed: a member the runner does not implement is refused `400 unsupported_mode`, naming it, before any
  run. `processes` is a ceiling the podman runner always states (`--pids-limit`); a payload that reached it and then
  exited non-zero ended at the limit (`limit: "processes"`), counted from the container's `pids.events` while it runs.
  `make test-workload-podman-native` runs the rows that start real containers. Not in it yet: the `service`
  lifecycle, `deliver_to`, restart policies, devices, slots, reach and secrets, each refused rather than ignored.
- **`entity-sdk-repos`: committing a directory, and reading any peer's repository live** (`APP-CONVENTION-REPOS`
  §2.2, §3.2, §4.1, §7; CONTENT §4.1; browser-rust `B-374`). `bundle::bind_bundle` binds a file bundle under a
  repository's prefix exactly: each entry at its path, and every other path unbound, so the next commit records it as
  deleted. `bundle::version_files` reads a version this peer holds as the bundle it holds and computes its bundle name
  with the deletion markers removed. `dir::create_from_dir` and `dir::commit_dir` (native) lift a directory on the host
  that holds the peer, bind it and commit, signed by the peer itself. `read` gives a publisher's catalog, a
  repository's head on its default branch and its log, each commit attributed or not, through `read::Records`:
  `live::Live` reads them from the publisher over the link (`system/tree` `get`, the read a feed makes), and
  `read::Tree` adapts any `TreeSource`. `live::fetch_version` reads a version from its author with `revision/fetch`
  (from the version, `frontier`) and `fetch-entities`, and recomputes its bundle name; `live::file_bytes` reads a file's
  bytes through the file. `serve` is a handler at `app/repos` answering `get-request` on a repository file's own path,
  and `serve::read_grants` names what a reader needs. The committed version's bundle name is the lift's, at the author
  and at a reader; the same files after a deletion are one bundle name and two versions (C14); a reader not granted is
  refused, never told there is nothing. **Breaking for a caller of `create`, `commit`, `mint_commit` or
  `mint_listing`**: each takes a `commit::Signer` (an `IdentityKeypair` or a `PeerContext`) where it took an
  `IdentityKeypair`, and `RepoActError` gains `Bundle` and `Lift`.
- **`entity-sdk-site`: an `entity://` link takes its peer from the one parser** (core-rust `-15-i` R-15i-1; core
  §1.4, §5.2). `location::classify_link` reads the peer with `EntityUri::extract_peer_strict`, so `entity:///sites/x`
  (no peer) and `entity://{p}//sites/x` (no URI) are external links, where they read as `sites`'s and `p`'s.
- **`entity-sdk-repos`: a repository's bytes at any version, and only bytes the host admitted** (`APP-CONVENTION-REPOS`
  Am. 9, 13f.1–13f.3, C29, C30; arch `-15-o`, browser-rust `B-374`). `app/repos` answers `get-version-request`
  `{version, blob_hash, hashes}` with the record at the path in that version, `version` reached from a branch of the
  prefix. Both operations serve a blob only when the host admitted it for that repository: a marker at
  `serve::admitted_path`, written by `dir`'s lift before it binds and, once per peer, for every file already in a
  listed repository's history (`serve::admit_history`). `read_grants` adds `get-version-request`.
  `entity-sdk-content-handler` gains `GET_VERSION_REQUEST`, `get_version_request_params` and
  `client::closure_through_at`. **Breaking for a caller of `live::file_bytes`, `source::file_bytes` or
  `source::file_diff`**: each takes the version a side is read at (`source::Side`); a live read asks
  `get-version-request` and, if refused, the head's record.
- **`entity-sdk-repos`: a commit that changes nothing writes no record, and a plain directory keeps its empty
  directories** (`APP-CONVENTION-REPOS` Am. 7 §13d.1, C25; go `R-15j-1`, `R-15j-2`). `create::commit` answers an
  unchanged tree with `Committed { unchanged: true, commit: None }` and writes no record, log entry or anything else;
  a version's record key is never rebound. `dir::stage` stages every directory of a directory that is not a git
  checkout, an empty one included, so go and rust name one bundle for it. **Breaking for a caller that builds
  `Committed`**: it gains `unchanged`. `repo commit` says *nothing changed*.
- **`entity-sdk-repos::source`: one source for a publisher's repositories, live or published** (browser-rust
  `B-374`). `Source::{Live, Published}` is a `read::Records`; `source::version`, `source::file_bytes` and
  `source::file_diff` (a `FileDiff`: a unified diff, a binary side's size, or too different) read over either, so a
  window and a verb browse a static publication as they browse a live peer. `Published::new(origin, author, bin)`
  verifies the publication against the author's key. `diff::unified` renders a file's line diff; `live::Live` gains
  `dispatch()` and `author()`.
- **`entity-sdk-repos::publish`: what a static publication of a repository holds, and reading one back**
  (`APP-CONVENTION-REPOS` §13.1, §13a.2; browser-rust `B-374`). `publish::plan(dispatch, ids)` answers, for the
  repositories named and no other, the entities a publication binds by key (a catalog listing only those, each repo
  record, its default branch's ref, its log, every version's commit and listing records with their signatures) and the
  bodies it serves by hash (every version reached by `parents`, each one's trie nodes and entries, each file's blob and
  chunks). It writes and signs nothing. `bundle::Content` is where a version is read by hash: a `DispatchHandle`, or
  `publish::Origin` over a published origin's content route, each body checked against its hash;
  `bundle::version_files_in` and `bundle::version_entry` read through either. `diff::between` names the paths whose
  entry differs between two versions, and `diff::lines` is a bounded line diff of one file (`MAX_EDITS`).
  `dir::stage` copies what is versioned of a directory (a git checkout as its git sees it, else every file but
  `dir::SKIPPED`), naming each listed name that is not UTF-8 in `Staged::refused`, and `dir::repo_id_for` is the id a
  directory's name makes: moved from browser-rust's B so every host versions a directory alike.
- **`entity-sdk-repos::dir::sync_dir`: keep a repository in step with a directory** (browser-rust `B-374`): created
  from the directory when absent, a new version when its files are not the head version's, and nothing when they are,
  judged by bundle name against the head version recomputed, never by what is bound under the prefix. What a host that
  versions a directory on every start calls, so a restart adds no version.
- **`entity-sdk-process::caller::ReadPacing`: when a caller reads a process's output without a ring** (browser-rust
  `B-375`). After an `input` is answered the caller reads at 15, 30, 60, 120, 250 and 500 ms, starting over while a read
  finds output, and stops when the doorbell delivers. A silent subscription then costs one read per keystroke, not the
  caller's slow safety read. No clock and no I/O; the host arms the timer.
- **`entity-shell`: the `repo` verb** (`list [peer]`, `log [peer/]<id>`, `ls [peer/]<id> [version]`, `create`,
  `commit`) calls the same `entity-sdk-repos` ops a window calls, reading any peer's repositories live. `create` and
  `commit` read a directory on the host that holds the peer, and refuse on any other handle. It has rows in
  `every_shell_verb_runs_headless`.
- **`entity-shell`: the `workload` verb, builds and jobs on a host by a line of text** (`host/workload` §4.1, §3.6;
  `EXTENSION-PACKAGE` §2, A4, A6-2). `runner <peer>`, `runs <peer|instance>`, `show <run>`, `from <peer> <input>`,
  `records <peer> <output>`, `apply <instance> <description> …` and `stop <instance>` call the same
  `entity_sdk_workload::client` ops a Builds window calls; the path names the host, so `cd` and `@alias` work. The
  client gains `offered` (the runner a host offers, or none) and `instances` (every name it keeps runs under).
  **`entity_sdk_workload::review`** reads a `build-provenance` record's settings and its convergence key, and groups
  records by key: two outputs under one key read as not deterministic under it, or an input went unnamed (A4-2), every
  record is kept whatever its settings (A4-1), and an absent `isolation` or `instance` reads as not stated (A6-3). It
  judges nothing. It has a row in `every_shell_verb_runs_headless`.
- **`workload apply --stack <path>` supplies what it applies** (`host/workload` Amendment 9 §17.1). The verb reads the
  stack bound at the path (any peer's, resolved like the instance's path), describes it as a `container-stack`, and
  carries both in the apply's `included`, so a host that holds neither admits it. A description named by hex supplies
  nothing, which only the host's own apply can use. The same two steps are `entity_sdk_workload::client::supply_stack`
  (read and describe) and `describe_stack` (describe a stack the caller already holds), for a window.
- **A repository version builds from its own build file** (`host/workload` Amendment 10 §18.1: an apply admits by
  what it supplies). `entity_sdk_workload::manifest::stack_from_toml` reads a build file a person writes, TOML with the
  stack entity's own members, into the stack, checked as the stack entity is, so a member no runner implements is
  refused by name. `entity_sdk_repos::build::start` reads `.entity/build.toml` at a version through the file's path,
  describes the stack, and applies a build of the version's bundle on the repository's peer, supplying both; the
  version is the stack's one `in` mount, and the instance is the repository's id. `repo build [peer/]<id> [version]`
  runs it from a line of text.
- **`entity_sdk_workload::client::host_runs`: every run a host keeps, newest first**, each with its instance and
  path, failed ones too. `workload runs <peer>` lists through it.
- **A build's output and input read as what they are, not as hashes.** `entity_sdk_workload::client::held_files`
  reads the files of a bundle a host holds (a run's output, or an input it was handed) through the held prefix, as
  FILE-BUNDLE §2.3 says a held bundle is read: every entry decoded, the bundle name recomputed from what was read, and
  a prefix whose entries name another bundle refused. `entity_sdk_repos::build::version_of` reads a build's input back
  as the repository version it was, from the newest versions on the log, and `build::built_from` answers it from a
  run's own instance and input (a version, none of the newest, or not a repository's build). `held_entry_path` and `held_tree_prefix` move
  to `entity-sdk-file-bundle`; `entity-sdk-workload::bundle` re-exports them. `workload files <peer> <bundle>` and
  `repo version-of [peer/]<id> <bundle> [--look N]` run them from a line of text.
- **A build file names further inputs** (`entity_sdk_workload::manifest::build_file_from_toml`): an
  `[inputs.<mount>]` table binds an `in` mount to a version of another repository on the same peer (`repository`,
  and `version`, or the default branch's head when the build starts). The table is not part of the stack, so a stack's
  hash is the same with or without it. `entity_sdk_repos::build::start` hands each bound input by its bundle name beside
  the version's, refusing a binding it cannot resolve before anything is sent, and `built_from` reads a whole run back,
  each input as the repository version it was. `repo build` prints each further input.
- **A build's log and output files are read through its run** (`entity-sdk-builds-handler`, new): `app/builds`
  answers `get-request` (CONTENT §4.2–§4.4) on the path of a run its host kept (`app/builds/runs/{run_hex}`), and
  serves a blob only when that run names it, as its log or as a file in one of its outputs, read by hash from the
  output's name. An input the run was handed is held exactly as an output is and is not served, nor is anything else
  the host holds. `run_bytes` is the reader's half; `read_grant` is the entry a host gives whoever reads its builds.
  `entity_sdk_workload::client::kept_run_path`. `workload log <run>` and `workload cat <run> <output> [<path>]` run
  them from a line of text.
- **`app/builds` `build`: one request starts a build of a repository's version on its host, and the host walks it**
  (`entity-sdk-builds-handler`; the build-file draft's Amendments 1 and 2, browser-rust `B-381`). Before it answers,
  the host reads the build file and resolves every input, then checks the caller's own capability: it may read every
  repository the build binds, and its `host/workload` `apply` entries admit each step's payload kind and, for a step
  given the network, its reach. A refusal names the step, and the input where one is unreadable, and writes nothing.
  Otherwise the record is written at `app/builds/started/{id}`, the answer is `202` with it, and the host applies the
  steps in order. **Before each step the caller's capability is verified again** (signatures, validity, revocation at
  every link, through `stored_capability_verifies`) and the step re-judged, so a revoke during a build stops the next
  step and the record ends `failed` there, naming the code. A repeated key answers its build; a build still walking
  when the host starts is ended `failed`, and building again reuses every step that succeeded. `build` and
  `read_started` are the caller's half; `build_grants` is what starting and following builds on a host takes.
- **A build step's image is fetched by the host before the step** (RUNNER §2: the host fetches every byte, and the
  runner pulls nothing; browser-rust's builds on a machine that had never built the image failed to start). A build
  file's step may name `[image]`, which is not part of its stack: `pull`, a repository the image is pulled from by the
  stack's digest, and `containerfile`, a recipe in the version being built. `entity_sdk_workload::images::Images` is
  the host's half, and `podman::PodmanImages` implements it: the image if it is held, else pulled, else built with the
  version's root as the context and tagged under `localhost/entity-build` by the recipe's content. An image built
  under another digest than the one written is the one the step runs on, and its run records it.
  `entity_sdk_builds_handler::install_with_images` hands the walk the fetch. Because fetching uses the network, the
  caller's entries must give a build the network, as they must for a step that asks for it. The driver still runs with `--pull=never`.
- **A host serves `host/workload` without being told a probe image** (R-11e-2 unchanged: nothing is offered before a
  no-op run passes). `PodmanDriver::on_host()` has no image of its own; `Supervisor::probe_on_first_apply` makes the
  first `apply` from a caller whose grant admits a `container-stack` run the driver's no-op on the image that apply
  names (`Driver::probe_stack_on`, default `None`) before it is admitted, and a failed probe refuses that apply with
  its reason. The no-op runs in a task of its own, outside the caller's dispatch: inside it, its `starting` record
  joined the dispatch's write scope and, on a store that defers its commit (SQLite), landed after its own `ended`. Which image a build runs on is its build file's to say. **Breaking:** `PodmanDriver::probe_reference`
  answers `Option<String>`.
- **`entity-sdk-repos` follows REPOS Amendment 5**: `commits`, `listings` and `catalog` are never a `repo_id`. A writer
  refuses one, and a reader reads one as no repository: no catalog row, and a record naming one is refused.
- **`entity-sdk-file-bundle`: a file bundle's name and checks, in a crate the page links** (FILE-BUNDLE §2.1, §2.2;
  browser-rust, answering core-rust's *the move is yours*). `name_of`, `check_well_formed`, `entry_entity`, `floor`,
  `redundant` and `empty_name`, moved out of `entity-sdk-workload::bundle`, which re-exports them and keeps lifting,
  holding and presenting. Pure and wasm32-clean, so the page, B and a CLI give one name for one directory (REPOS
  P1's checkpoint). No change in behaviour: `workload`'s `tests/bundle.rs` rows pin the names.
- **`entity-sdk-repos::create`: creating a repository and committing to it on the peer that holds it**
  (`APP-CONVENTION-REPOS` §13.3, C19; browser-rust). `create` commits what is bound under the prefix as the first
  version, creates the default branch from it and checks it out, then writes the commit record, the repository record,
  its catalog row and the first log page; `commit` adds a version, its record when there is a message, and a log
  entry. Through `DispatchHandle`, so B and the page's Direct arm run one verb. `entity_sdk::revision` gains
  `build_branch_params` and `build_checkout_branch_params` (a branch, where `build_checkout_params` takes a version).
- **`entity-sdk-repos`: a repository's records, the first writer of `APP-CONVENTION-REPOS`** (DRAFT 5 + Amendments
  3 and 4; browser-rust, `PLAN-2026-12-12-e` P1). The repository, commit, catalog, log and listing records and their
  keys; minting a commit or listing record with its detached signature, and reading one back as attributed,
  unattributed or refused (§3.3.1, C5, C6); a catalog's duplicated id broken for that id only (§3.4); keyed log pages
  (§5.1); and *different, not newer* for an offered head (§3.2.1, C4), answered by the DAG's own
  `check_relationship`. A prefix that would hold the records is refused (§2.1, C2). Creating a repository on a peer,
  bundle names and listings are not in it yet. `entity-sdk-records::attribution` is the detached-signature check the
  feed, the app convention and now this one share, moved out of `entity-sdk-feed::read`, which re-exports it.
- **`entity-sdk-content-handler`: CONTENT §4.2's `get-request`, served and read once** (browser-rust `B-364`). The
  serve half (`serve_admitted`: a blob the handler admitted at the request's resource, every hash asked checked
  against its chunk list, the answer within the frame budget; `not_served` for one it did not) and the reader's half
  (`client::closure_through`: the blob a record at a path names and every chunk, each served body re-hashed). Each
  convention handler keeps only §4.4 step 1. `entity-sdk-files-handler` stands on it, unchanged in behaviour.
- **`app/files` `get-version-request`: the bytes a record names in a past version of the folder** (browser-rust
  `B-371`, `APP-CONVENTION-FILES` Amendment 18). A side a merge displaced is bound at no member's path now, so
  `get-request` could not serve it and *compare* and *keep both* failed for the member whose side held the path. The
  version must be the folder's head or an ancestor of it; the entry at the path there must name the blob; the delivery
  ledger, keyed by `(folder, blob)` and never by path, admits it as before. Granted only beside F-12's versions grant
  (`Share::grants_for`, `version_grant`). `folder_sync::hold` falls back to it where `get-request` does not serve. The
  content handler's request codec carries the optional `version` (`request_params`, `decode_request`).
- **A member carries another's settlement only if it was made at the head they share** (`entity-sdk-files`;
  browser-rust `B-371`'s leg). A folder share says `settled_at`, the head at which its owner's conflicts went from
  open to settled. `carry_their_settlement` read a share with nothing open as settled; both members merge one pair
  into one head and read each other's share before either flag goes up, so each carried a settlement nobody made and
  the person was never asked. Now a share that names no settlement at our head is no answer.
- **`entity-sdk-feed-handler`: a long post's body is served on the post's own path** (`app/feed:get-request`,
  browser-rust `B-364`). A post over EMBED §3's inline ceiling names a blob; whoever may read the post may now read
  it, with no grant in `system/content`. Admission is the entry bound at the path naming the blob, under the owner's
  own feed prefix, where nobody else binds. `Share::feed` grants the handler on the feed prefix, and
  `PeerTreeSource::reading_bytes_through` reads through it; the feed's live pass does.
- **`entity_handler::armed`: a stored record arms only while this peer signed it at its path and still holds it armed**
  (the binding-admission draft §20.1). `arm_record_async` signs the statement `{path, record}` over a record entity
  whose hash it recomputes, keeps the signature, and binds `system/runtime/armed/{hex}`; `disarm_record_async` removes
  that binding where the record is consumed or replaced; `is_armed_async` requires both, and a read it could not make
  is `Err`. A record a tree `put` bound, one copied to another path, and one replayed after it was consumed arm
  nothing. `ArmSigner` carries the signing identity and never prints its key. Handlers move onto it site by site.
- **A peer that fast-forwards onto a merge of its own head records its own conflicts** (KEPT-VERSION §3f.2). The
  merge is classified under this peer's own configuration, and each conflicted path gets a conflict naming this peer's
  previous head as its local version, so the person whose edit lost is told. No binding moves and no version is
  minted.

- **FILES Amendment 14's vocabulary in `entity_local_files`** (every target, `make wasm`'s lane): `BundleEntry` (the
  three `app/file-bundle/*` entries, W2-strict decode: another key, a `null` and `executable: false` are refused),
  `DeclarationData`, `floor_hex` and `entry_floor_key` (A14-2's key, the floor hash as 66 hex digits), `folder_of`,
  `is_folder_reserved`, `declared_prefix`, `lowest_declaration`, and their type tags. Their type descriptors are
  registered with the handler's. One codec for every seat that binds or reads a person's files.
- **`entity_local_files::ModeProbe` and `LocalFilesHandler::with_mode_probe`:** which file systems keep modes, probed
  once per file system (git's `core.fileMode` probe), or fixed by a deployment that knows its mounts.
- **`entity_content::blob_hash_in_format`:** a blob's hash in a named content-hash format, every chunk reference in
  it too, storing nothing: the floor half of a name a non-floor peer derives to meet.
- **`entity_sdk::QueryExpression`:** a `system/query/expression` built in one place, for `find` and `count`. Setters
  for `type_filter`, `path_prefix`, `path_filter`, `ref_filter`, `limit`, `cursor` and `include_entities`; a member not
  set is absent, and a text member set to `""` is not set.
- **`HostPeer::header` (`entity-sdk-port`):** the type and size bound at a path without reading its body. The default
  goes through `read`; `DirectPeer` answers from the store's header, so a body kept on disk and not yet loaded still
  has one. Additive: a provided method.
- **`entity-shell-port`, a new crate: the shell's data half, implemented once.** `ShellBinding` is a whole
  `entity_shell::PeerBinding` over a host's session and the port of each peer it holds (`HostPeers::host_peer`): reads
  and listings through `HostPeer`, a cold body through `DispatchHandle::load_at`, `inspect dump` through
  `content_get`, `put` and `rm` awaited and reported through `DispatchHandle::put` and `remove_reporting`, `query`
  and `count` over `QueryExpression`, `exec` and `compute` through `DispatchHandle::execute`, `bootstrap` on a
  peer this process owns. A JSON body or `exec` params text is parsed once (`entity_shell_port::json`) into canonical
  ECF. The result formatting both shells copied is in `entity_shell_port::format`.
- **`entity_shell::PeerSession`:** the session half a host writes: its peers, labels and connections, and
  `attempts`, which hands the data half a per-dispatch `Attempts` built when the dispatch is. `exec` calls
  `Attempts::observe` after every attempt and `Attempts::retry` at most once, after a `403` or a failed dispatch, so
  a host's renew-and-redial policy runs without the shell re-implementing `exec`. Additive: `PeerBinding` is
  unchanged.
- `entity_sdk_duties::native::roster`: the roster `native::start` runs (the standard kinds, no extra), so a native
  host's gate asserts what runs rather than a copy (entity-browser-rust, its step-2 review).
- **`DispatchHandle` is the one transport switch for a write engine and an awaited read (`entity-sdk-dispatch`):**
  `put_over` and `remove_over` (a write bound to what was read, answering `Over::Bound` or `Over::Moved`), `load_at`
  and `bound_paths_under` (a cold body read with an await; every binding under a prefix), and the content forms
  (`content_put_kept`, `content_get`, `content_load`, `content_has`, `content_held`, `content_remove`,
  `answers_content_sync`), on both arms and through `OpenOnly`. Every one returns or is a future: a fire-and-forget
  write needs a spawner and stays with the host. `entity-sdk-files::closure` reads a blob's closure over it
  (`load_closure`, `closure_held`, `closure_held_awaited`, `ClosureLoad`). Additive; the first step of `-09-h`
  step 1 (entity-browser-rust `B-345`).
- **`entity-sdk-port::write`, the one write engine:** `rewrite_awaited`, `rewrite_over`, `change_from`,
  `change_over`, `remove_when`, `poll_or_spawn`, `Rewrite`, `Change` and `REWRITE_ATTEMPTS` (a write bound to what was
  read, re-read and re-derived on a conflict, at most three times), the detached writes `put_detached`,
  `remove_detached` and `content_remove_detached`, `spawn_tracked`, and `PortWrite` (`seed_write`, `rewrite`,
  `rewrite_act`, `rewrite_then`, `remove_if`, `content_by_hash` for every `HostPeer`). Over `DispatchHandle`, on the
  host's installed spawner; the `race` seam a host's rows drive it through is behind the new `test-rig` feature. With
  it, `DispatchHandle::put_without_mirror_wait`: the put a detached or an ordering write wants, answered once the
  store took it (the Worker arm's mirror wait matches its own hash, so a second write to the path times it out).
- **`entity_sdk::keep`, DX §6.6's keep loop in the SDK:** `KeptCurrent`, `KeptKind`,
  `KeepHost` and their companions keep a declared set of subjects current, one pass at a time, on start-up, a changed
  declaration, a kept peer's link opening and a self-spaced timer. The `entity-sdk-*` convention crates under
  `bindings/sdk-conventions/` build on it.
- **`KeptCurrent::raise` and `KeptKind::take_raised` (`entity_sdk::keep`):** one kept subject queued for a pass with a
  trigger of the caller's, by a consumer (`raise`) or by a kind's own doorbell (`take_raised`, a provided method that
  answers nothing, drained at every look). It runs in the next pass, which covers only what was raised and the peers
  whose link opened and leaves the timer's spacing alone, or in a full pass with the raised trigger where that may reach
  further; never beside a running pass, and once however often it was raised. A raised subject no longer kept is
  dropped. Additive; from entity-browser-rust's patch (`B-294`, its `DESIGN-2026-12-10-e` S1).
- **A kept conversation's doorbell (`entity_sdk_chat::doorbell`):** the conversation kind holds one remote
  subscription per kept member on the member's messages prefix, asked open-only inside the kind's own pass when the
  member's link is open, and a ring raises that one subject (`take_raised`), so a message arrives at ring latency on
  every host (B with no page included) rather than at the next timer pass. A ring writes nothing: every message still
  arrives by the pass and its verify. A bell belongs to one connection (the liveness record's `connected_at`) and is
  asked again over a new one; a pass that finds messages the bell did not announce drops it and asks again.
  `ConversationKind` is now built with `ConversationKind::new()`, and `Duties::raise` passes a surface's raise to the
  duty. entity-browser-rust's lane (`B-294`, its `DESIGN-2026-12-10-e` S2).
- **A kept peer's link that opened again on a new connection is a connection event (`entity_sdk::keep`):**
  `KeepHost::link_epoch` (provided: open or not, as before) names which connection is open; `HostPeer::link_epoch`
  (provided) answers it with the liveness record's `connected_at` (`entity_sdk_port::port::connected_at`) when the host
  calls the link open, and a host may answer it itself. `KeptCurrent`
  compares it across looks, so a link that closed and opened again between two of them runs a `ConnectionEvent` pass
  over that peer. A responder writes nothing when a link closes normally, so a kept peer's restart read `connected`
  before and after and ran no pass until the timer. `entity_sdk_chat::doorbell` keys its bell on the same function.
  Additive; landed by entity-browser-rust in the released seam (its 12-10 (f), core-rust `-10-h`).
- **A kept folder's connection event is a new connection, and its doorbell is asked again over it
  (`entity_sdk_files::folder_sync::KeptSync`):** the loop's look keys open member links on `HostPeer::link_epoch`, so a
  member whose link re-handshakes between two looks (a restart reads `connected` before and after) gets a
  connection-event run, and a doorbell held over the old connection is dropped and asked again. entity-browser-rust's
  lane (`B-356`).
- **A held remote subscription is opaque (`entity_sdk_port::port::Held`), and a partial pass that left work brings
  the keep loop's next timer pass to its floor (`entity_sdk::keep`):** `Subscribing` answers `Box<dyn Any>`, so a host
  that is not the SDK (the page's Worker arm, through its worker) can hold one; `DirectPeer` boxes the SDK's handle.
  `KeptCurrent` now lets a raised or connection-event pass that left work set the next timer pass at most
  `MIN_INTERVAL_MS` away (only full passes back it off). A kept conversation's doorbell refused over a link (the other
  member's share does not exist yet) is work left, so its conversation is looked at again within 30 s, not half an
  hour. **Breaking** for a `HostPeer` implementor outside this tree: `subscribe_remote` returns `Held`.
  entity-browser-rust (`B-294` S4).
- **Worker protocol v21: a remote subscribe crosses the worker boundary (`entity-wasm-worker-*`):**
  `Request::SubscribeRemote { sub_id, peer_id, remote, pattern, open_only }`, `Response::SubscribeRemote`, and
  `Event::RemoteChange { sub_id, path }`; the host holds the SDK's subscription per `sub_id` and `Unsubscribe` drops
  it; the proxy's `WorkerProxy::subscribe_remote` returns a `RemoteSubHandle` whose drop unsubscribes. A doorbell:
  nothing is mirrored. **Breaking** for a v20 proxy or host (the version handshake refuses the pair). entity-browser-rust
  (`B-294` S4).
- **The person's files read both generations of a file (`entity_sdk_files_handler`, `entity_sdk_files::person_files`;
  `APP-CONVENTION-FILES` Amendment 14):** a path in a person's folder may hold the legacy `app/files/file` record or a
  file-bundle entry (`app/file-bundle/file {content, ? executable: true}`, `link {target}`, `directory {}`), and every
  reader takes both: listings, the files handler's `get-request`, the delivery ledger's first admission. A bundle entry
  is checked against the file-bundle convention's W2 (no other key, no `null`, no `executable: false`); a link is
  listed with its target as bytes (`Record::Link`, `links` on every listing) and never followed; the writer's
  `media_type`/`modified_at` are read from the lowest `app/files/declaration` at
  `files/{id}/.folder/declared/{entry_hex}/`, keyed by the entry's floor-format hash (`floor_key`); and nothing at or
  below `files/{id}/.folder` is listed as a file (`is_folder_reserved`). Nothing writes the new generation yet.
  **Breaking** for a caller that builds `FileRecord` with a struct literal or reads its `size`: `size` is now
  `Option<u64>` (`None` = not known until the blob is held; a bundle entry carries none) and `executable: bool` is new.
  entity-browser-rust's lane (`B-328` step 1).
- **`HostPeer::read_for_write` and `WriteBase` (`entity-sdk-port`), and `StoreAccess::bound_hash`:** what a
  read-modify-write may build on, `Here`, `Absent` or `NotYet`, a required method with no default derived from
  `read`. A native peer answers `Absent` only when nothing is bound at the path: a binding whose body the store does
  not hold is `NotYet`, so nothing is written over a record that was never read. `bound_hash` is the hash bound at
  a path whether or not its body is held, which `hash_at`, `has` and `read` cannot tell apart from no binding.
- **API for the checks this round adds:** `entity_protocol::member_types::{member_types_verdict, MemberTypesRefusal}`
  (the member-types verdict with its code) and `judge_bounds`, `entity_protocol::verify_response_for_audience`,
  `entity_crypto::key_type_code_of_label` (every label in core §1.5's table), `entity_handler::Bounds::from_wire` (the
  one `system/bounds` decoder), and `entity_types::TypeDefBuilder::empty_fields`.
- **`PublishedRootClient` separates the proof from the walk, and takes a floor the caller holds.**
  `fetch_verified_root` verifies the publisher's signed root and applies no `seq` floor, returning a
  `VerifiedRoot` (its hash, data and `seq`); `resolve_in` walks a root already verified. `with_floor`
  seeds the floor `fetch_root` and `resolve` enforce, and `floor` reads it back, so a reader can keep
  the floor in its own durable state and judge an older root itself. `fetch_root` and `resolve` are
  unchanged.
- **SDK: `entity_sdk::exchange`, one entry point for keeping a copy current.** `ensure_current` walks an
  ordered set of sources for one subject and answers `current`, `updated` or `unavailable`. The report
  carries every source's attempt under nine outcomes that are never merged, the sources not asked and
  why, and whether the pass could look at all. One of them, `incomplete`, is a source that served a
  commitment (a signed root, a pointer) and does not serve what it names: it carries where the walk was
  cut, it is final for that source, and the walk goes on to the next. The walker never reads a witness. A per-kind `Model`
  verifies each answer and orders it as same, newer, older or diverged. An answer ordered older leaves the
  held copy and the walk continues. An absence the writer signed is a served answer whose value is
  nothing, and it removes the held copy only when ordered newer. Sources are visited live, then
  published, then republisher, whatever order the caller passes. A source's leg and its `Endpoint` (a
  peer reached by dispatch, or a URL) are independent, so any leg can be reached over any transport. A
  pass started by a timer asks every source in `DialMode::OpenOnly`, whatever its transport; a source
  whose transport cannot tell whether a link is open, such as an HTTP fetch, is not asked. A declared intent on any other trigger may dial, and the host's own limit is
  lifted for it (`Reach::arm`). A truncated answer carries the point the next pass resumes from.
  `OpenOnly` is honoured by each source until the kernel has a dispatch mode that refuses to dial.
- **Compute's content-store tier.** An evaluation whose authorizing grant entry carries
  `allowances.content_store_access: true` (that value only) resolves a hash from the content store; `install` admits a
  `compute/lookup/hash` with no path hint under such an entry, and still answers `400 no_authorization_path` without
  it.
- **SDK: `PeerContext::network()`** (feature `network`), typed `maintain_peer` and `release_peer` for
  `system/network`'s kept links.
- **`ContentFetcher::content_declared`**, a provided method: each fetch the `PublishedRootClient` walk makes is told
  the node that declared the hash (the signed root for the trie root, the node above for every other node and the
  leaf), so a fetcher that cannot serve one can report where the published tree was cut. It defaults to `content`.
- **`SubscribeOptions::open_connection_only` and `WireExecuteOptions.open_connection_only`** (worker protocol 20): a
  subscribe, and a dispatch made through the browser worker, can carry the open-only mark, so a subscription made on
  a timer opens no connection. A version-19 worker would drop the mark and dial, hence the protocol bump.
- **`HandlerContext::check_act_path`**: a path check whose authority is the one the act runs under (a caller's
  capability, the dispatching handler's grant for an act on its own behalf, none for the peer's own act).
- **Content v3.9 producers and readers:** `entity_content::{create_blob, create_blob_stream, CANONICAL_CHUNK_SIZE}`
  and `FastCdcChunker::canonical` (the one chunking every producer uses), `chunks_covering` (the chunks a byte range
  needs, from `sizes`), `blob_entity_chunk_sizes`, `chunk_payload_size`, and `content_response`.
- **`local/files:get-request`** (`DOMAIN-LOCAL-FILES` v1.6): serves the content the handler's own record holds at the
  request's path, and only that; a blob hash the path does not hold is `409 hash_mismatch`. `GetRequestData`,
  `TYPE_GET_REQUEST` and the `local/files/get-request` type.
- **`system/validate/record`** (core `-D` Amendment 5 §10.3), a conformance test handler, off by default as the
  others are: `record` answers `{bounds}` exactly as the request carried it, before this peer's ingress decrement, and
  `{}` when the request carried none. `entity_conformance::RecordHandler`.
- **`entity-sdk-dispatch`: `DispatchHandle` gains `put_waiting`, `put_if_absent`, `query`, `count`,
  `discover_handlers`, `discover_handler_bindings`, `children` (with `Child`), `connect_to`, `disconnect` and `renew`**,
  on both arms and `OpenOnly`; `put` is `put_waiting` with a 5 s mirror wait, as before. `connect_to` through an
  open-only handle answers `503 no_open_connection` having sent nothing.
- **API for core `-N`:** `entity_capability::{mint_caveats, MintCarry}` and
  `entity_handler::{mint_chain_of, mint_caveats_for, mint_caveat_refusal}`; `entity_peer::preauth::peer_source_key`;
  `entity_protocol::member_types::judge_deliver_to` is public.
- **Deprecated: `entity_compute::memo::MemoTable`.** It keys by expression and scope alone, which would serve one
  authority's result to another; the evaluator consults no memo.

### Fixed

- **A subscription's notification of a deletion no longer carries `hash`** (`EXTENSION-SUBSCRIPTION` §2.2: *"absent on
  delete"*; a removal carries `previous_hash` only). At the `hashes` disclosure it carried the removed entity's hash in
  `hash` as well, so a receiver following §6.3's mirror recipe read every removal as a `put` of that hash and refused
  it, and the removed files stayed at the mirror. A creation and an update still carry `hash`.
- **An entity-native handler's act on its caller's behalf is bounded by its serve bound** (core §6.1 and §6.3; `-C`
  rows 65 and 70): its `max_scope` when it declares one, its own grant when not, matched on the bound's entries and
  never tested as a capability. A `compute/apply` that supplies the caller's capability was bounded by the handler's
  own grant whatever `max_scope` said, both when the expression checked it and when the request was dispatched, so
  an act inside `max_scope` and outside the grant was refused and one inside the grant and outside a narrower
  `max_scope` was admitted. A handler that declares no `max_scope` answers as before. `entity_capability::ServeBound`
  gains `admits`.
- **Revoking a caller's capability ends every authority minted on its behalf, however many hops down** (core §6.2
  *Mints at a caller's request* rule 3). A stored grant's `minted_under` chain was read along `parent` links only, so a
  handler that registered another handler on its own behalf, and that handler's own registrations in turn, kept
  running after the capability of the caller who started the chain was revoked. Every `minted_under` a link carries is
  now read as part of the chain, for revocation and for validity, at dispatch and wherever a policy entry is read.
- **The handshake reads a policy entry's authority as every other reader does** (§4.4). It checked only whether the
  capability the entry was minted under was revoked, so an entry whose chain held a link past its `expires_at` still
  granted at the handshake. Such an entry now grants nothing there, as it already did at `request`.
- **`entity-local-files`: what this peer last saw on a root's disk survives a start, and a start reconciles from it**
  (`EXTENSION-HOST-FILESYSTEM` Amendment 15, A15-1 and A15-3). It was kept in memory only, so a pull bound while its
  changes were never written to disk, because the peer stopped first, met a disk still holding the old files at the
  next start, and the start's walk indexed each old file over the newer binding. It is now kept in the root's own state
  at `.entity/host-filesystem/seen`, written within half a second of a change, and read when a watcher starts, before
  the walk binds anything and only once the root is the directory recorded for it. A write missed while stopped is
  then pending with no writer, and a deletion missed while stopped is moved to `.entity/host-filesystem/recovery/`
  and stays unbound, rather than being bound again and sent back. A read-only root keeps no record. A root with no
  record yet, as on the first start after upgrading, reconciles nothing at that start.
- **`entity-local-files`: a change to a root's disk-state record writes that entry, not the whole record**
  (`EXTENSION-HOST-FILESYSTEM` §5.6). Every pending write and every conflict was held in one entity, written again in
  full at each change, so the storage a pull took grew with the square of its file count, and history kept every copy.
  Each pending write and each conflict is now its own entity beneath the record, at
  `system/config/host/filesystem/watch/{root}/disk-state/pending/` and `…/conflict/`, written when it changes and
  unbound when it clears. The record keeps the root's identity, the last refusal, name collisions and names that are not
  UTF-8. A record written by an earlier build is split at the root's first start, with no entry dropped.
- **`entity-local-files`: a root whose configuration is removed is no longer served from that moment**
  (`EXTENSION-HOST-FILESYSTEM` §8.1, Amendments 12 and 13). Roots were mapped when mounted and dropped only when a
  mount was refused, so a root whose configuration at `system/config/host/filesystem/root/{root}` was unbound while
  the peer ran kept answering every operation, and its watcher kept binding, until the next start. Every operation
  under it now answers `404 root_mapping_not_found` once the removal is seen, and its watcher stops. Nothing bound
  under the root is unbound: the files stay in the tree, and reach no disk.
- **`entity-subscription`: a subscription whose deliveries only fail ends** (`EXTENSION-SUBSCRIPTION` §5.4
  *Delivery failure* and *Server cleanup*). A failed delivery bound its `lost` marker and ended nothing, so a
  subscription for a closed page was retried on every matching change, across restarts. It now ends, its record
  unbound, once it has failed with no successful delivery between for 60 s when the subscriber answers
  `handler_not_found` (the inbox is gone, §5.7), or for one hour for any other failure. A dropped connection alone
  still ends nothing (§5.6). The period is counted in memory, so it starts again when the publisher restarts.
- **`entity-subscription`: a subscriber that never answers delays no other subscription's notifications** (§5.2).
  Each delivery worker awaited the delivery it was making, so one silent subscriber held every subscription sharing
  its worker for the request timeout (30 s) per notification. Each subscription now has its own delivery lane, which
  keeps its notifications in order.
- **`entity-local-files`: a tree change the reverse write never received is found from state, and is written for
  nobody** (`EXTENSION-HOST-FILESYSTEM` Amendment 14, A14-2). The reverse write read the peer's tree-change broadcast
  (256 changes) and skipped past a lag silently, so a pull of a few hundred files wrote only some of them, and a later
  rescan that re-read the disk could index a missed file's old bytes over the new binding and send the old version on.
  It now has its own queue (`REVERSE_WRITE_QUEUE`, 16,384 changes), which the peer fills where each tree change is
  emitted (`ReverseWriteSink`, `start_reverse_write_on`), so a pull's burst no longer outruns a task reading the
  broadcast. A change lost on the way, from a full queue or a lagging broadcast where `start_reverse_write` still reads
  one, is detected; once the queue drains, each writable root is compared with what this peer last saw on its disk. A path the tree changed while the disk still holds what was last seen there is recorded pending with no
  writer, so no rescan indexes the old file over it, and it lands when the path is written again. A path where both
  changed is a conflict. A path seen and no longer bound runs the reverse delete. The owner's authority is never used
  to write a found change. A change lost across a restart is found the same way at the next start (below). A lost
  change is reconciled even when no later change follows it.
- **`entity-local-files`: a directory renamed out of a root, or within it, reconciles the root** (`EXTENSION-HOST-FILESYSTEM`
  Amendment 14, A14-3). Its one event names none of its files, and the watcher unbound only the directory's own path,
  where nothing was bound, so every file under it stayed bound. A deletion event for a path with bindings beneath it
  now rescans the root, under the identity check and the `max_unbind_fraction` hold.
- **`entity-local-files`: a reverse write whose bytes all arrive while it is being judged still runs** (§5.3). The
  admission refused because the blob was not yet bound; by the time the pending write registered what it waited for,
  everything had arrived, so it waited for nothing and no arrival was left to run it. It stayed pending until its path
  was written again (about one file in fifty in a run of edit rounds). It now runs again at once when nothing is missing
  and the blob is admitted.
- **`entity-local-files`: a deletion that arrives from elsewhere removes the directories it emptied** (§5.4), up to the
  root, each only while it is empty on the disk and the tree holds nothing at or under it. Left behind, the watcher bound
  each as an empty directory the sender never had, and sent it back.
- **`entity-role`: `delegate` refuses at issue a delegation its chain forbids** (the `EXTENSION-ROLE` draft's R2, step
  5a). It issued the child under the delegator's role capability without reading that capability's delegation
  caveats, so a delegator whose role capability carried `max_delegation_depth: 0` was answered `200` for a child that
  is refused at every use. The child is now judged where it will stand: a caveat that denies it is `403
  capability_denied`, its `expires_at` is clamped to the chain's least `max_delegation_ttl`, and a child that clamp
  leaves no lifetime is `403 capability_expired`. Nothing is written in either case.

- **`entity-revision` (per-file): a peer's own resolution tries its configuration in §5.1's order until an entry
  decides** (`EXTENSION-REVISION` 4.1 §5.1, *Which configuration*). A per-type entry whose handler answered none, or was
  handed nothing, left the path open, where the next entry, a per-type entry for another type in content order or the
  most specific per-path entry, should have decided it. Each entry is now tried in turn, and a handler is dispatched
  only when the entries before it have left the path open. A handler that gives no answer, because this peer does not
  serve it, it refuses, or it answers anything but a `merge-response` with `resolved: false` or a resolution this peer
  holds, ends the order at its entry: no later entry is tried and the path stays open, so a peer without the handler
  never writes a resolution that a peer with it would not (per-file Amendment 14, §23.7). Added:
  `entity_revision::merge::peer_merge_entries`, the ordered list, of which `find_peer_merge_strategy` is the first.

**Under per-file revision, a merge over shallow history completes wherever what this peer holds
decides it, and otherwise refuses naming the boundary.** A *boundary* is a version this peer holds
whose parents it does not all hold. The per-file walk now follows per-file Amendment 14 (§23.2–§23.3, a
draft for `EXTENSION-REVISION` 4.2). A descent test that passes through a version not held has no
answer, and is never read as *does not descend*. A walk never asks a boundary what it writes. It finds
the state at a path only where every boundary it reaches is superseded by a write it found; where every
version being merged descends from the boundary and binds one entity there; or where one writing
boundary stands for the per-path base and the rule's result leaves the path open. A field merge that
would resolve over such a base refuses: a deeper history could make the base several writes, which
leaves the path open. Elsewhere the merge answers `409 shallow_history` naming the smallest boundary
that decided it, where it could name the missing parent before. Two merges that refused before now
complete: two edits to one field over a boundary, and edits whose base lies above every boundary. Only
the per-file build (`entity-revision/perfile`) is affected.

**A kept peer that is away no longer delays every other kept subject's pass.** The SDK's keep duty
(`entity_sdk::keep::KeptCurrent`) ran one pass at a time over everything it keeps, and a pass ended with its slowest
subject. A subject kept from a peer that is unreachable spends about nine seconds trying to connect, so every doorbell
ring, link opening and newly declared subject raised meanwhile waited for it. Over memory transports, a message in a
three-member room with one member away took 9.07 s to arrive; with nobody away it takes 65 ms. The duty now runs at
most one pass at a time **per subject** (`SDK-DATA-EXCHANGE` DRAFT 1 §4, SDX-4). A trigger for a subject already in a
pass runs once, after that subject's own job ends. A trigger for any other subject starts at once. The timer's pass
still waits for a running full pass, and full passes that overlap re-arm the timer once, when the last one ends. No
public signature changed.

**A pull one version behind no longer reads the puller's whole history.** Before any page, `pull` and client-mode
`fetch` built the set of every version the prefix's references reach, which on a long history read every version this
peer holds. That set is now answered one question at a time: a version this store does not hold costs one read and
no walk, and one it holds is found by walking from the references only as far as needed. Answers and the walk's bound
are unchanged. On a 200-version history, a pull one version behind reads 12 of its own bodies, where it read 211.
Under per-file, the generation a pull orders a derived version by is kept once computed over a history held to its
roots, where every walk recomputed it from every ancestor: 13 reads, where it was 212. **The responder's half too:**
`fetch` read every ancestor of the caller's `since` before it walked. It now places each version against `since` by
its generation, which the handler keeps once computed over a history held to its roots, so a fetch one version behind
reads 11 of the responder's bodies, where it read 210. The first fetch after a start computes the generations once.
Added: `entity_revision::dag::fetch_walk_with` and `entity_revision::dag::Generations`; `fetch_walk` answers as before.

**A build started from an AppImage-installed host now starts podman.** The workload driver started `podman` with this
process's environment as it was, and under an AppImage that environment leads with the bundle's libraries: podman then
loaded an older `libseccomp` and exited at `undefined symbol: seccomp_export_bpf_mem`. Every `podman` the driver starts
(the control commands, the attached run, the cleanup on drop) now gets the host's environment, and so does `PATH` for a
program `entity-sdk-process` starts. Outside an AppImage nothing changes. Added: `entity_sdk::host_env::host_environment`
and `host_environment_from`, which remove what an AppImage set (`APPDIR`, `APPIMAGE`, `ARGV0`, `OWD`, `GTK_THEME`,
`GDK_BACKEND`) and drop the bundle's entries from every path list, removing a list left empty.

- **A stopped watcher no longer unbinds a file removed after the stop** (`EXTENSION-HOST-FILESYSTEM` §6.4). `stop`
  signals the watcher's task, which still held the notify handle, so a removal just after `stop` raised an event. When
  the shutdown and that event were ready together, the task took the event first about half the time, and the
  shutdown's last flush unbound the file without the mass-unbind hold. The task now takes the shutdown first.
- **A pick names the paths it left in conflict** (`EXTENSION-REVISION` §4.4.15, §4.4.16). `cherry-pick` and `revert`
  answered `conflicts` as a count, against both result types' `array_of system/tree/path`, from the first release. They
  now answer the paths, and `system/revision/cherry-pick-params` and `system/revision/revert-params` are published,
  each with an optional `strategy` that only a build of the per-file merge reads.
- **A role's templates substitute into `handlers` and `resources` only** (`EXTENSION-ROLE` 2.10 §5.2).
  `resolve_grant_templates` also substituted `{context}` and `{peer_id}` into `operations` and `peers`, so a role grant
  naming `op-{context}` derived a different capability here than the text does. Both are now copied as written. No
  shipped role definition templates either dimension.
- **A put that lands while `checkout` runs is no longer overwritten** (`EXTENSION-REVISION` §4.4.4 invariant (2)).
  Each of checkout's bindings is now bound only where the path still holds the committed head's value, the check and
  the write one step, as a merge's already were; a live write made during the checkout stands and is versioned by the
  next auto-version. Checkout bound and removed unconditionally.
- **A dispatch made through the browser worker carries the request's `included`** (worker protocol 22). It was
  dropped at the worker boundary, so a page's `host/workload` apply arrived with nothing supplied and was answered
  `404 entity_not_found`, which reads as *not held*. An included entity that does not decode is refused, never
  dropped. A version-21 worker would drop the field, hence the protocol bump.
- **`workload apply` without `--key` no longer panics in a page.** Its key was made from the system clock, which
  `wasm32-unknown-unknown` does not provide; it is now made from random bytes, as `process`'s are.
- **`workload runs /{peer}/{peer}` is refused as not an instance**, where it read as the whole host: the host's
  prefix was stripped as often as it repeated.
- **`entity_sdk_workload::review::read` refuses a stated `isolation` missing a member** (`EXTENSION-PACKAGE` A6-3):
  such a record is malformed, where it read the missing member as `false`. An absent `isolation` is still *not
  stated*.

- **A feed pass over an unchanged publication costs the signed root, not the feed** (browser-rust: 255 requests on
  every open of a followed 50-post feed, warm as cold). The published leg reads the signed root first and, when it is
  the `seq` the held window was read under from that origin, answers the held window without walking it
  (`OriginFeedSource::current_root`). And a pass reads the manifest once: `SignedSession::for_one_walk` and
  `OriginFeedSource::for_one_walk`, where every key had re-fetched it (117 of the 255). A session or source held
  across reads keeps `new`, which re-reads it.

- **A peer that opens two sessions to this one and closes one keeps its way back on the other.** The accepting end
  held one session per connected peer, replaced by each new one and kept after it ended. So when a peer's second
  session closed while its first stayed open, this peer kept the closed one and could no longer reach the peer:
  every delivery to a peer with no dialable address (a browser page) failed `503 connection_broken`, then `no
  transport profile`. Every session a peer opens is now held, the newest is the one used, and a session that ends
  gives way to one still open. A peer's last session is still kept after it ends, so the next request over it fails
  at once and marks the peer `suspect`, as before. A failure on a session that another one has replaced no longer
  marks the peer `suspect` while the newer session still reaches it.

- **Two `connect_and_pool` calls to one address at the same time open one session.** A call that arrives while a
  dial to the same address (and expected peer) is in flight now answers that dial's result, including its failure,
  instead of opening a second session. A call made after the dial has finished still dials again, so an explicit
  re-dial still replaces a dead connection.

- **A subscription's delivery-failure markers keep landing however often it fails.** With no chain in play, each
  `lost` marker was written as part of a chain named after the subscription. The store's cross-peer cascade bound
  added every such write to that one chain, so after about a dozen failures it refused the marker (`409
  cascade_depth_exceeded`) and later failures went unrecorded. A marker is now written in the chain the failure
  belongs to, or in none. Its path and body are unchanged.

- **A grantee named twice in a peer's seed policy keeps every grant.** A policy entry is written once per grantee, so
  when two supplies named the same grantee (a `--seed-policy` file and a `--host-process-grant` flag, or a file entry
  keyed by the owner's own identity), the first was kept and the rest were dropped with no error. Supplies for one
  grantee are now merged into its one entry, in the order given.

- **Two subscriptions made in one millisecond in a browser no longer collide.** The SDK named each subscription's
  delivery handler, and the subscription handler named each subscription's record, from the clock alone, which reads
  milliseconds on `wasm32`. A second subscriber's handler was the first's, so ending either removed both; a second
  `subscribe` at a browser peer replaced the first as if renewing it. Both names now carry a per-process counter beside
  the clock, so a subscription id reads `sub-{clock}-{n}`. The same holds for the subscription engine's local name for
  each notification it delivers, and for the network extension's backoff request ids.
- **A fresh dependency resolve no longer turns `make lint` red in `entity-sdk-process`**: tokio 1.54 deprecates
  `AsyncFd::new` (tokio-rs/tokio#8587), so the terminal's master is registered with `AsyncFd::register`, and the crate
  requires tokio 1.54.
- **`host/process`: an `input` carrying only its `seq` is accepted** as a sequenced no-op, where it was refused
  `400 invalid_params`. The draft makes `bytes` and `close` both optional. So an `input` to an id that names no
  process now answers `404 not_found` whatever it carries.
- **`host/process`: the output log has a head from the moment it opens** (the append log's Amendment 1, rule 10).
  The head (`current: 0, oldest: 1`, `open`) is bound before the program starts, so the `log` path that `run` and
  `spawn` answer always holds a head. Before this fix, a reader that arrived before the first output found nothing
  there, which looks the same as a wrong path. When the OS refuses to start a program, its log ends with no page. New
  `entity_sdk_append_log::Log::open`.
- **`host/process`: `input` to an ended process answers the caller's own `next_seq`** (Amendment 4, 15.4). Until now it
  echoed back the `seq` the request carried.

- **`host/workload`: `allowances.payload_kinds` is read from every entry of the caller's capability that admits the
  `apply`, not only the entry dispatch selected.** Dispatch hands a handler the first entry that covers a request. So
  under a grant whose wildcard entry came first, such as any connection grant under `--debug-grants`, a later entry
  naming the kind was never read, and an apply the grant allowed in words was refused `403 capability_denied`. A
  wildcard entry still names no kind.

- **`host/workload`: an instance's owner is the request's author, never the connection that carried it.** Over a
  relay the connection is the relay, so a relayed `apply` would have recorded the relay as the owner its later
  requests are matched against. New `HandlerContext::author_peer_id` resolves the author's identity to its peer id;
  `host/process` and `host/workload` both use it, and an author that does not resolve is refused.

- **A running subscription ends when its record does, whoever replaces or removes it** (binding-admission §24.1 and
  §25.1, ARM-REPLAY-1 and -2). The record's proof already ended on another writer's write, but the running engine kept
  delivering from its own registration. A subscription whose record another principal replaced or removed, or whose
  first record a renewal replaced, delivered again once the old bytes were bound back. Now a write at a registered
  subscription's record path that binds anything else, or removes it, ends the registration. This holds for one
  `subscribe` registered and one the boot load registered. go's shared rows `subscription_arm_replay_1` and `_2`
  failed against our peer and now pass. `Engine::register_bound` is new.
- **A file stored before CONTENT v3.9 is read again** (`entity-sdk-content-handler`, `entity-sdk-files`; browser-rust
  `B-373`). v3.9 made a blob's `sizes` required, and every walk here went through the kernel's decode, which refuses a
  blob without them: a file kept, offered or published before the cutover failed with *"no sizes (not a v3.9 blob)"*,
  and a peer serving one through `get-request` answered 500. `content_handler::layout` reads either shape: a v3.9 blob
  through the kernel's decode, unchanged; a blob with no `sizes` member as the pre-v3.9 shape, its sizes derived
  (fixed-size: from `chunk_size` and `total_size`) or, for a FastCDC blob, unknown until its chunks are read and bounded
  by the total (`layout::Tally`: no chunk past `total_size`, a short walk refused). Nothing produces the old shape.
  `file_offer`'s walks (`hold_into`, `walk_closure_into`, `read_range_in`), `blob::reassemble_blob`, `serve_admitted`
  and `client::closure_through` stand on it. The kernel's `local/files` still refuses an old blob.
- **A `merge` or `pull` that fast-forwards now settles a conflict at a path the new version rebinds** (KEPT-VERSION
  §3f.2 and §3g.3). When two members merged the same pair at once, both recorded the conflict; settling it on one
  member left the other's record open for good, and a shared folder stalled behind it. Any conflict at the path is
  settled, whoever recorded it, unless the new version is itself a merge that leaves the path conflicted. A
  settlement that keeps the value the path already holds is not visible to the other member and settles nothing there.

- **A `pull` from a remote that minted this peer no credential is no longer refused by this peer's own gate.**
  `system/revision`'s grant now declares `peers: ["*"]` on its `fetch`/`fetch-entities` entry: a pull's remote is the
  caller's argument, so it cannot be named when the handler is installed. Before, a pull reached only a remote whose
  policy had already granted this peer something at the handshake, and any other answered `502 remote_refused` (our own
  `403`) without asking it; an unreachable remote answered the same instead of `503 service_unavailable`. The grant is
  otherwise unchanged (this handler, those two operations), and what a pull writes is still admitted under the caller's
  capability. A stored grant that no longer matches the declared one is minted again at the next start, so an existing
  peer takes the change when it restarts. An operator who wants the old reach narrows the stored grant at
  `system/capability/grants/system/revision` to name no `peers`.
- **`system/revision:merge` answers `409 shallow_history` where the walk to the other head stopped at a version
  whose parents are not held** (FOLLOWING Am. 4 §14.1, Am. 6 §16.2). A follower whose fetch was shallower than its
  distance behind read `diverged`. `merge` answers before it looks for a merge base and names the smallest such version
  reached by only one of the two walks. A version both walks reach is an ancestor of both heads and hides neither, so a
  diverged merge over a common version whose parents are not held merges on it. `behind`, `ahead` and `in_sync` are
  still answered whenever a walk finds the other head. `status` returns no relationship, so it walks nothing and
  answers `200` however shallow the history (Am. 6 §16.1). **Breaking:**
  `entity_revision::dag::check_relationship` returns the new `RelationshipAnswer` (`Found(Relationship)` or
  `Shallow(version)`).
- **A subscription's delivery to another peer is sent under `system/subscription`'s own grant**, through the
  outbound check every handler's sends pass (core §1.4). It was sent as the peer itself, which that check exempts.
  The deliver token, rooted at the inbox's peer, is what lets the grant reach that peer. A peer whose grant for
  `system/subscription` does not cover `receive` delivers nothing and binds a `lost` marker `403 capability_denied`.
  `entity_subscription::HANDLER_PATTERN` is now public.
- **`system/network:close` closes the session by core §4.0 *Close*, whichever end dialed it** (`EXTENSION-NETWORK`
  revision 4, N-16). The session stops admitting at once (a later request on it is `503 session_closing`), answers
  what it had admitted, then sends `CLOSE`; a drain still running after 30 s is cut off and the session ends without
  one. It sent a `system/protocol/connect` `close` request, which no `connect` declares, and then dropped the
  connection with requests still running. The `reason` is recorded locally and sent to nobody. `close` returns as
  soon as the session stops admitting, and does not wait for the drain. New: `RemoteState::close_session`,
  `entity_network::PeerLink::close_session`, `RemoteEndpoint::begin_session_close` and `drive_session_close`.
- **The end that dialed a session closes it by §4.0 too.** A request the other end sends back over that session is
  now counted until it is answered and refused `503 session_closing` once the session is closing, and this end sends
  `CLOSE` after its drain, both when it closes and when it receives the other end's `CLOSE`. It could only drop the
  connection.
- **`Peer::begin_close` sends each session's `CLOSE` when that session's drain ends**, so a session with nothing
  admitted closes at once. It refused later requests but sent `CLOSE` only after the other end had closed.
- **`system/continuation`'s own code writes under its own grant** (the binding-admission draft's §23.6). Its join sweep
  (reaping a round no request touched), its marker collection and every lost-error marker it binds now go through the
  pipeline that judges each write against the handler's own grant, as its other hooks do; they went through the peer's
  pipeline, which checks no authority. The grant covers them today, so nothing it writes changes.
  `ContinuationHandler::with_own_code_pipeline` is new; a handler built without it writes them as before.
- **A request whose `deliver_token` is not a `system/hash` is `400 invalid_request`** (core `-C` Amendment 9, row 66).
  The member was not among those checked against their declared type, so a mistyped one was skipped there and the
  request answered whatever a later step said (`401` under a bad signature).
- **A request whose `author` identity names no `key_type` is `401 authentication_failed`** (core `-C` Amendment 9,
  row 69). It answered `400 verification_failed`, a code no specification defines. An author whose `key_type` this
  peer does not run is still `400 unsupported_key_type`.
- **A request whose `author` is not a `system/peer` at all is `401 authentication_failed`** too, for the same reason:
  it is no identity this peer could verify. It answered the undefined `400 verification_failed`.
- **`system/type:validate` counts a member's own `type_ref` as a level whatever it reaches** (core `-M` Amendments 4
  and 5). A member declared with a type 64 `extends` links above a primitive is 65 levels deep and is now `valid:
  false`; 63 links is exactly 64 levels and stays valid. The `type_ref` was counted only into a record.
- **The `local/files` reverse write no longer drops a second change to a path it has just written.** It skipped every
  tree change at that path for five seconds after a write, so a second edit from a replica inside the window never
  reached the disk. It now skips only the echo of the binding it wrote.
- **A file written into a mounted folder keeps its mode.** Every replacing write (the handler's `write` and the
  reverse write) renamed a fresh temp file over the file, which reset its mode, so an executable lost its bit.
- **The Godot shell writes, reads and dispatches the way every other host does.** Its `EntityShell` now runs
  `entity_shell_port::ShellBinding` over the peer's port. `put` and `rm` report the outcome (*kept*, *removed*,
  *nothing there*, or the refusal) where they reported nothing; `put` takes a JSON body, written as canonical ECF,
  where it refused one; `cat` reads a body kept on disk where it said *not found*; and `exec`, `query` and `count`
  answer where they said *not supported*. Writes go through the peer's dispatch, not straight to its store.
- **`inspect dump` accepts the hash `inspect entity` prints, and `--paths` finds its bindings.** The verb accepted
  only bare hex, while a binding prints a hash as `<format>:<hex>`; and `--paths` compared the typed text against each
  binding's hash, so on a binding that spells hashes that way it found no path. Both spellings are accepted, and paths
  are matched in the spelling the binding resolved the hash to.
- **`entity-sdk`'s `identity` feature builds on its own.** It uses the `attestation` module, which it did not enable,
  so a consumer naming `identity` without `attestation` did not compile; `identity` now enables `attestation`.
- **A request whose `chain_depth` already exceeds the ceiling is refused before its handler runs**
  (`EXTENSION-CONTINUATION` §3.9): an EXECUTE received over the wire, or dispatched on this peer, carrying a
  `bounds.chain_depth` above 64 is answered `429 bounds_exceeded`, with no `suspended_at` (this peer registers no
  suspension handler at the dispatch layer). Before, only a continuation's own advance braked, so a chain from a sender
  that did not brake was served. The ceiling is public as `entity_handler::MAX_ADVANCEMENT_CHAIN_DEPTH`, and
  `Bounds::over_depth_ceiling` is the check.
- **`system/validate/record` answers the bounds of a request dispatched on this peer.** The handler read only the
  EXECUTE's `bounds` member, which a request dispatched on the serving peer (a `resume` among them) does not carry, so it
  answered `{}` there. It now answers the bounds the dispatch was given. `entity_handler::Bounds::to_wire` is the one
  encoder of a `system/bounds` value, beside `from_wire`.
- **An auto-version whose head write is refused now reports the refusal.** REVISION took a refused head write for a lost
  race with another writer, retried it 64 times and halted `500 internal_error` ("lost 64 CAS races"). It now halts at
  once with the refusal's own status and code (`403 permission_denied` when REVISION's grant does not cover the head).
- **Security: a write a handler's own code makes is judged against that handler's grant** (core `-C` Amendment 8 §14,
  row 64 arm (d)): a hook, sync keeper, arrival pass, sweep, engine, watcher or timer (IDENTITY, ROLE, QUORUM, REVISION,
  SUBSCRIPTION, COMPUTE, CLOCK, HISTORY, the tree's root tracker, LOCAL-FILES, INBOX, NETWORK). A write the grant does
  not cover is refused `403 permission_denied` and nothing is written; before, every such write went through the peer's
  pipeline unchecked. NETWORK's backoff timer dispatches under the network handler's grant, never as the peer.
  IDENTITY, ROLE, QUORUM and HISTORY now declare a scope covering exactly what their hooks write, and REVISION's adds
  `system/revision/*` and `system/tree/tracking-config/*`. **A stored handler grant that differs from the scope its
  handler declares is minted again at start**, so a store installed earlier is not left refusing its own hooks. Only a grant
  the peer issued itself is replaced; one a caller's `register` minted under its own capability is kept, so a restart
  never gives a registered handler the peer's authority over the declared scope.
- **Security: a record read from the tree, or a bare hash, no longer takes a closure's road from an in-flight record with
  the same bytes.** COMPUTE kept the roads of records it had built in a table keyed by content hash, so a guessed record
  confirmed a closure environment the code had no authority to read. A road is now kept with the value that carries it,
  never recomputed from a hash; a closure placed by `map`, `assoc`, `concat`, `filter` or `group-by`'s `members` keeps its
  road when taken out (COMPUTE road draft Amendment 1).
- **A handler with no runnable body answers `501 unsupported_operation`** on both the wire and a sub-dispatch: a
  `system/handler` with no `expression_path` and no scope written straight into the tree (it was `403
  permission_denied`), and an `expression_path` holding something that is not an expression (it was `400
  invalid_expression`). An entity-native handler that returns a closure answers `200` with the `compute/closure` (it
  was `400 invalid_expression`; CX-18).
- **Security: ATTESTATION `supersede` no longer reveals which attestations the peer holds.** `previous_hash` is admitted
  only when the request carries it in `included`, or when it is bound at the request's resource where the caller may
  read it. Any other hash is answered exactly as a hash the peer does not hold, `404 previous_not_found`, with one body.
- **Security: ROLE `assign` and `re-derive` are judged as a delegation from the caller's presented capability** (core
  `-N` rule 4). A chain whose caveats forbid a child is refused `403 capability_denied`; otherwise the role's token
  carries the remaining `max_delegation_depth` and expires within the chain's least `max_delegation_ttl`. `define` under
  such a chain is refused `403 capability_denied` before its first write, rather than writing a definition that every
  assignee's existing token outlives (core `-N` Amendment 2).
- **Security: CONTINUATION `install` with a `deliver_to` judges the `dispatch_capability`'s chain** (core `-N` rule 4):
  where its caveats forbid a child, `403 capability_denied` and nothing is stored. It installed, and every advance would
  have been refused where the caller could not see it.
- **A `resume` whose `deliver_to` is under a capability that forbids a child is refused `403 capability_denied`** before
  the entry is consumed, and the result's deliver token expires within the chain's least `max_delegation_ttl` (core `-N`
  rule 4).
- **CONTINUATION:** a suspension made by the depth brake now records `original_author` (who began the chain) and
  `suspended_at`, so this peer's own suspensions can be resumed. `resume` answers `400 not_suspended` for an entry that
  is not a `system/continuation/suspended` (a required member missing or of the wrong type), and the entry stays bound;
  it no longer invents a `chain_id`. A `deliver_to` naming another peer's inbox is `400 missing_deliver_token` at
  `install` (nothing is stored) and at `resume` (judged before the entry is read; it was `404` or `403`).
- **`system/type:validate` counts a level as core `-M` Amendment 2 §10.3 defines it** (an `extends` link followed, or
  a `type_ref` followed into a nested value) and fails closed past 64, naming the top-level member. Array elements and
  record members no longer count as levels, so a self-nesting type was refused at about 32 records; `extends` links now
  count. `map_of` keys are checked against `key_type` (default `primitive/string`), so a map with non-text keys and no
  `key_type` is `valid: false`. A type whose `extends` does not resolve, cycles, or runs past 64 links names `field:
  "extends"` (it named `""`).
- **A caller accepts a draining peer's `503 session_closing`** signed under the session's key, rather than discarding it
  and waiting out its deadline (`-M` Amendment 2 §10.1).
- **A ROLE `ttl` that overflows the clock sets no expiry** (it wrote the largest representable instant).
- **A handshake token whose lifetime overflows the clock carries no expiry**, rather than expiring at the largest
  representable instant (core `-N` Amendment 1, R-A5).
- **`system/capability` and `system/signature` publish their operations' input and output types** in their handler
  interfaces, as core §6.2's blocks give them; they published operation names only.
- **`system/local-files` `write` refuses a missing or doubled input with its own code**: `400 missing_input` when
  neither `bytes` nor `content` is given, `400 ambiguous_input` when both are (DOMAIN-LOCAL-FILES v1.4 §3.2,
  Appendix A). Both answered `400 invalid_params` before, with the distinction only in the message.
- **A dispatch no longer needs hundreds of kilobytes of stack in an unoptimized build.** A peer's internal dispatch
  built every future it awaits, and its handler context, inline, so a debug build kept all of them on the stack for
  as long as the dispatch ran, about 560 KiB for each nested dispatch. Two peers keeping a folder in one test process
  overflowed the 2 MiB stack a test thread gets. The large pieces are now built in frames of their own and only the
  boxed result is kept. Release builds were not affected.
- **The file walks in `entity-sdk-files` check each chunk against the blob's `sizes`** (CONTENT v3.9 R1). The
  whole-file read, the streamed read, keeping a file from another peer and the ranged read kept a running total, so a
  blob whose sizes added up but put a byte in the wrong chunk was read in full and accepted. A chunk whose payload is
  not the length `sizes[i]` names is now refused before any of it is used, with
  `VerifyError::ChunkSizeMismatch`'s message. A ranged read reads only the chunks `chunks_covering` names, on the
  first read of a file as on later ones.
- **An open-only byte walk with no link open is `HoldError::NoOpenLink`, not `Failed`, and ends the pass's asking**
  (`entity-sdk-files`, `entity-sdk-dispatch` `remote_read::is_no_open_connection`; entity-browser-rust `B-352` (b)).
- **Security: a closure runs with authority only if it came by a road with authority**, never because its bytes match
  one the evaluation built. A closure read from the tree that reproduced the caller's own closure ran with the
  caller's authority, so an answer confirmed a guessed environment. The road now travels on the in-flight value; a
  captured environment is restored as it was bound within an evaluation; a closure reached by hash in a frame with
  authority keeps its road. Two closures compare equal by content hash whatever their road, and an entity-native
  expression ending in a closure answers `400 invalid_expression`.
- **Security: a sub-dispatch runs under its own authority, never the propagated caller capability** (core §6.8; `-C`
  Amendment 6 row 64). Five checks read the chain initiator's capability at a sub-dispatch: compute's `eval` authority,
  the capability compute's `apply` presents, the grant compute's `install` stores, the storage-substitute consult, and
  the resolver's `pin-bindings` gate. A child now receives the capability its dispatching handler armed it with, or
  that handler's own grant. The peer's own `revoke` passes the path check (row 63).
- **Security: a mint at a caller's request passes on no more than the presented capability could** (core `-N`).
  `request`, capability `configure`, `register`, the grant a handshake or `renew` delivers (and a dialer's reciprocal
  grant), and IDENTITY `configure` judge the mint as a delegation from the presented leaf: one its delegation caveats
  deny is `403 capability_denied`, and a minted token carries the depth that remains and a lifetime clamped within the
  least `max_delegation_ttl`. A mint whose `grants` is empty is never refused. A handshake token is reused only when
  its delegation caveats match too.
- **`system/continuation:resume` is judged before it consumes, keeps its chain, and delivers.** The request is judged
  after the path and before the entry is read: a malformed `bounds`, `deliver_to` or `resolution` is
  `400 invalid_params` and nothing is consumed. The dispatched `chain_id` is the suspended entry's, an absent `ttl`
  takes the chain default, a non-map `resolution` or suspended `params` is `400 invalid_params`, and a `deliver_to` on
  another peer is `400 missing_deliver_token` before the delete. A local dispatch that carries `deliver_to` now mints
  its result's `deliver_token` and delivers through it, where it answered `202` and delivered nothing.
- **An unbind ends a binding, never the bytes.** `resume`, `abandon` and a join's last round removed the suspended body
  from the content store, so the same body bound at a second path answered `404` there.
- **Content v3.9:** a blob whose `sizes` is absent, not one per chunk, zero, or not summing to `total_size` is refused,
  and each chunk's length is checked against its size on every walk; a content-mode `local/files:write` refuses a
  malformed blob or a mis-sized chunk `400 invalid_params` before anything is kept. A remote write of bytes the file
  already holds under fixed chunking is skipped, as it should have been.
- **`system/type:validate`:** a fieldless named type's slot must hold a map, and a narrowing violation names `fields`
  (`-M` Amendment 1 §9.5).
- **`connect:renew` on a session this peer dialed counts against that peer's own per-source limit** (`-M` Amendment 1
  §9.4); every dialed session shared one bucket, so only the total limit applied.
- **Security: the dialer's reciprocal grant reads the clock once**, so its `created_at` and lifetime are one instant.
- **Security: a dial that names a peer refuses a listener answering as another, before it identifies itself** (core
  §4.7: *"the proof's `peer_id` is the peer it dialed"*). Every dial ran the handshake as a discovery dial and the
  pooled dialers then pooled the connection under the peer they had asked for, so a transport profile for one peer
  naming another's listener sent this peer's `authenticate`, and every later dispatch to the first peer, to the
  second. A dial by profile or by traversal now ends at the responder's first frame when it is not the peer named.
  `remote::connect_and_pool_to` dials an address that must answer as a given peer.
- **Security: code read through `compute/lookup/tree` no longer resolves, by hash, what a frame with authority
  produced** — a scope it captured, a construct it materialized, a closure it built, a value a `store` it ran wrote. A
  guessed hash could confirm a value the code had no authority to read; it now answers `compute/error{not_found}`, and
  a closure read from the tree whose environment was captured with authority answers `scope_unreachable`
  (`EXTENSION-COMPUTE` 3.41 §4.2, §4.8).
- **Security: a handler that reaches the tree on its own behalf is bounded by its own grant.** Its access is judged on
  the grant of the handler that sub-dispatched, never on `system/tree`'s own grant, which covers every path. Before, a
  sub-dispatched `get` naming no `resource` could read any path; it is now refused `403 capability_denied` where the
  acting handler's grant does not reach (core §6.8 row 2).
- **A relay's next-hop connection answers `connect:renew` for the grant its dial carried**, so the counterpart's
  authority over the relay no longer lapses with nothing to renew it (core `-M` M1). An initiator's `authenticate`
  already carried the grant's token and signature, and the dialing end already served `renew` elsewhere.
- **Security:** an `included` entity in a received envelope is now checked against the hash computed
  from its own bytes. `decode_envelope` and `decode_content_envelope` compared each `included` key only
  with the `content_hash` the entry carries, so an entry labelled with its key over other bytes was
  accepted. A request still failed its later self-consistency check; a response met no other check, so a
  peer answering `system/content:get` could return arbitrary bytes under the hash asked for and they were
  stored. Such a frame is now refused `400 hash_mismatch` at the receive boundary (`WireError::IncludedKeyMismatch`),
  and `ensure_closure` keeps a fetched body only if it re-hashes to its key, failing `EnsureClosureError::Decode`
  otherwise and storing nothing from that response.
- **Security:** a stored capability chain holding a link with a negative or out-of-range time was read as having no
  bound on that side; it is now refused. A stored link, or a handler's grant, whose `created_at` is later than the
  verifier's clock plus its skew is not yet valid, as on the request path.
- Over `tls13`, a frame cut by the end of the transport (no `CLOSE`, no `close_notify`) is answered `400
  invalid_request`, as over `ecs` and `plain`; the session ended with no answer. A TLS stream reports that end as an
  error rather than as zero bytes, and it was read as the clean end between frames.
- An inbound frame larger than the maximum is answered `413 payload_too_large` and the connection continues: its
  body is skipped without being buffered. The connection was closed, which ended every request in flight on it. A
  connection this peer dialed likewise skips such a frame instead of ending.
- A `content_hash` or `included` key whose format code is a minimal varint of up to nine bytes is a format this peer
  does not run, `400 unsupported_content_hash_format`. Only five bytes were read, and a longer code was answered
  `400 invalid_request`. A `peer_id` whose `key_type` or `hash_type` is such a varint (three to nine bytes) is
  likewise `400 unsupported_key_type` at `authenticate`, where it was `400 invalid_request`.
- A handler's own-behalf `system/capability` `configure` or `revoke` is judged on that handler's grant. Both were
  refused `403 capability_denied` whatever they asked. A `revoke` that presents no capability is still refused, the
  peer's own included: the peer withdraws a token by writing its marker directly.
- **Security:** an in-process `system/capability` `configure` that presented a capability on the peer's own dispatch
  was not checked against the policy path it writes, so a capability holding no `configure` grant could write a policy
  entry. The presented capability now has to cover that path, as on the wire.
- Re-encoding a decoded capability token no longer drops `delegation_caveats` members it did not read, which widened
  the link; it fails instead.
- A blob whose declared `total_size` disagrees with its chunks, or one carrying an empty chunk, is no
  longer reassembled or written to disk: `reassemble_async` and `reassemble_stream_async` now reach the
  same completeness verdict `verify_content_async` does (`SizeMismatch`, `EmptyChunk`), so this peer and a
  peer that verifies agree on whether a blob is complete.
- A session a counterpart opened to this peer carries this peer's requests back to it. The capability a
  serving dialer grants in `authenticate` (`grant`) was decoded and not kept, so every dispatch over such a
  session was refused locally for want of authority, and a dispatch that could also dial the counterpart
  did so instead. It is now held as the session's authority after the same checks a reciprocal grant
  passes (its hash, its granter, its signature). New: `entity_protocol::authenticate_grant_token`.
- The `system/handler` handler's published interface names its operations' types: `register` its
  request and result, `unregister` `primitive/any`.
- An accepted connection reports the channel binding its session ran on — what §4.2a's `expires_at`
  obligation reads — where it assumed `ecs`, so a request sent over an accepted `plain` session carries
  `expires_at`.
- `connect:renew` sends the empty-params shape the protocol defines, a `primitive/any` over the empty
  map, under the session's active hash format. It sent a `core/entity` at the floor format.
- The pre-establishment byte counter no longer leaves refused bytes in the caller's buffer.
- A compiled handler that declares no scope and has no grant bound is dispatched with no authority of
  its own on a local or sub-dispatch too, as over the wire; it was refused `403 permission_denied`.
- The SDK's `role().unassign(context, peer, None)` names the all-roles assignment as EXTENSION-ROLE spells
  it, `…/assignment/{peer}`; it sent `…/assignment/{peer}/`, which the trailing-`/` rule refuses.
- **`PeerFolders::create` no longer adopts a folder that is not the host's** (`entity_sdk::peer_folders`). Given a
  keypair a folder at the chosen name already holds under another tool's marker, or none, it stamped the host's marker
  on it and rewrote its config, after which the host's `delete` removed it. It now leaves that folder byte for byte and
  fails with `io::ErrorKind::AlreadyExists`; a folder under the host's own marker is reused as before. `list` logs
  each folder it skips for a keypair that will not read, as the hosts it replaced did. From entity-browser-rust's
  patch (its step 2/3 review).

## [0.11.0] — 2026-12-03

This section is the net change from `0.10.0` to `0.11.0`. Each item is stated once, in its final
form. An item whose effect was later undone is not listed.

The protocol text this release implements is `ENTITY-CORE-PROTOCOL` 0.8.4 (`specs/ENTITY-CORE-PROTOCOL.md`, sha256
`79f84bb1b76d3e05dfbba9690b745bda845f9965eab1fa6cb2d9e35157548668`), and `EXTENSION-ROLE` 2.9. 0.8.4 is a
wire break with 0.8.3 despite its patch-level number; the protocol's own changelog says what moved. **It does not
interoperate with 0.10.0 on the wire**: the connection handshake changed (see
[Session and handshake](#session-and-handshake)).

### Changed in ways that can break an existing caller

**Breaking: yes**, on all three counts: exported signatures and error enums changed, behaviour an existing
caller can observe changed (refusals, stored records, defaults), and the wire format changed — a 0.10.0 peer
and a 0.11.0 peer cannot complete a handshake. What a caller must do is in [Upgrade notes](#upgrade-notes):
upgrade every peer that talks to another together, re-obtain tokens and re-subscribe, update exhaustive
`match`es on the error enums, move to the awaited storage and SDK forms, and treat the IndexedDB upgrade as
roll-forward only.

At a glance — each line links to the area that describes it, and every item there carries **Breaking: yes.**

- **Wire:** every connection begins with a key exchange; the responder speaks first; the nonce is gone; the
  session proof names its channel. A 0.10.0 peer cannot connect. ([Session](#session-and-handshake))
- **Wire:** the `http` transport no longer establishes a session. ([Session](#session-and-handshake))
- **Wire:** a peer whose home format is SHA-384 hashes its requests, responses and their signatures
  under the format the connection negotiated, and its `authenticate` under SHA-256. A responder refuses an
  `authenticate` hashed under any other format. ([Session](#session-and-handshake))
- **Wire:** every response is signed and names the request envelope; an authored request must name its
  `audience`; a frame's envelope wrapper is closed; non-canonical ECF is refused. Several refusals changed
  their `status`/`code` pair. ([Requests and responses](#requests-responses-and-the-receive-boundary))
- **Wire:** EXTENSION-DURABILITY is removed, with its three published type descriptors and its two EXECUTE
  members. ([Durability](#extension-durability-removed))
- **Authority:** a root capability this peer signed is honoured only while its issuance record is held;
  tokens 0.10.0 issued are refused after an upgrade. ([Authorization](#authorization-and-capabilities))
- **Authority:** handlers get no default self-grant, and `Handler::internal_scope()` returning `None` now
  means an empty grant. ([Authorization](#authorization-and-capabilities))
- **Authority:** revocation is checked at every link of a chain; unknown restriction keys deny; a dead
  policy entry grants nothing. ([Authorization](#authorization-and-capabilities))
- **Authority:** a stored subscription is re-armed at start only from the capability it names, which must
  verify and grant `subscribe` over its pattern; `SubscriptionData` gains public fields.
  ([Authorization](#authorization-and-capabilities), [Upgrade notes](#upgrade-notes))
- **Authority:** a peer signs, serves under closure and builds on only a tree root it computed;
  `PublishRootHook::new` takes the tracker's record of those roots. ([Authorization](#authorization-and-capabilities))
- **Authority:** a handshake token that a fresh mint replaces is revoked, at both ends of a handshake.
  ([Authorization](#authorization-and-capabilities))
- **Authority:** `subscribe` checks that the peer its delivery uri names minted the deliver token for this
  peer, and no longer judges what the token covers. A delivery into an inbox on the publishing peer presents
  the deliver token and is checked there like any arriving request; a refused delivery binds a `lost`
  marker. ([Authorization](#authorization-and-capabilities), [SDK](#sdk-and-bindings))
- **Authority:** an embedded capability's chain is read only from the request that carries it. Continuation
  `install`, `subscribe` and compute's install audit no longer complete a chain from the peer's store, so a
  writer that installs twice carries its chain twice; `entity_protocol::check_creator_authority` loses its
  resolver parameter. ([Authorization](#authorization-and-capabilities))
- **Authority:** a multi-signature root counts only the signatures the request carries, this peer's own
  co-signature included; a signature kept at its pointer here is not counted.
  ([Authorization](#authorization-and-capabilities))
- **Authority:** a grant or policy entry minted under a caller's token lives only while that token's stored
  chain does: every link inside its interval and the root's issuance record held.
  ([Authorization](#authorization-and-capabilities))
- **Wire:** `system/tree:get` reads its params: `mode`, `limit` and `offset` apply, and a value outside
  their definitions is `400 invalid_params`. ([Tree](#revision-tree-and-history))
- **Wire:** a subscriber without tree `get` over its pattern is told only that something changed: its
  notifications carry `subscription_id` and `event`, with no `uri` and no hash, and `uri` is optional in
  the published descriptor. `L1SubscriptionEvent.path` is an `Option`.
  ([Authorization](#authorization-and-capabilities), [SDK](#sdk-and-bindings))
- **Authority:** no path family is refused to a grant that covers it. The operator-class check on
  subscriptions to `system/capability`, `system/runtime` and `system/continuation`, and its
  `403 sensitive_path`, are removed, and so are `entity_protocol::is_operator_class_for`,
  `PeerContext::is_operator_class_for` and the Godot `EntityPeer.is_operator_class_for`.
  ([Authorization](#authorization-and-capabilities), [SDK](#sdk-and-bindings))
- **Error enums** (matched exhaustively, so every added or removed variant breaks a `match`):
  `ProtocolError`, `WireError`, `PeerError`, `StoreError`, `CasError`, `TreeError`,
  `entity_content::VerifyError`, `VerifyCertError`, `QuorumError`, `CompareError`, `ForwardOutcome`,
  `ContentRemoveOutcome`. ([Error enums](#error-enums))
- **Storage traits:** `ContentStore::get` is removed and `load`/`header` are required; the write pipeline
  is a separate trait with awaited writes only; the consumer hooks are awaited only.
  ([Storage](#storage-contract-and-backends), [Write pipeline](#write-pipeline-and-write-scopes))
- **Query indexes:** `SqliteQueryIndexes::new` takes the `SqliteStore` it indexes, so its rows commit in the
  same transaction as the bindings. ([Storage](#storage-contract-and-backends))
- **Browser stores:** IndexedDB is on-disk format version 2 and cannot be rolled back; OPFS writes a new
  journal record. ([Upgrade notes](#upgrade-notes), [Storage](#storage-contract-and-backends))
- **Wire:** an EXECUTE_RESPONSE no longer also carries its result in `included`.
  ([Requests and responses](#requests-responses-and-the-receive-boundary))
- **Wire:** `fetch-entities` and content `get` list what did not fit the frame budget in `deferred`,
  never in `missing`, and an entity too large for the connection in `too_large`.
  ([Revision](#revision-tree-and-history))
- **Reads that fail are errors:** across every handler, a stored record that cannot be read is
  `500 storage_error`, never treated as absent; many functions became `async`.
  ([Reads](#reads-that-wait-and-fail))
- **SDK:** the synchronous writes are removed; `put`/`put_cas` return a `WriteOutcome`; several reads and
  `content_remove` are `async`. ([SDK](#sdk-and-bindings))
- **Compute:** `store` is an awaited pipeline write; `EvalContext` gains fields and cannot be built with a
  struct literal; a closure the request names reads only bindings it supplied or may read
  (`scope_unreachable` otherwise); a program node is read only when it was supplied, made by the evaluation,
  sealed at install, or bound where the evaluation's authority may `get` it (`not_found` otherwise), so an
  entity-native handler's grant must cover its own program. ([Compute](#compute),
  [Upgrade notes](#upgrade-notes))
- **Continuation:** `install` takes its `dispatch_capability` only from the request's `included`; one merely
  held is `404 dispatch_capability_not_found`. ([Authorization](#authorization-and-capabilities))
- **Local files:** a content-mode `write` takes its blob only from the request's `included` or from
  `system/content` where the caller may `get` it; one merely held is `404 content_not_found`.
  ([Authorization](#authorization-and-capabilities))
- **Local files:** the reverse write puts a file on disk only when its blob was carried in the tree write
  that placed it, or is in `system/content` where that write's caller may `get` it. A blob merely held
  is not written. `ExecutionContext` gains the public field `writer`.
  ([Authorization](#authorization-and-capabilities))
- **Revision:** prefixes are absolute everywhere, and `/` now means every namespace this peer holds.
  ([Revision](#revision-tree-and-history))
- **Revision:** `checkout`, `merge`, `cherry-pick` and `revert` check the caller's `put` on every path they
  bind, before any write; a caller without it is `403 capability_denied` and nothing moves.
  ([Revision](#revision-tree-and-history))
- **Revision:** a version, snapshot or base hash the caller names is admitted only from the named prefix's
  history (its head, branches and tags), read by a caller with tree `get` on the prefix itself; otherwise the
  answer is the one a hash not held gets. Several `status`/`code` pairs changed (`version_not_found`,
  `snapshot_not_found`, `base_not_found`, `branch_not_found`; `base_not_a_version` is gone); `fetch`,
  `fetch-diff`, `log`, `diff`, `find-ancestor`, `status` and `branch`/`tag` `list` are `403` without that
  `get`; `diff` and `status` leave out every path the caller may not `get`; `find-ancestor` requires
  `prefix`; every writing operation that serves no principal is `403`.
  ([Revision](#revision-tree-and-history))
- **Identity, quorum, attestation, signatures:** `system/signature` loses `algorithm`; `keep` is the one
  way to store a signature; many identity and quorum answers changed.
  ([Signatures and identity](#signatures-attestation-quorum-and-identity))
- **Relay:** each hop is gated, and a hop the next relay refuses is `403`, not `200 forwarded`.
  ([Relay](#relay-and-handshake-advertisement))
- **Relayed delivery:** a carried request deposited in an inbox is executed by carried admission and
  answered `202`, where it was filed and answered `200`; the terminal relay hop to a destination that
  declares an inbox is a `system/inbox:receive` the relay authors. `HandlerContext` gains a field.
  ([Relay](#relay-and-handshake-advertisement))
- **Published type descriptors:** ten added, three removed, several changed.
  ([Descriptors](#published-type-descriptors))
- **Liveness records:** a starting peer rewrites every `connected`/`suspect` peer status as `disconnected`
  and removes every `system/connection` entry; a closed session's record is removed, never rewritten
  `closed`. ([Peer start](#peer-start-network-and-handler-registration))
- **Network:** overlapping `maintain-peer` calls for one peer answer as one-at-a-time calls; a waiter on a
  failed first connection is `502`, not `200`. ([Peer start](#peer-start-network-and-handler-registration))

### Upgrade notes

**Peers.** A peer of this release and a 0.10.0 peer cannot complete a handshake. Upgrade every peer that
talks to another together.

**Tokens.** A root capability is now honoured only while this peer holds its issuance record at
`system/capability/issued/{hex(hash)}`. 0.10.0 wrote no such records, so after an in-place upgrade:
- **Refused** (`403 capability_denied`): every token 0.10.0 issued and handed out — `authenticate` and
  `renew` tokens, reciprocal grants, `request` tokens, deliver tokens, role-derived and identity controller
  capabilities, and the SDK's chain and delivery capabilities. Holders re-authenticate, and anything that
  stored such a token must obtain a new one.
- **Re-recorded at boot:** each handler's own grant (`system/capability/grants/*`). A grant whose record
  this boot cannot write, or whose body it cannot read, fails the start.
- **Re-minted at build:** the SDK's owner self-capability. A stored one without a record is replaced by a
  new token, which is recorded.
- A revoked token stays revoked: a record never un-revokes.

**Subscriptions.** A stored subscription is re-armed at start only when it names the capability its
subscriber presented (`subscriber_capability`). 0.10.0 stored none, so after an in-place upgrade no
existing subscription is re-armed: each subscriber subscribes again. A subscription made by a dispatch
that serves no principal is live until the next start and is not re-armed after it. A stored subscription
must also name its disclosure level (`disclosure`), which earlier builds of this release did not write; such
a record is not re-armed either.

**IndexedDB: roll forward only.** The IndexedDB store's on-disk format is version 2: one database whose
headers commit in the same transaction as their entities. A 0.10.0 database is upgraded in place on first
open. **A rollback is not supported.** A 0.10.0 build cannot open a version-2 database (the browser refuses
it with `VersionError`), so it boots that profile empty. This release ships the format change and the
check that refuses a newer format (`idb::IDB_VERSION`, `idb::stored_version`) together. The refusal
protects against a *later* format, not against going back to 0.10.0. Export anything you need before
upgrading if you may have to roll back.

**OPFS: removes are now saved.** In 0.10.0 an OPFS remove was in memory only, and the entity came back on
the next start. The journal now writes a remove record (record version 2) to `entities.log`. 0.10.0 does
not understand that record and skips it, so after a rollback every entity removed under this release
reappears. `entities.log` put records and `locations.log` are unchanged.

**Web Worker.** The worker protocol is version 16 (0.10.0 was 12). The host page and the worker must come
from the same build.

**Configuration.**
- `PeerConfig.durability_policy` and `PeerBuilder::durability_policy` are gone. Remove them.
- `--accept-tls13` defaults to **on** and `--accept-plain` to **off** (`PeerConfig.accept_tls13`,
  `accept_plain`).
- A revision or tracking prefix of `/` now means every namespace this peer holds. To keep 0.10.0's meaning
  (this peer's own subtree), write `/{peer_id}/`. A prefix that does not end in `/` is refused. A tracked
  root's head is stored at `system/tree/root/{absolute prefix}`, so `project/` is now
  `system/tree/root/{peer_id}/project`.
- Handlers you register or compile: one that relied on the default self-grant must now declare its scope
  (`requested_scope`/`internal_scope`), or it is refused at its first impure operation.

**Compute programs.** A program evaluated for a caller other than the peer itself needs every node it
reaches by hash to be supplied or readable:
- **`eval` from a remote caller:** carry the program's nodes in `included`, or bind each one at a path the
  caller's capability may `get`.
- **Entity-native handlers:** the handler's grant must cover `system/tree` `get` on a path binding each node
  of its program, operands included. A grant that names only the expression path now evaluates to
  `compute/error{not_found}`.
- **Installed subgraphs:** the installation grant must cover a path binding each node of the program. Bind
  the nodes in the tree, not only in the content store.

**Transports.** Dial over `tcp`, `websocket` or a reliable ordered data channel. An `http` dial now fails
with `PeerError::ConnectionError`.

### Session and handshake

#### Breaking

**Breaking: yes. A connect declaration of the wrong type is refused.** An `authenticate` whose `protocols`,
`hash_formats` or `key_types` is not an array of strings, or whose `key_type` is not a string, is `400
invalid_request`. A wrong-typed list read as an empty one, which intersects nothing, and a wrong-typed
`key_type` read as `"ed25519"`. A null member is absent. An initiator refuses a responder's first frame of
that shape the same way.

**Breaking: yes. Before a session is established, only an `authenticate` is answered.** A frame is an
`authenticate` when its `uri` and `operation` say so. Every other frame received before establishment
ends the session with no byte, neither a refusal nor a `CLOSE`: a request at any other path (it was `401
authentication_failed`, or `400 invalid_request` for a foreign namespace), a response root, a connect
operation other than `authenticate` (an unimplemented one was `501 unsupported_operation`), a frame that
does not decode, and a truncated frame. A frame past the size bound or the nesting-depth bound ends the
session with no byte whatever it is, an `authenticate` included, because neither can be judged after its
`uri` and `operation` are read. An `authenticate` that fails the receive boundary is still answered `400
invalid_request` with no `request`. On an established session nothing changes. **The declared nesting
bound is 64**, §4.10(d)'s recommended default, counted over array, map and tag heads with the outermost
item at depth 1; it was an undeclared 128. API: `entity_wire::is_nesting_bound_error` (new).

**Breaking: yes. A responder enforces the pre-authentication bounds of `ENTITY-CORE-PROTOCOL` §4.10 (e)
to (h), and a refused `authenticate` is drained before the transport closes.** Before, none of the four was
enforced. Each one now ends the session with no byte:
- **(g):** more than 64 KiB received before establishment. The count runs from the session's first byte, the
  channel binding's exchange included, through the end of the first `authenticate` and the protection after
  it in the unit its binding reads whole. That unit is the transport message under `ecs` and `plain` and the
  TLS record under `tls13`. What that unit carries after the `authenticate` is not counted.
- **(f):** no `authenticate` read within 10 s of accept.
- **(e):** more than 256 sessions whose initiator is not yet authenticated. The oldest is dropped.
- **(h):** more than 1000 handshakes begun in one second, or more than 200 from one source (an IPv4 address,
  or an IPv6 /64). A `connect:renew` counts against the same bound, and past it is answered `429
  rate_limited`.

Until the `authenticate` is decided, a responder holds no input past that unit.

A refused `authenticate` is answered, then the responder sends `CLOSE`, then it reads and discards. The drain
ends at the initiator's `CLOSE`, at the transport's end, at a message that fails to open, or when (e) drops the
session. **A refused session ends within 10 s of the decision to refuse it**, the refusal's write and the
`CLOSE`'s included, so an initiator that never reads cannot hold it open. Before, the transport closed right after the `CLOSE` with the initiator's input
unread, and over TCP the reset that followed could destroy the refusal. API: `entity_peer::preauth` (new: the
declared bounds, `PreauthGauge`, `PreauthSlots`, `HandshakeRate`, `source_key`); `PeerShared::preauth_slots`
and `PeerShared::handshake_rate` (new public fields).

- **The wire surface is authored under the connection's negotiated hash format, not the peer's home format**
  (`ENTITY-CORE-PROTOCOL` §4.5a items 1 and 1b). A SHA-384 peer that negotiates down to SHA-256 now hashes
  the EXECUTE and EXECUTE_RESPONSE roots it sends, and the signatures over them, under SHA-256. Before, it
  used SHA-384, and a responder that enforces §4.7 refused its `authenticate`. The `authenticate` EXECUTE
  root is hashed under SHA-256, as its parameters already were. Before negotiation, `Connection` uses
  SHA-256 (it used the home format). An `authenticate` whose root is hashed under a supported format other
  than SHA-256 is now refused `400 invalid_request`. Before, only its parameters were checked. Results and
  other content keep their own format. API: `entity_protocol::sign_response`,
  `build_connect_execute`, `build_connect_execute_at`, `remote::build_authenticated_execute` and
  `build_authenticated_execute_with` take a format argument; `RemoteEndpoint` requires
  `active_hash_format()`; `InboundReentryEndpoint::new` takes the session's format; `SignatureData` gains
  `to_entity_with_format`. **Breaking: yes** (wire, between SHA-384 peers and SHA-256 counterparts; API).

- **An acceptor carries the reciprocal reentry grant's proof when it wields it** (`EXTENSION-SIGNALING`,
  step 1 of two): the grant, the granter's signature over it and the granter identity ride in every request
  it originates over that connection, instead of the grant's hash alone. A granter still resolves a grant
  sent by reference. `RemoteEndpoint::set_originating_capability` takes the proof as a second argument.
  **Breaking: yes** (trait signature).

**Breaking: yes.** The connection handshake follows `ENTITY-CORE-PROTOCOL` §4.0–§4.7 as of 0.8.3.26 and
later:
- **Every connection begins with a key exchange (`ecs`), and no frame crosses it in the clear.** The new
  `entity-session` crate (`core/session`) is the channel: bytes in, bytes out, no I/O.
- **The responder speaks first.** Right after the exchange it sends a frame rooted at its `hello`, with its
  `system/peer`, its session proof and the signature. The initiator answers with `authenticate`. A
  responder no longer receives a `hello`.
- **The nonce is gone.** `HelloData.nonce`, `AuthenticateData.nonce` and
  `Connection::{local_nonce, remote_nonce}` are removed, and so is `ProtocolError::InvalidNonce`.
  `invalid_nonce` and `connection_sequence_error` are no longer emitted. A second `authenticate` on an
  established session is `409 connection_already_established`.
- **The session proof names the binding it ran over and covers the peer's declarations** (`channel` and
  `declarations`), on every binding. A proof without them is refused. `AuthenticateData` now carries
  `protocols`, `hash_formats`, `key_types`, `timestamp` and `grant`.
- **`hello.timestamp` is required** (`HelloData.timestamp` is `u64`, was `Option<u64>`).
- **A present `authenticate.grant` is the bare record `{token}`**, or `400 invalid_request`. The all-zero
  token is refused.
- **An `authenticate` with more than one session proof is `401 authentication_failed`.** A responder's
  first frame with more than one `system/peer` is accepted: any candidate that satisfies identity, key type
  and signature passes, and the session records that candidate.
- **The `http` transport cannot establish a session**, because §4.0 needs an ordered byte stream and
  `EXTENSION-NETWORK` does not yet say how the key exchange crosses stateless POSTs. `connect` over `http`
  returns `PeerError::ConnectionError`.
- `Connection` gains `binding`, `channel` and `remote_identity`.

**Breaking: yes.** Connect-operation refusals:
- An unimplemented connect operation is `501 unsupported_operation` in any state (was
  `400 invalid_request`).
- A `peer_id` whose `hash_type` this peer does not implement is `400 unsupported_key_type` (was
  `400 invalid_request`). New variant `ProtocolError::UnsupportedHashType`.
- The refusal order is structure, then `protocols`, then `hash_formats`, then key types. An input failing
  several now gets the first of these.
- A connect EXECUTE carrying `author`, `capability`, `audience` or `expires_at` is
  `400 invalid_request`; any other member is ignored, `once` included. This peer sends its own connect operations (including `ping`) bare.

**Breaking: yes.** `TcpProfileData` and `HttpProfileData` gain a public `channel` field (§3.13), so a
struct literal needs it.

#### Added

- **All three §4.0a channel bindings are served** on one listener, which reads the binding off the first
  three bytes: `ecs` (always), `tls13` (`--accept-tls13`, default on) and `plain` (`--accept-plain`,
  default off; setting it is the operator's consent). `PeerBuilder::{accept_tls13, accept_plain}`. The
  `tls13` feature of `entity-peer` is on by default; it does not build for wasm32.
  - `tls13`: TLS 1.3 with `X25519MLKEM768` only, ALPN `entity-core/1` required, no PSK (no resumption, no
    0-RTT), a self-signed certificate that is never read for identity, and the binding value from the
    RFC 9266 exporter.
  - `plain`: no channel protection. Identity, declarations, authority and every response stay signed, and
    an authored request served over it must carry `expires_at`.
- **A dial names its binding** (`plain://host:port`, `tls13://host:port`, none meaning `ecs`) and never
  falls back. A published profile's `channel` is the binding the dial speaks; an unregistered one is
  refused, not dialed over `ecs`. `RemoteEndpoint::channel()` (defaulted).
- **Closing a session** (§4.0 *Close*): `Peer::begin_close()` and `is_closing()`. After it, a new EXECUTE
  is `503 session_closing`, placed after *session not established* and above member types. A caller learns
  which fact it has: a `CLOSE` received over a secure binding means its request was **not admitted**
  (`PeerError::NotAdmitted`, safe to resend under a new `request_id`); a truncation, or a `CLOSE` over a
  binding that is not secure, leaves the outcome **unknown** (`PeerError::ConnectionBroken`).
- **`connect:renew`**: `Peer::renew`, `PeerContext::renew`.
- The test vectors `test-vectors/v1/plain-binding-vectors.json`, `tls13-exporter-vectors.json` and
  `session-vectors-keystone-r14.json` are vendored and driven.

#### Changed

- **Keepalive runs at both ends of a connection.** The accepting end pings only an initiator that has shown
  it accepts inbound requests (its first `connect:ping`); a ping to a dial-only client would corrupt its
  next read. Sleeps are jittered within `[0.75 × interval, interval]`, and the detection bound is 150 s at
  the defaults.

#### Fixed

- **A handshake mint that fails leaves the state it found.** A failed write while minting a session token
  (at `authenticate`, `renew` or the dialer's grant) left the token it replaced revoked, or the new token's
  issuance record bound. The replaced token is now revoked last, and on any failure the session slot is put
  back as it was read and the new token's record is dropped.
- **Concurrent handshakes for one identity leave one live token.** Recording a fresh handshake token
  revokes the one it replaces in the same step (core `PROPOSAL-POST-0.8.3.39-B` B1): the session record
  naming the live token is now read, revoked against, written and committed under one per-record lock,
  so two `authenticate` exchanges racing no longer both keep their tokens. Evidence: entity-core-go's
  `security.handshake_tokens_from_concurrent_authenticates_leave_one_live`, PASS 10 of 10.
- **A dispatch refused before sending no longer drops a live connection.** New variant
  `PeerError::NoOriginatingAuthority`. A dispatch over a connection holding no authority granted by the
  remote failed as a `ConnectionError`, so the peer evicted the connection and marked the remote
  `suspect`. The connection and the remote's liveness are now left alone. **Breaking: yes.**
- **A dial into a counterpart that stops answering ends.** Opening a connection — the transport connect
  and the handshake over it — now completes or fails within `remote::DEFAULT_ESTABLISH_TIMEOUT` (10 s,
  new; this peer's declared establishment bound), on every road that dials: a dispatch's lazy dial, `connect_to`, the handshake after a traversal,
  and `perform_connect*`. Before, a counterpart that accepted the connection and never answered held the
  dial forever, and every later dispatch to that peer waited behind it on the per-peer dial gate. A
  dispatch queued behind a dial that fails now fails with it, rather than starting a dial of its own; a
  dispatch that arrives after the failure dials again. The error is the existing
  `PeerError::ConnectionError`.
- **A frame is written in one call**, so it is one transport message. Each frame used to cross as two, the
  first carrying only the length prefix. Receive behaviour is unchanged.

### Requests, responses and the receive boundary

#### Breaking

**Breaking: yes. A present `expected_hash` is always a condition, and the zero hash has one spelling.**
`tree:put` reads a present `expected_hash: null` as CAS-create, as it reads the zero hash: `409
hash_mismatch` at a bound path, the binding unchanged. It was read as absent, an unconditional overwrite,
which is what the subscription mirror recipe sends on a created event. The zero hash is exactly `0x00`
followed by 32 zero bytes; an `expected_hash` that does not decode as a hash (an empty string, `h'00'`, a
wrong width) is `400 invalid_params`, and one under a format this peer does not run is `400
unsupported_content_hash_format`. A hash that is a format code with no digest (`h'02'`) does not decode,
whatever the code, so it is malformed everywhere this peer reads one (`400 invalid_request` on a `put`'s
entity and at the receive boundary), never `unsupported_content_hash_format`. An `authenticate` whose
`grant.token` is the zero hash now establishes: nothing at `authenticate` resolves the token, and the
grant confers nothing. API: `entity_hash::Hash::from_bytes` returns `HashError::InvalidFormat` for a
format code with no digest.

**Breaking: yes.** Requests (§4.2a, §5.2):
- **An EXECUTE carrying `author` must carry `audience`**, and a peer refuses one that does not name it:
  `400 invalid_request`, at the address gate. Absent is refused the same as foreign. This peer now emits
  `audience` on every authored EXECUTE. `ExecuteFields` gains `audience` and `expires_at`.
  `entity_peer::remote::build_authenticated_execute` takes a required `audience: &str` after `uri`.
- **A session carries any authored request**, verified on its own signature, `audience` and capability
  chain, whoever sent it.
- **An unprotected request must carry `expires_at`.** Over a binding that is not secure, an authored
  request without one is refused at the structure step. **An expired request is `403 request_expired`**,
  checked right after the signature. New variant `ProtocolError::RequestExpired`.
- **`once` is not a core member** (0.8.3.40): on any EXECUTE it is an unknown member and is ignored.
- `request_id` is 16 random bytes per call (it was a per-connection counter that restarted).

**Breaking: yes.** Responses (§3a, §3.3):
- **Every response is signed by its responder** and carries `request`.
- **`request` names the whole envelope**, not the root entity: SHA-256 over the ECF array of the root's
  `content_hash` followed by every `included` key in `ENTITY-CBOR-ENCODING` §1.3 order, as a `system/hash`
  under format code `0x00`. A caller that matched on the root's content hash will reject every response.
- **A responder issues `request` only when it can show the name identifies the envelope** (canonical
  encoding, a closed wrapper, a root that is an entity, every carried hash binding). Otherwise it is absent,
  and a response with no `request` ends nothing: the caller discards it and the request stays outstanding
  until its deadline.
- **Correlating a response by `request_id` alone is removed**, in both directions.
- A response that fails these checks is discarded and counted. New: `entity_protocol::ResponseRejection`
  (`BadSignature`, `NoName`, `Unsigned`, `WrongRequest`). `ParsedResponse` gains `request` and
  `root_content_hash` and loses `durability`. New: `entity_wire::{envelope_name, envelope_name_from_parts,
  established_envelope_name, decode_content_envelope}`, `entity_hash::Hash::sha256_over_bytes`.
- **A response-typed frame that fails the receive boundary is discarded, never answered**
  (`PeerShared::discarded_response_frames`). Answering it reflected a refusal at its sender.

**Breaking: yes.** The receive boundary:
- **A frame's envelope wrapper is closed.** The envelope map carries `root` and, only when it has entries,
  `included`; the root and each `included` value carry `type`, `data` and `content_hash`. Anything else,
  including `included: {}`, is `400 invalid_request` with no `request`. An envelope held inside a `data`
  field stays open to unknown fields. New variant `WireError::ClosedWrapper`.
- **Non-canonical ECF is `400 non_canonical_ecf`**: a non-minimal integer, an indefinite length, map keys
  out of order, a duplicate key, a non-shortest float, an undefined or unassigned simple value. New variant
  `WireError::NonCanonicalEcf`.
- **A `content_hash` or `included` key under a format code this peer does not run is
  `400 unsupported_content_hash_format`** (was `400 invalid_request`). Bytes that do not decode as a
  `system/hash` stay `400 invalid_request`. New variant `WireError::UnsupportedContentHashFormat`.
- **The boundary is cause-major:** each cause runs over every entity and hash before the next, so the
  sender cannot choose the code by ordering entries. The root's `content_hash` binding is checked at the
  boundary: a frame failing it and member types answers `400 hash_mismatch`. New variant
  `WireError::RootHashMismatch`.
- **Member types (§5.2's first step) are checked**, on `authenticate` too: a mistyped `uri`, `resource` or
  `audience`, `targets: []`, `request_id: ""`, or a `params` whose hash does not bind is refused. Only
  §3.2's members are judged; an extension's member is never a core `400`.
- **The order is §5.2's:** resource admission (`400 invalid_path`), then handler resolution (`404`), then
  scope (`403`); operation-existence (`501 unsupported_operation`) is the last step before the handler.
- **Resource admission** is `400 invalid_path` (was `400 invalid_resource_path`). It covers `exclude` too,
  tests §1.4's rules on the normalized entry, and refuses C0 control characters and DEL in a path (not
  C1). `entity:///x` is `400 invalid_path`. The scheme is not a path segment: `entity://{peer}/x` is
  admitted. New: `EntityUri::normalize`, `entity_entity::path_rules_hold`.
- A `get` with no `resource` is checked on the root, and answers what `targets: [""]` answers.
- A refusal that read no `request_id` carries `""`.
- **Published descriptors follow the spec's blocks** (four rows ruled against every implementation):
  `system/peer` has no `peer_id` field; `system/delivery-spec` `operation` is optional; `compute/error`
  `message` is optional; `system/protocol/execute/response` gains the optional `budget_consumed`. No entity
  changes: each is the published type only.
- **A delivery spec with no `operation` delivers to `receive`.** A continuation's `deliver_to` or
  `on_error` without one dispatched an empty operation. The Godot `execute_async_with_options` takes an
  empty `deliver_to_operation` as `receive` instead of refusing it.
- **An EXECUTE_RESPONSE carries its result inline only.** It also put the result entity in the envelope's
  `included`, so every response carried its result twice; a response near the frame maximum went out over
  it and the receiver refused the frame. The outer `included` holds only what the handler put there and the
  response signature (core §3.1). **Breaking: yes** (wire): a consumer that read a response's result from
  `included` must read `result`.
- An envelope's own signature over its root is not ingested.

#### Added

- The conformance scaffold's `system/validate/dispatch-outbound` (`--validate`) accepts
  `reentry_ancestors`: a presented credential's parent links, up to its root, so a delegated chain can be
  presented. Supplied without the rest of the authority set it is `400 invalid_params`.

### Authorization and capabilities

#### Breaking

**Breaking: yes. A path check skips a grant entry whose `constraints` the target handler does not
declare, as dispatch already did.** A listing, and every check of a path a caller named, read every
readable grant entry, so an entry the dispatcher skipped as unenforceable still admitted a path in a
listing. It is skipped there too; its siblings are unaffected.

**Breaking: yes. A capability chain's addresses answer in one order, and a hash under a format this peer
does not run is refused by name where it is resolved.** An `author` or `capability` under such a format is
`400 unsupported_content_hash_format`, at the signature step and the chain step respectively; it was `400
invalid_request` at member types, which now passes any hash that decodes. The leaf's `grantee` is judged
before anything is resolved: absent, not decodable or the zero hash is `401 unresolvable_grantee`, under an
unrun format the named `400`, not the author `403 capability_denied`. A link's `parent` under an unrun
format is the named `400` where collection reaches it, and a `parent` that does not decode is `403
capability_denied`; it was read as no parent, which made the link a root. These inputs answered `400
verification_failed` before. API: `entity_protocol::ChainWalkError` gains `UnsupportedContentHashFormat(u8)`.

**Breaking: yes. Every address inside a capability chain is tested for its format, whatever else the chain
does.** A single-signature `granter` (the leaf's included), an interior `grantee` and every signer a
multi-signature root lists are `400 unsupported_content_hash_format` when they are under a format this peer
does not run, even when the other signers already meet the threshold. They were read as undecodable links,
`403 capability_denied`. The test follows collection and the `minted_under` refusal, so an unreachable
link or a `minted_under` still answers first. `entity_protocol::collect_authority_chain` refuses such a chain
with `ChainWalkError::UnsupportedContentHashFormat` once the walk completes.

**Breaking: yes. A multi-signature root counts only the signatures the request carries.** The count also
read each signer's signature pointer in this peer's store, so a co-signature kept here satisfied the
threshold without being presented. A request now carries every co-signature it relies on, this peer's own
included. Verifying a capability this peer stored for later still reads what was stored.

**Breaking: yes. A link dated in the future is refused at the validity step.** A link whose `created_at` is
later than now plus the clock tolerance is `403 capability_not_yet_valid`, decided with the other validity
tests, after the chain's structure and the scope check. It was decided before the chain's signatures, so a
link that also failed one of those, or a request outside the grant's scope, answered
`capability_not_yet_valid` rather than `403 capability_denied`. A sender measuring a credential its
target minted still does not apply it.

**Breaking: yes. A grant or policy entry minted at a caller's request lives only while the caller's stored
chain does.** A handler's grant and a capability policy entry (and IDENTITY's peer configuration) that name
the caller's token in `minted_under` are checked against the chain stored with them: every link still held,
none revoked, every link inside its validity interval, and the root's issuance record held. Only the named
token's own interval and the chain's revocation were checked before. A refusal is `403 permission_denied`
for a handler grant; a dead policy entry still matches and grants nothing. API: `entity_protocol` gains
`persisted_chain_async` and `PersistedChain`.

**Breaking: yes. An embedded capability's chain is what the request carries.** Continuation `install`
(`dispatch_capability`), `subscribe` (`deliver_token`) and compute's install audit (a literal
`compute/apply` capability) read the capability's chain, a multi-signature writer's identity and the
signatures over its links from the request's `included`, and from nowhere else. Before, a link missing from
the request was looked up in the peer's store, so `403 embedded_cap_unauthorized` against `404
chain_unreachable` told a writer whether the peer held a chain under a hash the writer named. A link the
request does not carry is now `404 chain_unreachable` whatever the store holds, and a stored link that
cannot be read is no longer a `500` here, because it is not read. `subscribe`'s check that the deliver token
was minted for this peer reads the same way, except for this peer's own identity, which it reads from its own store. A writer that installs or subscribes again carries its chain
again. Authority a handler stored for its own later dispatch is unchanged. API:
- `entity_protocol::check_creator_authority(cap_hash, identity, included)`: the `resolve` parameter is
  removed.

**Breaking: yes. A root capability this peer signed is honoured only while it holds the root's issuance
record.** Every root this peer signs is recorded at `system/capability/issued/{hex(hash)}` before it leaves
the peer: `authenticate` and `renew` tokens, the reciprocal grant, `request` tokens, deliver tokens,
role-derived and controller capabilities, handler grants, and the SDK's owner, chain and delivery
capabilities. If the record cannot be written, the operation fails and delivers nothing (`500
storage_error` or `507 storage_full`). A peer that keeps its key and loses its tree honours nothing it
issued before. A cached handshake token is handed back only while its record is held. **The record is
checked as its own step, immediately after revocation of every link**, so a revoked root answers `403
capability_revoked`, an expired chain `403 capability_expired` and a request outside the root's scope
scope's `403 capability_denied`, whether or not the record is held; an unrecorded root that passes every
earlier step is `403 capability_denied`. A record that cannot be read is `500 storage_error` at that step,
and is never read for a request an earlier step refuses. A serving peer drops the record of a root expired
past `expires_at` plus its clock-skew allowance, at start and every ten minutes; a root with no
`expires_at` keeps its record. API:
- `entity_protocol::VerifyContext` is `{ local: LocalPeer, author_deadline }`; `local_peer_id` and
  `supports_revocation` are removed. New: `LocalPeer::new(peer_id, identity, Issuance)`, where
  `Issuance` is `Issuance::Records` (a root this peer signed owes its record) or
  `Issuance::TheFramePeers`.
- New: `entity_protocol::IssuanceStep` (`#[must_use]`), the record step a verified chain owes, discharged
  with `IssuanceStep::discharge_record(&view)` after validity and revocation. `verify_capability_chain`
  and `verify_capability_chain_structure` return `Result<IssuanceStep, ProtocolError>`;
  `PendingChecks::discharge` returns the `IssuanceStep`; `verify_request_judging` returns
  `(VerifiedRequest, IssuanceStep)`. `verify_request_with_ctx` runs the record step itself;
  `verify_request` does not (it is the chain step alone). New provided method
  `RevocationView::holds_issuance_record`.
- New variants `ProtocolError::NoIssuanceRecord` (`403 capability_denied`) and `PeerError::Storage`.
- **Wire: `system/capability/token` gains an optional `nonce`** (`primitive/bytes`), and its published
  type descriptor changes with it. Every token this peer mints at runtime — a root or a link it delegates
  itself: handshake and reciprocal tokens, `request` and `delegate` tokens, deliver tokens, role-derived
  and controller capabilities, `register`'s grant, and the SDK's chain, delivery and handler grants —
  carries 16 bytes from the operating system's random source, chosen by the minter and never by a
  request. Two mints with equal fields are now two tokens with two records, and a root minted after a
  restart never reproduces a revoked one's bytes. Configured authority re-issued at every start (handler
  self-grants, the SDK's owner capability) carries none. A decoded token keeps the nonce it carried. The
  handshake's re-mint loop draws a new nonce for a candidate a marker names, instead of stepping
  `created_at`, and still refuses after eight. API: `CapabilityToken` gains the public field
  `nonce: Option<Nonce>` (every struct literal must name it); new `entity_capability::Nonce`
  (`fresh`, `from_wire`, `as_bytes`, `LEN`) and `entity_crypto::random_bytes`.
- New: `entity_handler::{record_issuance_async, drop_issuance_record_async,
  holds_issuance_record_async, sweep_expired_issuance_records_async, IssuanceSweep}`.

**Breaking: yes. Revocation** (§5.1):
- **`is_revoked` checks every link's marker**, not only the root's. A revoked delegated or intermediate
  link is refused. A missing or rebound path is no longer evidence either way.
- `VerifyContext.supports_revocation` and its opt-out are removed.
- **Every operation that revokes writes a marker**: `revoke`, ROLE's unassign, exclude and re-derive, and
  IDENTITY's cascade. An exclusion that arrives by sync revokes the excluded peer's role tokens. Re-deriving
  one role revokes only that role's token. Two role tokens minted with equal terms in one millisecond are
  no longer one token. `RoleExclusionSweepHook::new` takes the peer's identity hash.
- `revoke` answers the marker it wrote.

**Breaking: yes. Handler grants** (§6.6, §6.8):
- **There is no default self-grant.** A handler receives exactly the scope it declares (the manifest's
  `requested_scope` or `internal_scope`, else none). **`Handler::internal_scope()` returning `None` now
  means an empty grant**, where it used to mean an unrestricted one; the signature did not change, so a
  handler relying on the old default compiles and is refused at its first impure operation.
- New: `Handler::max_scope()` (a compiled handler's serve bound) and `Handler::constraint_keys()`.
- **A handler whose own grant is missing or fails validation is `403 permission_denied` and is not
  dispatched**, compiled handlers included. A handler with no runnable body is `501 unsupported_operation`,
  after the permission and grant checks (was `404 handler_not_found`).
- A handler-level path check is either for a principal it serves (`HandlerContext::check_caller_path`,
  bounded by the serve bound) or on its own behalf (`check_own_behalf_path`). `HandlerContext` gains
  `serve_bound`, `principal_capability` and `peer_root`.

**Breaking: yes. Restrictions and grants:**
- **A restriction a verifier does not understand denies.** An unknown key in `delegation_caveats` denies
  the whole link; an unknown key in a grant entry's `constraints` makes that entry unreadable for that
  handler, and the next entry is tried. A handler declares the constraint keys it enforces.
  `DelegationCaveats` gains `unknown_keys`; `GrantEntry` gains `readable`.
- **A grant set that is null, absent or empty authorizes nothing: `403 capability_denied`** (was
  `400 verification_failed`). A `grants` that is not a list is still malformed.
- **A dead capability policy entry matches and grants nothing.** An expired entry, or one whose parent is
  expired or revoked, no longer falls through to the wider `default` entry.
- **A link with no `expires_at` under an expiring parent is refused.**
- **`minted_under`:** `CapabilityToken` and `CapabilityChainFields` gain `minted_under`. A presented
  capability carrying it is `403 capability_denied`. `register` and `configure` at a caller's request are
  bounded in scope, time and revocation by the caller's token.
- **A multi-granter root is valid at one peer.** `MultiGranter` gains `audience`, which is required, must
  be a member of `signers` and must equal the local peer.
- **A chain-link signature refusal is `403 capability_denied`** (was `403 missing_signature` or
  `403 invalid_signature`).
- **Any verifying signature by the named signer suffices.** A planted signature that does not verify no
  longer hides one that does, at every signature check (the request, chain links, multi-signature
  constituents, the session proof, grant acceptance, `deliver_to`, ATTESTATION and QUORUM). The lookups
  return every candidate: `entity_entity::{signatures_by_signer, signatures_for_target}` and
  `entity_handler::any_signature_verifies`. Removed: `entity_entity::{find_signature_for_target,
  find_signature_by_signer}`, `Envelope::find_signature_for`. The same applies one step above a signature:
  where several `system/peer` entities derive the same peer id, every candidate is tried.
- **Every `403` from compute's `install` is `capability_denied`** (was `permission_denied`).
- A continuation `deliver_to` whose path or operation contains `*` is `403 scope_exceeds_authority` at
  install (`entity_capability::deliver_to_names_a_pattern`). A result deliver token names exactly one
  handler, path and operation.
- **A continuation `install` accepts its `dispatch_capability` only when the request carries it** in
  `included` (`EXTENSION-CONTINUATION` §3.2 step 4; core §6.5, *a capability named only by hash is not
  presented*). A capability this peer merely holds is answered **`404 dispatch_capability_not_found`**,
  exactly as one it does not hold, before the chain is walked, and nothing is installed. Install used to
  find it in the store: a writer in its chain installed a continuation under it, and one outside it got
  `403 embedded_cap_unauthorized`. An unheld `dispatch_capability` was `404 chain_unreachable`. The SDK's
  `ContinuationOps::install` and `follow` now carry the capability they name.
- **No path family is refused to a grant that covers it.** What a caller may do at a path is what its
  capability grants there, read the one way every grant is read. A `subscribe` on a pattern under
  `system/capability/`, `system/runtime/` or `system/continuation/` used to be refused `403 sensitive_path`
  unless the caller's chain was *operator-class* (rooted at this peer's identity, every link naming the
  pattern literally, with no wildcard). That check is withdrawn from the specifications and removed here:
  such a subscription is authorized by the capability's grant over its pattern, like any other, and a
  grant that does not cover it is refused `403 capability_denied`. To keep a wide grant out of those
  families, exclude them in the grant (`resources: {include: ["*"], exclude: ["system/capability/*"]}`),
  which every delegate inherits. `sensitive_path` is no longer emitted. **Breaking: yes** (behaviour and
  API). Removed: `entity_protocol::is_operator_class_for`, `entity_sdk::PeerContext::is_operator_class_for`
  and the Godot method `EntityPeer.is_operator_class_for`. `SubscriptionHandler::new` no longer takes the
  peer's identity hash. `entity_capability::patterns_overlap` is now public.

- **A child capability is authored in its parent's format.** `CapabilityToken::to_entity` authored every
  token under the peer's home format, so a delegation, re-attenuation or role-derived child of a parent
  authored at another format (by another peer, or on a connection that negotiated a different one) mixed
  two formats in one chain, and every verifier refused it. A child now takes the format its parent's
  `content_hash` declares; a root still takes the home. `to_entity_with_format` refuses a child under any
  other format, and `CapabilityToken::link_format` is added. **Breaking: yes** (behaviour).
- **A peer signs, serves and builds on only a tree root it computed itself.** The tracked-root path
  (`system/tree/root/{prefix}`) and the published-root head (`system/peer/published-root`) are tree paths
  that anyone holding `put` over them can write. The publisher signed whatever root was bound at the
  tracked path, the tracker built its next root on top of it, and closure serving (`--serve-closure-root`)
  served every hash a bound head's root named, signed or not. So a principal with `put` there could have
  this peer sign, and serve to unauthenticated readers, any content it holds. Now the tracker records the
  roots it computes; it builds only on one of those (any other binding triggers a full rebuild from the
  live tree) and replaces a foreign binding at once. The publisher signs only a recorded root, the next
  head chains only from a head this peer signed, closure serving opens only a head this peer signed, and
  revision auto-versioning and the snapshot fast path take only a recorded root.
  `entity_tree::root_tracker::OwnRoots` is added, with `RootTrackerEngine::{with_own_roots, own_roots,
  wrote, own_root_async}`, `TreeHandler::with_own_roots` and `RevisionEngine::with_own_roots`.
  **Breaking: yes.** `PublishRootHook::new` takes the tracker's `OwnRoots`.
- **A handshake token that a fresh mint replaces is revoked.** When this peer mints a new handshake token
  for a remote it already gave an unexpired, unrevoked one (its policy entry changed, the old token passed
  half its lifetime, or the connection's format differs), it now writes a revocation marker for the old
  token as it records the new one. So there is at most one live handshake token per remote identity, and a
  withdrawal that revokes the token a remote holds ends its access; the old token used to stay valid,
  indefinitely when the entry set no `ttl_ms`. A replaced token presented later is refused `403
  capability_revoked`. This holds at both ends of a handshake: the reciprocal grant a dialer gives the
  peer it reached at a rendezvous key now uses the same per-remote record, reuses a token it may, and
  revokes the one it replaces (it used to mint a new one on every such dial). A handshake whose marker or
  per-remote record cannot be written delivers no token. **Breaking: yes** (behaviour).
- **A deliver token is checked for where it came from at `subscribe`, and for what it covers where the
  delivery arrives.** `subscribe` used to compare the token's `resources` with the delivery uri as written.
  That refused a token naming the inbox in its own peer's frame (`/{peer}/system/inbox/…`), and accepted a
  peer-relative one that, read in its granter's frame, names a different inbox. It also never checked who
  minted the token, and a delivery into an inbox on this peer ran under this peer's own authority without
  presenting the token at all. A remote subscriber could therefore name an inbox on this peer with a token
  it minted itself, and every notification was written there, advancing whatever continuation was bound at
  that inbox. Now:
  - `subscribe` refuses `403 deliver_token_insufficient` unless the token's chain verifies, its root is a
    single-signature root granted by the peer the delivery uri names, and its leaf is granted to this peer.
    This runs before the check that the subscriber is in the token's chain.
  - `subscribe` does not refuse a token on its `handlers`, `resources`, `operations`, expiry or revocation.
  - A delivery into an inbox on this peer, by a subscription or by a request's `deliver_to`, is authored
    under the deliver token and passes through this peer's full request verification: chain, root trust and
    issuance record, scope against the resolved handler, expiry and revocation. A token's `handlers` must
    name the handler this peer resolves the uri to; `system/inbox/*` does not cover `system/inbox`.
  - A cross-peer delivery presents the deliver token rather than the connection grant.
  - A delivery that is refused, locally or remotely, is a failed delivery: it binds the `lost` marker, whose
    `{reason}` is the refusal's `code`. Refused deliveries used to be counted as delivered.
  - The subscription engine's own `lost` markers notify no subscription. A subscription whose pattern
    covered `system/runtime/chain-errors/lost/` was notified of each marker, and a failing delivery of that
    notification bound another.

  - **The subscriber's stored capability is checked live at every delivery** (A-67 DRAFT 3 Amendment 1
    §13.1). A subscriber whose capability was revoked, has expired, or whose root's issuance record is gone
    is delivered nothing more: the subscription ends, and its `lost` marker's `{reason}` is the failed
    check's code (`capability_revoked`, …). A notification still queued for a subscription that has ended
    is dropped. A reader whose share was taken back used to keep receiving every edit, payloads included.

  `SubscriptionHandler::with_local_identity` is added, and a handler built without it refuses every
  `subscribe`. `entity_protocol::minted_for` is added: the provenance test, shared with the outbound
  sub-dispatch gate. `entity_subscription::delivery_refused` is added. **Breaking: yes** (behaviour).

#### Changed

- **A request's revocation walk reads the links the request carries.** It read each link from this peer's
  store first, so a link the request carried answered `500 storage_error` when the stored copy could not be
  read. Revocation markers are still read from the store.

- **An outbound sub-dispatch no longer judges a target-minted credential's own scope or validity.** It
  checks that the chain is well formed, that its root is a single-signature root granted by the target, and
  that we are its grantee. The target decides the rest. The executing handler's own grant still bounds all
  four dimensions.
- The §6.5 reentry grant reads the capability its root names, never one chosen by type from `included`.

#### Fixed

- **A handshake token minted under the floor alone carries no `expires_at`, and one minted under a policy
  entry carries exactly that entry's `ttl_ms`, `default` included** (core §4.4). The floor's token expired
  after 24 hours, and a `default` entry's token was capped at 24 hours or given one when it set no `ttl_ms`;
  both followed a draft rule the specification did not adopt. A live entry's own `expires_at` still caps
  the token. `entity_capability::HANDSHAKE_TOKEN_TTL_MS` is kept and no longer sets any lifetime.
- **A capability that is held and does not decode is refused, never passed unjudged.** A subscription's
  `deliver_token` that does not decode is the `capability_denied` rejection (its expiry check was skipped
  and the notification delivered), and a handler grant whose `minted_under` link does not decode is `403
  permission_denied` (its validity check was skipped).
- **An expired installation grant freezes its compute subgraph.** The check compared `expires_at`
  (milliseconds) with the clock in seconds, so no installation grant ever expired; it now uses the
  capability validity predicate.
- **A subscription pattern matches a subtree only on its segment boundary** (core §5.4, as
  `EXTENSION-SUBSCRIPTION` §4.3 requires). `/P/secret/*` matched `/P/secretive/x` and delivered that entity
  under a grant of `/P/secret/*` only. The subscription engine now uses the capability matcher itself, and so
  do the SDK's watch filter and the Worker proxy's cache coverage, which had the same defect. A `/*/…`
  pattern now matches across peers as a capability pattern does.
- **A grant exclude spelled with the peer wildcard now excludes the subtree it stands for** (core §5.2
  `patterns_overlap`, post-0.8.3.33 -M DRAFT 2). Under a grant of `/*/*` excluding `/*/secret/*`, a pattern
  target or subscription subject `/{P}/secret/*` was admitted — and the reverse spelling too — so a
  subscription with `include_payload` was delivered the excluded entities' bytes. Overlap now reads `/*/` as
  matching does, and a concrete operand is compared exactly. The same missing arm is fixed where it refused
  instead: a deliver token over `/*/system/inbox/*`, and a HISTORY configuration on `/*/project/*`, which
  recorded nothing. HISTORY's older bare spelling `*/project/*` is read as `/*/project/*`, so it no longer
  matches the node `/{P}/project` itself.
- **A CAS `409 hash_mismatch` no longer names the hash bound at the path.** A caller that may only `put`
  learned it from the message; one that may `get` asks for it.
- **A stored subscription is not authority, so a peer re-decides each one at start** (`EXTENSION-SUBSCRIPTION`
  §1.1: a direct `tree:put` *"bypasses the subscribe operation's validation"*). The start armed every record
  under `system/subscription/` that decoded. A caller allowed only to `put` there could store a record with
  any pattern, `include_payload` and its own delivery address, and after the next restart receive every
  change on the peer with its body. `subscribe` now stores the hash of the capability the subscriber
  presented (`subscriber_capability`) and keeps that capability with its chain. At start a record is armed
  only when it names its own slot, its pattern is absolute, and the capability it names is held, decodes,
  verifies in this peer's frame and is not revoked or expired. That capability must also be granted to the
  record's `subscriber_identity` and grant `subscribe` over the pattern. `include_payload` is armed only when
  the same capability grants tree `get` over the pattern; otherwise the subscription is armed without
  its payload. A record that fails is skipped and logged by path. The start does not fail on it. A record or
  capability that cannot be read still fails the start. **Breaking: yes.** `SubscriptionData` gains the
  public field `subscriber_capability: Option<Hash>`. `Engine::with_identity` is added, and an engine built
  without it re-arms nothing. `delivery_authority` now names the subscriber capability too.
  `entity_protocol::stored_capability_verifies` is added: one verifier for a stored capability, used at
  start and for a local dispatch's standing capability.
- **A subscriber that may not read the paths it watches is not told what changed there.** A subscriber
  holding `subscribe` but no tree `get` over its pattern received, for every write under it, the path and
  the new and previous hashes. A hash names the content, so it confirms a guess about it, and a path under a
  content namespace or a signature slot ends in one. `subscribe` now decides a disclosure level from the
  subscriber's capability, with the same check `include_payload` makes (tree `get` over the whole pattern,
  under the handler's declared `max_scope`). The level is `hashes` when that check passes and `event`
  otherwise, and partial coverage is `event`. There is no third level. The level is stored on the
  subscription as `disclosure`. An `event` notification carries `subscription_id` and `event` only, with
  `uri`, `hash` and `previous_hash` absent. A `hashes` notification is unchanged. Such a subscription is
  accepted, not refused. At start the level is derived again from the stored capability and the narrower of
  the stored and derived levels is armed. A record that names no level, or one this build does not know, is
  not armed. A body (`include_payload`) is bundled only at `hashes`. **Breaking: yes** (wire and API).
  `SubscriptionData` gains the public field `disclosure: Option<Disclosure>`, and the enum
  `entity_subscription::engine::Disclosure` is added.
- **A handshake whose every candidate token is already revoked is refused** with `500 internal_error`
  (`PeerError::NoUnrevokedCandidate`). After eight collisions the responder recorded, signed and delivered
  the last candidate, which a revocation marker named.
- **`system/content:get` serves a hash only when the namespace binds it and the caller may `get` that
  leaf.** Before this, any caller with `get` on a namespace received any entity this peer held, whether or not
  the namespace contained it and whether or not the caller's grant excluded `{namespace}/{hex(H)}`. Each hash
  is now admitted only when `{namespace}/{hex(H)}` binds it and the caller's capability covers `get` on that
  leaf, checked in `system/content`'s frame. A hash that fails either test is in `missing`, and the answer is
  byte-identical to the one for a hash this peer does not hold. A refused leaf is never offered to the
  substitute-source miss hook. A namespace binding that cannot be read answers `500 storage_error`. Content
  stored without `ingest` into a namespace is no longer served from it. A caller with no `get` on the
  namespace is refused as before.
- **A `local/files` content-mode `write` admits the blob it names only if the caller supplied it or may
  already read it.** Before this, a caller holding `write` on a root could name any blob this peer held by
  its hash and have it reassembled into a file the caller can read. The blob, and every chunk it lists, is
  now admitted only when it is carried in the request's `included` (keyed by the hash the peer computes), or
  when it is bound at `system/content/{hex(H)}` and the caller's capability covers `get` on that leaf in
  `system/content`'s frame. A chunk is admitted on its own terms, never by being listed in an admitted blob.
  Anything else is `404 content_not_found`, the answer for a blob not held, and nothing is written. A carried
  blob that is not a `system/content/blob`, or a carried listed chunk that is not a `system/content/chunk`,
  is `400 invalid_params`. Every refusal is decided before anything the request carried is stored.
  **Breaking: yes** (behaviour): a content-mode write of a blob that is held but neither carried nor ingested
  into `system/content` now answers `404`. Carry the blob and its chunks, as a `read` returns them. Added
  (additive): `HandlerContext::check_caller_path_under`, `HandlerContext::supplied`,
  `ServeBound::declared`, and in `entity_content` the functions `admit_content_leaf`,
  `content_serve_bound` and `blob_entity_chunk_hashes` and the enum `Admission`.
- **The `local/files` reverse write admits the blob a tree write names for the caller who made that write.**
  Before this, a caller who could write a `local/files/file` entity into a mapped root through
  `system/tree:put` could name any blob this peer held. The reverse write then put the bytes on disk at a path
  the caller could read. The blob, and every chunk it lists, is now written only when it was carried in that
  tree write's `included` (keyed by the hash the peer computes), or is bound at `system/content/{hex(H)}` and
  that write's capability covers `get` on the leaf in `system/content`'s frame. These are the rules the
  content-mode `write` uses. Otherwise the disk is left as it was, and the file waits for its bytes. A
  binding that no request placed (bootstrap, an engine, a write-time consumer's own write) carries no
  writer, so the reverse write writes nothing for it. **Breaking: yes** (behaviour): a file entity
  written into a mapped root, or copied within one, whose blob is held but neither carried nor ingested into
  `system/content` no longer reaches the disk. Neither does one bound by a REVISION operation. **Breaking:
  yes** (API): `entity_store::ExecutionContext` gains the public field `writer:
  Option<WriterAuthority>`. A struct literal that names every field must add `writer: None`. Added
  (additive): `entity_store::WriterAuthority`, `entity_handler::WriterSnapshot` and
  `entity_content::admit_content_leaf_for_writer`.

### Signatures, attestation, quorum and identity

#### Breaking

**Breaking: yes. Signatures** (`ENTITY-CORE-PROTOCOL` §3.5):
- **`system/signature` loses `algorithm`.** A received one is ignored; the published type descriptor
  changed. `SignatureData::algorithm` is removed.
- **`system/signature:keep` is the one way to store a signature** (new handler, with
  `system/signature/keep-request` and `keep-result`). It refuses, in order, and keeps only over a target
  this peer holds (a binding or a declared retention). Neither `tree:put` nor an inbound EXECUTE stores a
  carried signature.
- **No write rule at a signature pointer.** A `tree:put` under `system/signature/` is governed by
  capability like any other path, and a reader verifies what it reads there. 0.10.0 refused some of these
  writes with `403 permission_denied`.
- **Strict Ed25519 and strict Ed448, exactly.** Small-order and non-canonical inputs that 0.10.0 accepted
  are refused; an Ed448 mixed-order key whose equation holds is accepted. Every published `ed25519-strict`
  and `ed448-strict` vector gets its verdict.
- A `tree:put` removal of an unbound path with the zero `expected_hash` is `404 not_found` (was
  `200 {removed: false}`).
- An internal sub-dispatch at an `entity://` authority that is not a peer id is `400 invalid_path`;
  `EntityUri::extract_peer` returns `NO_PEER` for one.
- `entity_peer::ingest_envelope_signatures` is replaced by `ingest_envelope_signatures_async`.
  `verify_binding_signature` takes the issuer's peer id and is `async`. REGISTRY's ownership proof is read
  from `included` only, and a binding verifies only under its issuer's key.

**Breaking: yes. Retention.** A stored authority keeps its chain, and the chain is released when the
authority's binding is removed or replaced by one that no longer holds it, or at the operation that ends it
(`abandon`, last execution, uninstall, `unsubscribe`). `system/signature:keep` of a target held only by
such an authority answers `404 target_not_held` once it ends. New: `entity_store::{Retentions,
bound_effect, BoundRetention, RetentionEndHook, AuthorityReader}`, `Retentions::move_bound`,
`HandlersHandler::with_retentions`, `CapabilityHandler::with_retentions`,
`entity_subscription::engine::delivery_authority`. `PeerShared` and `RemoteState` gain `retentions`.

**Breaking: yes. Quorum** (`EXTENSION-QUORUM`):
- New variants `QuorumError::ChainForked` and `QuorumError::NotFound`. `current_signer_set` no longer
  returns `ResolverDepthExceeded` or `ResolverCycle`: a failing member voids only its own slot.
- **A quorum's statement verifies as the quorum's** (K-of-N, through the verifier QUORUM registers into
  ATTESTATION). **The signer set is a fresh walk** forward from the quorum entity over updates that verify;
  a fork determines no set. A quorum's revocation of its own event is final.
- **A `quorum-publish` verifies** only when it names the reader's current set and that set signs it, or
  when it supersedes an unrevoked publish that verifies and is signed by that predecessor's keys. An
  initial `publish` whose `signers` and `threshold` do not match the current set is `400 invalid_request`;
  on a forked chain it is `409 quorum_chain_forked`.
- `quorum:verify` always carries `signed_by`, and on a forked chain `valid: false` with
  `reason: "quorum_chain_forked"` (the `system/quorum/verify-result` descriptor gains `reason?`). A quorum in
  an unregistered mode is `400 quorum_resolver_unavailable` on `publish` and `valid: false` on `verify`.
- `update`, `publish` and `verify` naming a quorum this peer does not hold are `404 quorum_not_found`.
  `update` and `publish` refuse a resource other than `system/quorum/{hex(quorum_id)}` with
  `400 invalid_request`, and bind their event at `system/quorum/{q}/event/{hash}`. The undefined codes
  `invalid_threshold`, `signer_set_failed`, `encode_failed` and `store_failed` are `invalid_request`.
- New: `entity_quorum::{register_attesting_verifier, verify_as_quorum, bound, publish_verifies,
  publish_head, publish_links_back, PublishHead, publish_is_revoked, published_handle}`,
  `helpers::{constituents_signed, entitled_signers_arriving}`.

**Breaking: yes. Identity** (`EXTENSION-IDENTITY`):
- New variant `VerifyCertError::Confined`: §9.2's confinement applies to every link of a certificate
  chain. At an identity's own agent, a statement bound under `system/identity/public/` is
  `400 attestation_not_verified` if a counted signer is a controller that is not the handle.
- `IdentityCtx` gains `local_peer_id` and carries `reads` instead of `content_store`. `PeerConfigData` gains
  `minted_under` and `expires_at`.
- **A certificate chain is walked once, and verifies when any chain of verifying links reaches its
  quorum.** Every link is checked in full, authority revocation included (`identity_verify_link`).
- **A synced statement is judged.** A `tree:merge` or `tree:put` of an identity statement runs §6.3 as an
  arrival, to a fixed point: a statement that does not verify is removed, a publish seeds its contact
  entry, a lifecycle event is applied. A synced statement's carried signatures are kept before it binds.
- **`identity:process_attestation`** is addressed by the attestation's stored path (params are ignored);
  an unbound path is `404 attestation_not_found`; a statement that does not verify is
  `400 attestation_not_verified` and the binding stays. `create_attestation`, `supersede_attestation` and
  `revoke_attestation` refuse the same way instead of answering `200`.
- **A lifecycle event answers to the reader's own anchor.** A recovery, retirement or revocation by a
  quorum applies only where this peer's anchor for the target is that quorum. A contact entry is seeded
  only by a publish its handle signed, and moves only along its chain.
- **Controller capabilities:** a controller certificate must end at this agent's own anchor. A handoff
  moves the controller function to the new key and revokes the old key's capability; a recovery issues one
  to the recovery's key and revokes the recovered key's; a retirement leaves no controller on that chain.
  A capability expires no later than its certificate chain and its configuration. Revoking the capability
  a caller configured identity under revokes every controller capability minted from that record. Two
  configurations with the same terms never share a capability. An index of granted controller capabilities
  is bound at `system/identity/granted-controller-caps/{link}/{capability}`.
- `identity:configure`: an unsigned controller certificate is ignored (no more `403 controller_invalid`);
  with no live controller it answers `200` with no capabilities (was `404 no_live_controller`); a caller's
  `configure` whose record would already be expired is `403 capability_expired`; one with no caller that is
  not the peer's own act is `403 capability_denied`. `identity:create_quorum` is authorized as
  `system/quorum` `create`.
- `recognize-on-attestation` recognizes an agent through IDENTITY's own certificate verification when the
  peer hosts IDENTITY.
- New: `identity_verify_cert_recognized_by`, `IdentityHandler::{recognizes_agent_over, with_pipeline,
  with_retentions}`, `validation::identity_controller_counts`, `sync_keeper`.

**Breaking: yes. ROLE.** The coverage refusal at `assign` and `define` is `403 scope_exceeds_authority`
(was `403 assigner_authority_insufficient`). A role-recognition certificate counts only if it verifies.

**Attestation.** A statement that is live is not thereby valid: liveness counts only statements that
verify, and the chain walk is existential. `attestation:create` keeps its entitled signer's signature
only. New: `entity_attestation::{AttestingVerifierRegistry, verify_attestation_signature_as_of,
walk_attesting_chain_excluding, StoreReads, read_ahead_attestation, ReadingRecognizer, lookup_awaited}`,
`AttestationIndex::attesting_verifiers`. `AttestationCtx` carries `reads` instead of `content_store`.

### Storage contract and backends

#### Breaking

**Breaking: yes. `entity_store::ContentStore`:**
- `get` is removed. **`load` (awaited) and `header` are required**; every store, wrapper and test double
  states its own. `load`'s `Err` means *held, and could not be read*.
- New `load_now`: `load`'s answer if the store can give it without waiting, defaulted to `load` polled
  once. A store whose `load` starts a read when called should state its own; a wrapper should forward it.
- New variant `StoreError::Full` (`507 storage_full`).
- `MemoryContentStore::get_now` is the in-memory store's own synchronous accessor.

**Breaking: yes. `entity_store::LocationIndex`:**
- The write-pipeline methods (`set_with_context`, `remove_with_context`, the three
  `compare_and_*_with_context`) are no longer on it; see [Write pipeline](#write-pipeline-and-write-scopes).
  A backend implements reads, plain writes and compare-and-swap only.
- New, defaulted: `lookup`, `probe` and `scan(prefix, after, limit)`, the waiting forms of `get`, `has` and
  `list`. Each returns a `Result`, so a failed read is an error, never an absent path. `scan` returns a
  `ScanPage` with a `next` cursor; `entity_store::scan_all` reads every page.
- New variant `CasError::Refused(Box<CascadeResult>)`: a compare-and-swap refused before the write (the
  cascade depth bound, an invalid path) is no longer reported as `Mismatch`. `tree:put` with
  `expected_hash` answers the refusal's own pair (was `409 hash_mismatch`). `CascadeResult` and
  `CascadeHalt` derive `PartialEq` and `Eq`; `CascadeHalt` gains `wire_code`.

**Breaking: yes.** The `persist` feature (`JournaledContentStore`, `JournaledLocationIndex`) is removed; it
did not build on its own.

**Breaking: yes. `entity_query::SqliteQueryIndexes::new(&SqliteStore)`** (was the shared
`Arc<Mutex<Connection>>`). The query rows a dispatch writes are now held with its other writes and committed
in the same SQLite transaction, so a refused commit leaves no query match for a binding that never landed. The
on-disk tables are unchanged.

**Breaking: yes. The IndexedDB store** (`entity_store::idb`) is rebuilt as a bounded write-behind store:
- **On-disk format version 2** (see [Upgrade notes](#upgrade-notes)). New: `IDB_VERSION`,
  `stored_version`, `index_db_name`, `BootReport`, `IdbStore::{open_with, boot_report}`.
- **Bounded memory.** A body is in memory only while queued for write or while the cache keeps it
  (`IdbOptions::cache_bytes`, default `DEFAULT_CACHE_BYTES`, 32 MiB). A body the cache lets go is read again
  and re-hashed. An upload is ingested a chunk at a time. A boot reads headers, not bodies.
- **An optional bound on unsaved bytes** (`IdbOptions::unsaved_limit_bytes`, off by default) refuses a
  write past it as `507 storage_full`.
- **Damaged data is quarantined, not deleted**: never served, still removable, replaced by a `put` of the
  true bytes, and `load` answers it `Err`.
- `FlushHealth` gains many public fields (`resident_bytes`, `held_count`, `held_bytes`, the cache counters,
  `disk_reads`, `disk_read_errors`, `quarantined`, `unsaved_bytes`, `scoped_bytes`, `unsaved_limit_bytes`,
  `unsaved_refused`, `records_refused`, `index_bytes` and more). Code that builds it with a struct literal
  must add them or use `..Default::default()`.

**Breaking: yes. The OPFS store** (`entity_store::opfs`) is a second medium beneath the same core:
- New: `OpfsOptions { cache_bytes, unsaved_limit_bytes }`, `OpfsStore::{open_with, checkpoint}`,
  `OpfsContentStore::{health, checkpoint}`, `OpfsLocationIndex::journal_damage`, `OpfsHealth { store,
  journal_bytes, journal_damage }`, `JournalDamage`, `OpfsCheckpoint`, and `opfs::{FlushHealth,
  WriteBehind, DEFAULT_CACHE_BYTES}`.
- **A write is saved once its batch lands.** A dispatched write is kept before it answers; any other write
  once `checkpoint()` (or `scope::commit_now()`) answers. A failed append is retried, shows in
  `health().store`, and is `checkpoint()`'s `Err`.
- **Removes are saved** (a new journal record; see [Upgrade notes](#upgrade-notes)). A remove or binding
  whose record does not reach the journal stays queued and is retried.
- A batch is appended as three runs (entity puts, location records, entity removes). A crash between runs
  never leaves a binding to a body that is not there. A record over 256 MiB is refused at the put.
- Bodies are read from `entities.log` once the cache lets them go, and re-hashed; damaged bodies are
  quarantined when read.

#### Changed

- **SQLite: a write scope is one transaction.** Inside a dispatch, writes are held pending and committed
  together. A write the database refuses fails the dispatch (`500 storage_error`, `507 storage_full`) and
  nothing it wrote is kept. Change announcements wait for the commit. A compare-and-swap compares against
  another open scope's pending write, so two dispatches cannot both win one path. Writes through
  `SqliteStore::connection()` are outside every scope; a table derived from the bindings attaches with
  `SqliteStore::attach` and commits inside the scope's transaction, as the SQLite query indexes now do.
- **The in-memory query indexes follow the write scope**: over a store that commits later (IndexedDB, OPFS),
  a dispatch's index changes apply when its writes are kept and are dropped if the commit is refused.
- **SQLite: no failure poisons the store.** A failed read with no error channel panics its caller after
  releasing the connection, and every other caller goes on. `SqliteContentStore::load` answers `Err` for a
  failed read or for bytes that do not re-hash. A binding row whose hash does not decode is an error, not an
  unbound path.

#### Added

- `FlushHealth::index_bytes` and `MemoryLocationIndex::index_bytes`: the bytes the index holds.
- `entity_store::sqlite::SqliteDerived`, `SqliteStore::{attach, enlist}`, and `Clone` for `SqliteStore`: a
  table derived from the bindings, written inside each write scope's transaction.
- `entity_query::QueryIndexStore::is_persistent` (defaulted `false`; `true` for `SqliteQueryIndexes`) and
  `entity_query::rebuild`, which rebuilds an index from every binding and fails on a body it cannot read.
- `ContentStore::load_uncached`: `load`'s answer, without keeping a body read from disk in the store's
  cache. Defaulted to `load`; the IndexedDB and OPFS stores override it, and a wrapping store should
  forward it.
- `entity_store::test_suite` is public behind the `testing` feature: `run_content_cases` and
  `run_index_cases` are the closed lists every backend must pass. `entity_store::testing::ColdBodiesStore`
  (`make_cold`, `make_all_cold`, `set_loads_wait_once`, `waited`) simulates a store whose bodies are on
  disk.

#### Fixed

- SQLite: a query's type glob `prefix/*` is a literal, case-sensitive prefix, as in memory (SQL `LIKE` read
  `_` and `%` as wildcards and ignored case).
- SQLite: `list` and `len_prefix` no longer panic on a prefix ending in a character whose UTF-8 ends in
  `0xBF`.
- **A query after a browser reload answers what it answered before.** On IndexedDB and OPFS the query
  index is in memory and started empty at every boot, so `find` and `count` saw nothing written before a
  reload. A peer whose query index does not persist now rebuilds it from the stored bindings when it is
  built; a body that cannot be read fails the build (`query index rebuild: …`) rather than leaving it out.
  The rebuild reads each body without caching it, so a reload does not leave every stored body in memory.
- SQLite: the query index no longer panics on a failed write, and a row that cannot be decoded stops the
  read instead of being dropped from the answer.
- The Web Worker host's subscription snapshot waits for every body, so a held entity whose body was not in
  memory is in it (it was left out, and the main-thread mirror then reported it absent). Changes that land
  while the snapshot is read are sent after it, in order. A snapshot that cannot be read fails the subscribe.

### Write pipeline and write scopes

#### Breaking

**Breaking: yes. The write pipeline is its own trait.** `entity_store::WritePipeline: LocationIndex` holds
the attributed writes, all awaited: `set_async`, `set_carrying_async`, `keep_before_bind_async`,
`merge_committed_async`, `remove_async`, `compare_and_{swap,remove,create}_async`. Only the peer's
dispatcher implements it; reach it through `Peer::pipeline()` or `PeerShared::pipeline`.
`entity_store::Unhooked` is a pipeline that runs no hook, for a bare index. `LocationIndex::{set, remove,
compare_and_*}` on the peer's index run the awaited write once without waiting; a consumer that would wait
is not run for that write, and that is logged at `error`.

**Breaking: yes. Write-time consumers are awaited.** `SyncTreeHook::on_tree_change` is replaced by the
required `on_tree_change_async`. New traits `PreBindHook` (`before_bind_async`, with `PreBindRelease`) and
`PostMergeHook` (`after_merge_async`), registered with `NotifyingLocationIndex::{register_pre_bind_hook,
register_post_merge_hook}`. `PostMergeHook` fires once per `tree:merge` and once for a `tree:put` that binds.
A consumer that reads nothing stored answers `Box::pin(std::future::ready(..))`.

**Breaking: yes. Every write says what it did:** committed, committed with a consumer halted (`207`), or
refused (`500 storage_error` / `507 storage_full`, nothing bound). New: `WriteOutcome`, `PipelineFuture`,
`is_held_async`, `is_bound_anywhere_async`. A consumer that errors after a committed write is named in the
`207` result's `consumers_halted`. The cascade depth is counted per write, so concurrent writes no longer
add to each other's depth. About forty operations that answered success for a refused write now answer the
refusal's own pair.

**Breaking: yes. A write is kept before it is seen, and before anything leaves the peer.** Every root
dispatch runs in a write scope (`entity_store::scope`: `run`, `commit_now`, `after_commit`, `Deferred`,
`unscoped_writes`, `unscoped_writes_on_this_thread`). A store that commits later (IndexedDB, OPFS, SQLite)
holds the scope's writes until one commit keeps them; no reader sees them, and no answer, outbound request
or change event leaves, before that. A failed commit is `507` or `500`, and nothing the dispatch wrote is
kept. Subscription notifications and binding-stream callbacks are delivered only for kept writes. A
cross-peer subscribe keeps its delivery grant before sending it. A failed commit before an outbound request
is not treated as a transport error.

New handler builders `with_pipeline(..)`; `SignatureHandler::{new, new_serving_remote_callers}`,
`entity_peer::remote::get_or_connect` and `PeerRelayForwarder::new` take the pipeline. `PeerLink::
{mint_deliver_token, write_released, write_retry_exhausted, mark_connection_closed}` are `async`.
`TreeHandler::{put_async, remove_async}`; new variant `TreeError::Refused { status, code, message }`. New:
`entity_handler::KeepRefusal` (with `Storage`), `write_refusal_result`, `refused_as_store_error`, and the
awaited keep and marker helpers (`keep_signature_async`, `store_kept_async`, `keep_with_identity_async`,
`keep_ahead_async`, `keep_chain_async`, `write_revocation_marker_async`). The peer's own connection,
liveness and session records go through the awaited pipeline. `QueryIndexHook` is the query indexer.

#### Removed

- `entity_query::IndexingLocationIndex` and `QueryIndexStore::rebuild`.

### Reads that wait and fail

#### Breaking

**Breaking: yes. A stored record that cannot be read is an error, never an absence.** Across the workspace,
such a read is now `500 storage_error` (or `507`), or halts the consumer, where it used to be treated as
absent and decide something wrong. On a healthy store nothing changes. Among the decisions this corrects: a
handshake falling through to the `default` policy entry; a revoked registry binding resolving; a role
re-derive leaving the old token live; `tree:merge` overwriting an unreadable target under `no-overwrite`;
`checkout` unbinding paths over an unreadable trie node; an issuance record, marker or signature read as
missing in dispatch; a relay route skipped so a less specific one won. Bodies held but unreadable are
`500 storage_error` at `system/tree` `get` and `extract`, `system/query` `find`, `system/revision`
`fetch-entities`, and the HTTP `content/{hash}` and manifest routes. `system/content` `get` keeps such a
hash in `missing` (*retry later*). `system/tree` `put` refused by the store is `507 storage_full` or
`500 storage_error`.

**Breaking: yes. A boot read that fails stops the start.** New `PeerBuilder::build_async`: every boot read
waits and can fail. `build` runs it once without waiting; over a store whose read would wait it returns
`PeerError::BuildError` naming `build_async`. A boot fails to start when it cannot read a tree tracking
config, a compute process, a local-files root config, a handler grant, a subscription, an attestation,
the published-root head, or the seed policy entry's install-once check.

**Breaking: yes. Functions that became `async` and return `Result`**, or take a read in place of a store:
- `entity_type_system::compare::{compare, compatible}` (new variant `CompareError::Storage`),
  `narrowing::verify_narrowing`;
- `entity_history::engine::find_history_config`, `HistoryEngine::process_event`;
- `entity_revision::dag::{walk_history, find_common_ancestor, is_ancestor, check_relationship,
  detect_oscillation}`, `merge::{merge_snapshots, find_merge_strategy}`;
- `entity_registry::peer_issued::resolve_one`, `local_name::{resolve_one, load_local_name_config}`,
  `resolver::verify_binding_signature`;
- `entity_storage_substitute_sources::ChainConsultHook::candidates_for` (an unreadable entry is `503`);
- `entity_peer::remote::resolve_transport_address`; `Peer::lookup_attestation`;
- `entity_relay::InboxRelayResolver::resolve` returns `Result<Option<InboxRelayData>, StoreError>`;
- `entity_attestation::AttestationStore::lookup` returns a future of `Result`;
- `entity_local_files::LocalFilesHandler::start_watcher`;
- `entity_compute::resolve::{resolve, resolve_or_error}` take a read closure;
- the attestation, quorum, identity and role contexts carry `reads: &dyn StoreReads`;
  `recognize_identity_cert` takes `reads`.

**Breaking: yes. Synchronous storage reads and their helpers are removed**, with awaited forms kept:
- `entity_tree::TreeHandler::{get, get_by_hash, put, list, handle_listing, has, remove}` (use `load`,
  `load_by_hash`, `put_async`, `remove_async`, `scan_all`); `trie::{trie_put, trie_remove, trie_get,
  load_trie_node, collect_all_bindings, collect_all_hashes, collect_node_closure,
  collect_trie_entities_except}` (pure `trie_put_with`, `trie_remove_with`, `build_trie_edit`; awaited
  `trie_put_onto_async`, `trie_remove_onto_async`, `collect_all_bindings_async`, `collect_node_closure_async`,
  `collect_all_hashes_async`, `collect_trie_entities_except_async`, with `TrieWalkError` and
  `TrieEditError`); `RootTrackerEngine::{bootstrap, tracked_root}` (`_async`);
- `entity_handler`: the synchronous issuance-record, marker and keep helpers, `earliest_chain_expiry` and
  `resolve_handler` (awaited siblings and `load_*` forms stay);
- `entity_content::{reassemble, reassemble_stream, verify_content, blob_chunk_hashes}` (`_async`; new
  variant `VerifyError::Unreadable`); `SystemContentHandler::with_location_index` (`with_pipeline`);
- `entity_peer`: `Peer::published_root_head` (`published_root_head_async`),
  `remote::{resolve_peer_id_hex, resolve_peer_identity_hash}` (`load_peer_id_hex`,
  `load_peer_identity_hash`), `ingest_envelope_signatures`,
  `published_root::PublishRootEngine::{publish, current_head, current_head_hash}` and
  `PublishRootHook::{publish_initial, current_head_hash}` (`publish_async`, `publish_at_async`,
  `publish_initial_async`). `Peer::publish_root{,_with_prefix}` run their `_async` form once; one whose read
  would wait is refused with an error naming it;
- extensions: `entity_role::{resolve_grants, build_policy_resolver, startup_role_assignment,
  StartupAssignmentResult}` (`resolve_grants_awaited`); `entity_attestation::persist_attestation`;
  `entity_subscription::Engine::load`; `entity_continuation::{collect_expired_markers,
  retention_from_config}`; `entity_revision::store_conflict`; `entity_registry::ResolutionLog::record`;
  `entity_local_files::LocalFilesHandler::{add_root, load}` (`add_root_async`, `load_async`) and
  `Watcher::start`; `entity_revision::RevisionHandler::perform_commit` (no longer public).

#### Added

- `entity_store::{read_ahead, ReadAhead, load_for_sync_walk}`: run a synchronous check over bodies and
  bindings loaded ahead. A read the store can answer without waiting is answered inside the pass; only a read
  that waits costs another pass. `entity_protocol::{ReadAheadRevocationView, DurableRevocationView,
  stored_authority_live_async}`, `entity_peer::PeerRevocationView`.
- Awaited forms: `entity_handler::{load_at_pointer, load_resolved_handler, load_earliest_chain_expiry,
  load_identity_for_peer_id, load_pointer_signed_by_peer_id}`, `BoundRetention::{settle_loaded,
  abandon_loaded}`, `entity_content::{verify_content_async, reassemble_async, reassemble_stream_async,
  blob_chunk_hashes_async}`, `RootTrackerEngine::tracked_root_async`.
- `entity_local_files::atomic::{open_stream_tmp, finish_stream_tmp}`.

### Compute

#### Breaking

**Breaking: yes. `store` is a real tree write**, as `EXTENSION-COMPUTE` §3.5 requires:
- A write the pipeline refuses is a `compute/error` value carrying the refusal's code. It used to answer
  `true` for a write that never happened.
- The write and its consumers finish before the next `let` binding, so a later `compute/lookup/tree` of the
  path reads the stored value. A write that waits pauses the evaluation until it lands.
- An evaluation that runs more than once reads the tree the same way each time, and makes each `store`
  exactly once.
- `store` with no capability is `permission_denied`.

**Breaking: yes. A closure the request names reads only what the request supplied or the evaluation may
read** (`EXTENSION-COMPUTE` §2.3 N4 as bounded by A-67's COMPUTE row):
- A closure built by this evaluation keeps reading its captured values directly (N4). Any other closure, such
  as one carried in the request or stored by an earlier evaluation, resolves each `kind:"entity"` binding only
  from the request's `included` or through the evaluation's own access model. A binding the store merely
  holds is `scope_unreachable`, the same answer as one not held. Such closures used to return any held entity.
- A closure whose environment is not held is `scope_unreachable`. It used to run over an empty scope.

**Breaking: yes. Being a compute type no longer makes a held entity readable** (`EXTENSION-COMPUTE` §4.2
Tier 1, as A-67 Amendment 3 §15.4 rewrites it). A program node the evaluation reaches by hash (an operand,
a `lookup/hash` target, a closure body, a closure's environment) resolves only when one of these holds:
- the request supplied it in `included`, under the hash this peer computes;
- this evaluation made it, or read it through a `lookup/tree` its authority covered;
- it is in the installed subgraph's sealed set (Tier 2);
- it is bound at a path the evaluation's authority may `get` in `system/tree`. That authority is the
  caller's capability on `eval`, the handler's grant on entity-native dispatch, and the installation grant
  on a reactive re-evaluation.

Otherwise the answer is `200` with `compute/error{not_found}`, byte for byte the answer for a node this peer
does not hold. Tier 1 used to return any held `compute/literal`, `compute/result` or other compute-typed
entity to any caller who named its hash, which was a read of every such entity the peer holds. The owner's
own `eval` through the SDK is the peer acting as itself and still reads what the peer holds. Registering a
handler or installing a subgraph admits no node by itself.

**Breaking: yes. API:**
- `entity_compute::resolve::{resolve, resolve_or_error}` take a `held_admitted` predicate, and a held
  entity is read only when it is sealed or the predicate admits it. An `included` entry counts only under
  the hash its entity computes to.
- `EvalContext` gains the public field `listing` (`with_listing`, type `eval::ListingResolver`), the index
  listing it learns a hash's bindings from, and `EvalContext::may_get`. An evaluation built without a
  listing admits no held program node by a binding.
- `EvalContext` gains public fields `bodies` (a body resolver, `with_bodies`), `incomplete`
  (`with_incomplete`) and `tree` (`with_tree`, new trait `eval::TreeAccess`). An evaluation built without a
  `tree` refuses every `store`. It also gains a crate-private field (the scopes the evaluation created), so it
  can no longer be built with a struct literal; use `EvalContext::new` and the `with_*` setters.
- `dispatch_entity_native_async` takes the write pipeline (`Arc<dyn WritePipeline>`) in place of the
  location index.
- `ComputeEngine::register_subgraph_dependencies` is replaced by `dependency_paths` and
  `register_dependency_paths`; `ComputeEngine::rebuild_index` by `rebuild_index_async`.
- Removed: the synchronous `dispatch_entity_native`, `walker::{walk_expression_graph, walk_tree_lookups,
  audit_subgraph}` (`walk_expression_graph_with`, `audit_subgraph_with`).
- A `ComputeHandler` built without an engine refuses to keep signatures.

#### Changed

- An installed subgraph with no sealed data hashes writes no `authorized_data_hashes`, rather than an empty
  array, so it hashes as the other implementations' does.
- **COMPUTE uses the capability the caller presented, byte for byte.** `install` stored the decoded token
  re-encoded under the peer's home format, and an evaluation presented that re-encoding when it dispatched
  and bound it as `caller_capability`. A capability authored at another format was therefore kept and
  presented under a hash that is not its own: its chain was not found and its signature did not verify,
  so every `apply` and every later evaluation of an installed program was refused `capability_denied`.
  The conformance scaffold's `dispatch-outbound` (`--validate`) keeps a presented capability's and its
  signatures' own hashes the same way, and refuses `400` one whose hash does not bind.
- `eval` and entity-native dispatch run under read-ahead; a dispatch is sent once, with its declared params.
  A body that cannot be read is `500 storage_error` (was `200` with `not_found`). A reactive re-evaluation
  over an unreadable body halts and keeps the result.
- A synchronous check over a store that answers at once is one pass, not one per level of reads (compute
  was about 27 times slower on a memory store).

### Revision, tree and history

#### Breaking

**Breaking: yes.**
- **`system/tree:get` reads `system/tree/get-request`.** It ignored its params. `mode` is `"entity"` (the
  default) or `"hash"`, which answers the bound hash as a `system/hash` entity whose `data` is that hash;
  any other value, the empty string included, is `400 invalid_params`. `offset` and `limit` page a listing
  in segment order after the scope filter, `limit: 0` returns no entries, and `count` stays the filtered
  total. A `limit` or `offset` that is not an unsigned integer is `400 invalid_params`.
- **A revision or tracking prefix is its absolute path in every engine.** `/` is every namespace this peer
  holds, with fully qualified trie keys; this peer's own subtree is `/{peer_id}/`. A tracked root is stored
  at `system/tree/root/{absolute prefix}`. A prefix in another peer's namespace is tracked and
  auto-versioned, with its head in this peer's namespace. A prefix not ending in `/` is
  `400 invalid_params`. `--serve-closure-root` publishes `/{peer_id}/` as before.
- **`system/revision/config-params` gains `prefix`**, and a `delete` is addressed by it
  (`400 config/invalid-prefix`, `404 config/not-found`). The SDK's `config_delete` sends its argument as the
  prefix; `build_config_params_at` takes a separate label.
- **A path is absolute if and only if it begins with `/`.** `EntityUri::qualify_path`,
  `strip_peer_prefix`, `remote::is_remote_uri` and `remote::extract_peer_id_from_uri` no longer treat a
  relative path whose first segment looks like a peer id as that peer's.
- **A merge path with strategy `handler` is delegated** (`EXTENSION-REVISION` §5.3): `merge`,
  `cherry-pick` and `revert` dispatch `merge` to the named handler with a `system/revision/merge-request`,
  under the caller's capability. Anything but a held result leaves the conflict entity. With the default
  grants the revision handler's own grant does not reach a custom handler, so the path stays a conflict.
  `merge::ConflictInfo` gains `handler`.
- **A `merge` whose `strategy` or `deletion_resolution` is outside the tables is `400 invalid_strategy`**,
  before anything is fetched or merged.
- `tree:merge` refuses a `source_envelope` that is not an envelope, and a source, base or target that is not
  a snapshot. With neither prefix it binds relative paths in this peer's namespace (was `400 invalid_path`).
- A snapshot with an unreadable interior trie node is refused, not diffed, merged or checked out over the
  part that read.
- **The binding writes of `checkout`, `merge` (including fast-forward), `cherry-pick` and `revert` are
  authorized by the caller's capability, path by path** (`EXTENSION-REVISION` §9.5). Every path the
  operation would bind or unbind is checked with `put` under `system/tree`, with the handler's serve bound
  as the ceiling, before the first write; one path denied is `403 capability_denied` and nothing is
  written, head included. These writes were not checked at all. A merge that serves no caller and is not
  the peer's own act binds nothing. The revision handler declares `max_scope` (tree `get`/`put` on `/*/*`).
  The check runs before the head moves too: a refused `checkout`, three-way `merge`, `cherry-pick` or
  `revert` used to answer `403` with the head already advanced.
- **A hash the caller names is authority to nothing** (`PROPOSAL-POST-0.8.3.33-L` L1–L3, Amendments 2–5;
  the REVISION rows of `PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ`
  DRAFT 3 and its Amendment 2). Under a caller's capability:
  - A version named at `checkout`, `merge`, `cherry-pick`, `revert`, `branch` (`from`), `tag`
    (`version`), `diff`, `log` (`start_at`) and `find-ancestor` is admitted only when it is reachable,
    by parent links, from the prefix's head, a branch or a tag, and the caller may `get` the prefix
    itself. Anything else — another history's version, a version no reference keeps, a hash not held —
    is **`404 version_not_found`**, with the same bytes, and nothing is written. These rows used to act
    on any version the store held (`cherry-pick`/`revert` answered `400` for one it did not; `log`
    answered `200` with no versions; `find-ancestor` `200` with no ancestor; `branch` and `tag` pointed
    at any hash, held or not).
  - **`find-ancestor` requires `prefix`** (`400 invalid_params` without it), and answers no ancestor
    only for two admitted versions.
  - **`fetch`, `fetch-diff`, `log`, `diff`, `find-ancestor`, `status`, and `branch` and `tag` `list`
    are `403 capability_denied`** for a caller without tree `get` on the prefix itself, decided by the
    capability alone before anything is read; `get` under a subtree reads no history. `diff` and
    `find-ancestor` answered `404 version_not_found` here, and `status` and `list` answered `200`.
    `branch` and `tag` `create` are not gated, and a caller without that `get` is not told the version
    hash in `version`.
  - **`diff` and `status` answer per path** (A-67 §15.3). A path the caller may not `get` is not in
    `diff`'s `added`, `removed` or `changed` and is not counted in `unchanged`. It is not counted in
    `status`'s `pending` or `conflicts`. Both returned every path under the prefix, so an `exclude` under
    a readable prefix hid nothing.
  - **`fetch-entities`**: a snapshot that is not the root of a version of the history is **`404
    snapshot_not_found`** (was `400 snapshot_not_found`, and `404 no_head` for a prefix with none).
  - **A trie node with any binding the caller may not `get` is withheld** as not held: `missing` at
    `fetch-entities`, left out of `fetch`'s `included`, not carried by `fetch-diff`. A leaf is served only
    at a path the caller may `get`.
  - **`fetch-diff`**: a `base` that is not a version of the history is `404 base_not_found` whether or not
    it is held; **`400 base_not_a_version` is removed.** A leaf the closure must carry and this peer does
    not hold is **`502 incomplete_walk`** (`missing_hash`, `declared_by`), never a shorter envelope.
  - **`resolve`** binds `resolved` only if it is what the conflict's path (or its conflict path) already
    binds and the caller may `get` that path; otherwise `404 resolved_not_found`. Write new content with
    `system/tree:put` first.
  - **`checkout` by a branch that does not exist is `404 branch_not_found`** (was `400 invalid_params`).
  - **`pull`** fetches a node or value it holds only for someone else instead of skipping it, admits the
    trie of every version the merge will make reachable, and answers `502 remote_fetch_failed` when the
    remote does not send a whole trie (it merged over what had arrived).
  A peer-root dispatch (the owner) is not judged by the rule; its version rows still answer `404
  version_not_found` for a version not held.
- **A REVISION operation that writes and serves no principal is `403 capability_denied`** before its first
  write (KEPT §3f.5, H-13): `commit`, `config`, `merge-config`, `merge`, `cherry-pick`, `revert`,
  `checkout`, `branch`/`tag` create and delete, `resolve`, `push`, `pull`. `config` and `merge-config`
  answered `200` and wrote. A history read with no principal and not as the peer's own act reads nothing,
  so a `pull` from this peer itself is refused at its own `fetch`.
- **A bulk response stops at the frame budget and says what it left out** (the `deferred` proposal,
  DRAFT 2). `system/revision` `fetch-entities` is bounded by a frame budget, as `system/content` `get`
  already was. Both list a held hash that did not fit in a new `deferred` list, never in `missing`, so
  `missing` means only *not served for this request*. An entity larger by itself than the budget is listed
  in `missing` and in a new `too_large` list, and the response goes on to the next hash; `get` used to
  carry it in a response over the budget. A caller that retried `missing` to complete a set must re-ask
  for `deferred`. Published descriptors: `system/content/content-response` gains `deferred` and
  `too_large`; `system/revision/fetch-entities-result` is published. Added:
  `RevisionHandler::with_frame_budget`, `entity_handler::response_budget`.
  **Breaking: yes** (wire).

#### Added

- `pull` and `merge` take a merge rule for one call: `pull` accepts `strategy` and `deletion_resolution`,
  `merge` accepts `deletion_resolution`. Published descriptors `system/revision/merge-params` and
  `system/revision/pull-params`. `entity_revision::merge::{PerCallRule, merge_snapshots_with_rule}`,
  `entity_sdk::revision::{PerCallMergeRule, build_pull_params, build_pull_params_with_rule,
  build_merge_params_with_rule}`, `RevisionOps::{pull, pull_with_rule, merge_with_rule}`.
- `Peer::publish_root_with_prefix_at` and `PublishRootEngine::publish_at_async`: regenerate a published root
  byte-identically from a given `published_at`.

#### Fixed

- **A merge applies a strategy only to a path both sides changed.** A path only one side changed takes
  that side's change, whatever the strategy, as `EXTENSION-REVISION` §4.4.4 classifies it. Before, two
  real entities at one path went straight to the strategy: under `keep-both` (the FILES default) an
  edit on one side, merged with any change on the other, put the old bytes back at the path and moved
  the edit to `{path}.keep-both-…`; `source-wins`/`target-wins` could drop a one-sided edit; `manual`,
  `lww` and `handler` raised a conflict nobody made.
- **A merge of two versions with one root now converges on one head.** The head moves to the larger
  of the two version hashes, as `EXTENSION-REVISION` §4.4.4's content-identity tie-break says; it used to
  answer `converged_identical` and leave each side's head where it was, so members that reached the same
  folder by different histories kept different heads indefinitely.
- `pull` keeps asking `fetch-entities` while each round receives something, instead of stopping after 32
  rounds, so a remote that answers in parts no longer fails a large pull with `502 remote_fetch_failed`.
  An entity the remote lists as `too_large` (larger by itself than the connection's frame budget) ends
  the pull at once with `502 entity_too_large`, a code distinct from the `remote_fetch_failed` a caller
  retries. `entity_content::ensure_closure` counts only rounds that receive nothing toward its retry
  bound, and stops with `EnsureClosureError::TooLarge` for a `too_large` entity.
  `entity_sdk::revision::RevisionFetchEntities` gains `deferred` and `too_large`. **Breaking: yes** (a
  public field and an error variant).
- `content_remove_if_unbound` also refuses a hash any binding reaches through hash references, so a
  retained version's bytes survive.
- Retention: a hold begun before a bind survives a concurrent write at the path, and a bind the index
  refused releases it.
- `local/files` unbinds a deleted file only when the root is present and readable and the file is not found.
- **A pulled file reaches a mounted directory.** Every working-tree write a revision operation makes
  (`pull`, `merge`, `checkout`, `revert`, `resolve`) names its caller as the writer, which is the
  principal a LOCAL-FILES reverse write admits the bytes for. They named none, so a folder pulled into a
  mount never reached disk.
- **A prefix configured for auto-version keeps versioning.** A config load that was waiting on the store
  while a `system/revision:config` set landed wrote its older listing back, and the new prefix minted no
  version until the next config change. The listing is now kept only if nothing invalidated it during the
  load, and a config write invalidates again when it commits.

- **REVISION config CAS conflicts name no current hash.** `config` set and delete (`409 config/concurrent-modification`) and `merge-config` (`409 stale_expected_hash`) answered `expected …, actual <hash>`, disclosing the bound value to a caller that may only write it. The status/code pairs are unchanged; a caller that may `get` the path asks `system/tree:get`.

### Relay and handshake advertisement

#### Breaking

**Breaking: yes.**
- **Relay hops go through the gate** (`EXTENSION-RELAY` 1.8 §3.1.1). The forward connects, then gates,
  then sends. A hop the next relay refuses is `403 capability_denied` with the hop's own code, and nothing is
  stored. It used to reach the caller as `200 forwarded`. New variant `ForwardOutcome::Refused`;
  `ForwardCtx` gains `handler_grant`. `system/relay` declares the grant the gate reads.
- `relay:forward` answers `500 storage_error` when a route or the destination's inbox-relay declaration is
  stored but cannot be read.
- **Carried admission** (`EXTENSION-INBOX` §3.2a, §9.1). A `system/inbox:receive` whose content is a
  `system/inbox/carried` — or a relay's inner `system/envelope` with one as its root — now **executes** the
  carried request: once, at its `audience`, before the deadline its author signed, under the request's own
  capability and never the depositor's. The depositor is answered `202` with `{admitted: true}`. Until now
  the inbox filed such a request in its mailbox, answered `200`, and never ran it. The depositor's refusals
  are `400 invalid_request` (a wrapper or request that does not decode, no `deliver_to`, an `audience`
  that is not this peer, an `expires_at` beyond the carried horizon), `401 authentication_failed` (the
  wrapper or the request not signed by the request's `author`), `403 request_expired` (the wrapper's
  deadline has passed) and `409 duplicate_request_id` (already admitted). A refusal by the request's own
  verification is delivered once to its `deliver_to` as a `system/inbox/delivery` carrying the refusal's
  `status` and error. Admission records are kept at `system/inbox/admitted/{hex(hash)}` until
  `expires_at` plus the skew allowance. The carried horizon defaults to one hour
  (`entity_inbox::DEFAULT_CARRIED_HORIZON_MS`; `InboxHandler::with_carried_horizon_ms`).
- **The terminal relay hop** (`EXTENSION-RELAY` v1.6 §3.1.1). When the destination's verified inbox-relay
  declaration names an `inbox`, the terminal relay delivers the inner envelope, unaltered, as the content
  of a `system/inbox:receive` it authors there, and answers the destination's refusal of that deposit as
  the hop's own. With no declared inbox it delivers the inner envelope's bytes as before. `ForwardCtx`
  gains `carried_inbox`; `InboxRelayData` gains `inbox` and `carried_horizon_ms`; the `system/relay` grant
  adds `system/inbox` `receive`.
- `HandlerContext` gains `admit_carried` (`entity_handler::AdmitCarriedFn`), set by the dispatcher on every
  context it builds, with a builder setter. A struct literal must name it.
- New: `entity_types::InboxCarriedData`, `TYPE_INBOX_CARRIED`, `INBOX_ADMITTED_PREFIX`;
  `entity_protocol::carried::carried_admission_structure_refusal`.

#### Changed

- The handshake's advertisement filter logs every grant entry it drops at `warn`. An entry is kept only
  when one advertised handler covers it, so an entry naming several handlers should be split.

### SDK and bindings

- **`ComputeOps::install` carries the chain of every literal capability in the subgraph it installs**
  (`GUIDE-CAPABILITIES` §8.5). The responder reads such a capability's chain from the request alone, and the
  SDK sent none, so installing any subgraph whose `compute/apply` names a literal capability failed `404
  chain_unreachable`. The Godot and shell `compute install` paths call it and are fixed with it. The SDK's
  `compute` feature now depends on `entity-compute` directly.

#### Breaking

**Breaking: yes.**
- **The synchronous writes are removed:** `StoreAccess::{put, put_content, remove}`, `Scope::{put, remove}`,
  `PeerManager::put_entity`, `PeerContext::{mint_chain_capability, mint_chain_capability_bound}`. Use
  `put_async`, `put_content_async`, `remove_async`, `put_entity_async`, `mint_chain_capability_async` and
  `mint_chain_capability_bound_async`: each waits until the write is kept and reports what happened. The
  awaited mints keep the token's issuance record before returning it.
- **`PeerContext::put`/`put_cas` and `EntitySDK::put`/`put_cas` return `(Hash, WriteOutcome)`.** A `207`
  is `Ok((hash, WriteOutcome::Halted(cascade)))` (was `Err("unexpected status 207")`).
- **`PeerContext::{get, list, has, remove}` return owning futures (`SdkFuture`)**, as `put` and `execute`
  do. A caller that awaits them is unchanged. The Web Worker host no longer panics on two requests at once.
- **`PeerContext::content_remove` and `content_remove_if_unbound` are `async`.** They walk the live set
  through reads that wait. New variant `ContentRemoveOutcome::Unchecked`: the index or a body on the path
  could not be read, so nothing is removed.
- **`PeerContext::bundle_cross_peer_chain` is `async`**, and refuses a held link it cannot read.
- The SDK's owner self-capability revocation check and the subscribe's delivering-engine identity refuse
  an unreadable read instead of treating it as absent.
- **The SDK's deliver tokens name the handler they deliver to, and travel with their signature.** A
  subscription's token named `system/inbox`, while its delivery handler is `system/sdk/subs/{id}`; it was
  delivered only because no arrival checked it. The token now names the handler the uri resolves to at the
  subscribing peer, and the token's signature and its granter's identity ride with `subscribe`, so a
  publisher can check where it came from.
- **`L1SubscriptionEvent.path` is `Option<String>`.** It is `None` for a notification at the `event`
  disclosure level, which names no path. Such notifications used to be dropped. `new_hash` and
  `previous_hash` are `None` with it. A follow mirror skips them, and so does the Web Worker host, which
  does not turn them into a `Change`. The Godot binding reports an empty path.

#### Added

- `PeerContext::keep()`: waits for the writes every IndexedDB store on the thread took outside a dispatch.
- `PeerContext::opfs_health()`, `Peer::opfs_health()`, `PeerContext::discover_handler_bindings()`.
- `StoreAccess::read` and `entity_sdk::body_copy`: the synchronous read a render draws from. A body the
  store answers at once is returned at once; one it must wait for answers `HeldRead::Loading` and fills a
  bounded process-wide copy; a failed read is `HeldRead::Unreadable`, never absent. `StoreAccess` also
  gains `load`, `load_by_hash`, `header`, `hash_at`, `has_content` and `list_entities_async`.
- `HandlerInfo::from_entity` is public.
- `entity-local-files`' vocabulary (`types`, `domain_types`) builds for wasm32; `decode_hash_record` and
  `value_to_u64` are re-exported at the crate root.
- The worker protocol is version 16: `ContentGet`, `ContentHas`, `ContentPut`, `MemoryStats` and
  `RenewPeer` requests.
- **A browser WebRTC link ends when the browser calls it `disconnected`**, not ~30 s later at `failed`, so
  a peer no longer reads connected over a dead link; a `disconnected` that ICE would have recovered now
  costs one fresh negotiation. `MainThreadWebRtcEstablisher` gains `close_peer` and
  `close_peer_opened_before` (close a link this side stopped using, on both sides, sparing a re-dial
  that opened after the failure) and `with_transport_over` (told when the far side ends an open link).
- **Composing an extension through the SDK.** `PeerContextBuilder` and `EntitySDKBuilder` gain
  `handler()` (an extension's own `dyn Handler`, which has no `HandlerSpec`/`HandlerBody` form) and
  `with_seed_policy()` (its admission grant; accumulates across calls). `EntitySDKBuilder::sqlite()` makes
  the SDK's *default* peer durable on native, which no constructor could do before.
  `PeerManager::from_sdk(sdk, connector_override)` manages an `EntitySDK` the caller built; it is the one
  road to a durable native default peer, and there is no per-combination constructor beside it.
- `PeerContext::add_local_root` and `PeerContext::start_local_watcher` (feature `local-files`, native):
  mount a directory, and watch it disk → tree. Tree → disk needs no verb: `start_engines` already runs it
  wherever `entity-peer/local-files` is compiled in.
- `entity_sdk::build_put_params` is public, for a `put` at another peer's tree.
- A subscription cancel that is refused, fails or is never sent (no runtime) is logged at `warn`; the raw
  handle reads the cancel's answer instead of discarding it.

### EXTENSION-DURABILITY removed

**Breaking: yes.** The durability extension is withdrawn from the specifications. Nothing replaces it: a
write's answer reports what the write did. Removed:
- the `entity-durability` crate (`extensions/durability`) and `entity_peer::durability`;
- `PeerConfig.durability_policy`, `PeerBuilder::durability_policy`, `PeerShared.preserved_requests`;
- `ParsedResponse.durability`, `entity_protocol::build_execute_response_full` (use
  `build_execute_response_with_included`); `entity_peer::connection::build_202_response` takes the request
  id only;
- `entity_handler::STATUS_PRECONDITION_FAILED` (`412`);
- `entity_types::{TYPE_DURABILITY_REQUEST, TYPE_DURABILITY_RESULT}`;
- the published type descriptors `system/durability-request`, `system/durability-result` and
  `system/durability-advertisement`, and the members `durability_request` on `system/protocol/execute` and
  `durability` on `system/protocol/execute/response`.

On the wire, a `durability_request` is an unknown member and is ignored. No response carries `durability`;
the `409` on a replayed durable request and the `412` are gone, and nothing is preserved at
`/{peer}/system/inbox/{request_id}`. A peer no longer publishes `/{peer}/system/durability`. A request with
`deliver_to` is still answered `202`.

### Published type descriptors

**Breaking: yes.** Besides the changes named above, the published descriptor set changed:
- **Added:** `system/protocol/connect/session-proof`, `system/signature/keep-request`,
  `system/signature/keep-result`, `system/revision/merge-params`, `system/revision/pull-params`,
  `system/revision/ancestor-params` (`prefix` required), `system/capability/multi-granter-group`, `system/capability/withdrawal`,
  `system/capability/revoke-result`, `system/inbox/carried`.
- **Removed:** `system/durability-request`, `system/durability-result`,
  `system/durability-advertisement`.
- **Changed:** `system/peer/inbox-relay` (`inbox?`, `carried_horizon_ms?`), `system/signature` (no
  `algorithm`), `system/quorum/verify-result` (`reason?`), the connect
  types (session proof `channel` and `declarations` required),
  `system/protocol/execute` (`audience`, `expires_at`; no `durability_request`),
  `system/subscription` (`subscriber_capability?`, `disclosure?`), and
  `system/subscription/notification` (`uri` is optional).
- **Changed at a SHA-384 home format only:** the five built-ins that carry inline field
  constraints (`system/type/compatibility-report`, `system/type/compatible-request`,
  `system/type/converge-request`, `system/type/reconcile-request`, `system/type/violation`) hash
  each constraint under the home format, as the descriptor itself is hashed. They used SHA-256, so
  on a SHA-384 peer those five descriptors' hashes change. Nothing changes at SHA-256.

No published artifact path moved other than the removed `extensions/durability/` crate.

### Peer start, network and handler registration

**Breaking: yes.** Each change below alters an answer or a stored record an existing caller can observe.

**`system/handler:register` refuses a manifest `pattern` that differs from the resource's by any byte.**
An empty `pattern` and a `pattern` that is not text were treated as absent, and the handler was installed at
the resource's pattern. Both are now `400 manifest_pattern_mismatch`, and nothing is installed. A null
`pattern` is absent.

**A peer's start leaves no liveness record claiming a live session** (core §3.13). Before it accepts a
connection, a starting peer rewrites every `system/peer/status` entry reading `connected` or `suspect` as
`disconnected`, with no `connection` and no `reason`; an open failure episode's `failing_since` is kept, and
otherwise set to the start. It removes every `system/connection` entry. A peer that was killed, rather than
shut down, used to restart with its old `connected` records standing, sometimes for weeks. A store that
cannot list, read or rewrite these records now fails `build()`. **A closed or failed session's
`system/connection` record is removed**, no longer rewritten with status `closed`: §3.13 keeps no record of
a closed session, and `CONNECTION_STATUS_CLOSED` is no longer written. A reader that looked for `closed`
finds no record.

**Overlapping `maintain-peer` calls for one peer answer as if made one at a time** (EXTENSION-NETWORK
§4.1). Calls that waited on a first connection that failed answered `200` naming a session that had just
been dropped, and left a retry continuation bound; they now answer `502 connection_failed` and leave
nothing. Calls that connect together install one set of lifecycle subscriptions and answer one
`session_id`. A continuation graph that survived a restart counts as an existing relationship. A first
call to an unreachable peer is `502`, as before.

**A custom handler with a bare pattern is dispatchable.** `PeerBuilder::handler` (and the SDK builders'
`handler()`, which forward to it) registered `pattern()` verbatim, while its manifest was written at
`/{peer_id}/{pattern}` and resolution asks the registry at that qualified prefix. A bare `app/echo` was
therefore never found, and every dispatch to it was refused `501 unsupported_operation` as a
tree-only handler with no runnable body. A bare pattern and one qualified with this peer now both
register at the qualified key (`HandlerRegistry::register_at`, new). **A pattern qualified with another
peer, or absolute under no peer, now refuses `build()`**; before, it built and could never be reached.

**Hashes a peer authors or checks follow its format, not SHA-256.** On a SHA-384 home format, a
substitute-source fetch is checked under the format of the hash it was asked for (it could never
match before, so every fetch was discarded), and the `202` acknowledgement's null result is hashed
under the home format, as a parsed one is.

### Error enums

None of these enums is `#[non_exhaustive]`, so an exhaustive `match` downstream must change.

**Breaking: yes.**
- `entity_protocol::ProtocolError`: added `NoIssuanceRecord`, `RequestExpired`, `UnsupportedHashType`;
  removed `InvalidNonce`, `InvalidSignature`, `MissingSignature`, `SignerMismatch`.
- `entity_wire::WireError`: added `ClosedWrapper`, `NonCanonicalEcf`, `RootHashMismatch`,
  `UnsupportedContentHashFormat`.
- `entity_peer::PeerError`: added `ConnectionBroken`, `NoOriginatingAuthority`, `NotAdmitted`,
  `NoUnrevokedCandidate`, `Storage`.
- `entity_store::StoreError`: added `Full`. `entity_store::CasError`: added `Refused`.
- `entity_tree::TreeError`: added `Refused`.
- `entity_content::VerifyError`: added `Unreadable`. `entity_content::EnsureClosureError`: added
  `TooLarge`.
- `entity_identity::VerifyCertError`: added `Confined`.
- `entity_quorum::QuorumError`: added `ChainForked`, `NotFound`.
- `entity_type_system::CompareError`: added `Storage`.
- `entity_relay::ForwardOutcome`: added `Refused`.
- `entity_sdk::ContentRemoveOutcome`: added `Unchecked`.
- `entity_peer::IngestError`: removed `SignaturePathConflict`.
- Removed with their crates or features: `entity_durability::DurabilityLevel`, `entity_store::PersistError`.

## [0.10.0] — 2026-09-21

Development lands on `dev`; `master` carries the last release.

### Changed in ways that can break an existing caller

**Breaking: yes**, on all three counts — an exported signature moved, a published path
went away, and refusals that a peer can observe changed their `status`/`code` pair. This
section had said *Documentation* and nothing else, which was a false summary of the
tree: read it as the correction, not as a late addition.

**A published file is gone.** `conformance/vectors-v1.cbor` has been in every release
since `v0.8.0` and is **not** in this one. The corpus it carried was superseded and
de-versioned; the file that replaces it is `conformance/conformance-vectors.cbor`, and
`conformance/MANIFEST.md` carries both digests so the two are distinguishable by content
rather than by filename. **Anything pinning the old path gets a 404** — repoint it. The
new corpus is 71 vectors and is not a rename of the old 69; it is a different corpus.

**Exported items that moved.** Each needs a caller edit, not a recompile:

- `entity_capability::canonicalize` returns `String`, not `Option<String>`. The two
  reserved shapes it used to answer `None` for — a `./`- or `../`-leading path, and a bare
  `*/rest` — now canonicalize to the `NEVER_MATCH` sentinel, which matches nothing in
  either operand of `matches_pattern`. A caller that treated `None` as *reject* and
  `Some` as *admit* now admits a grant that covers no path, which is the intended
  §5.4 reading; a caller that needs the old rejection must test for the sentinel.
- `entity_relay::CODE_UNKNOWN_OPERATION` is removed. Use
  `entity_relay::CODE_UNSUPPORTED_OPERATION`. The string moved too — see the wire note
  below; this is not a pure rename.
- `entity_relay::ModeStore::put` takes two further arguments, `cost: u64` and
  `now_ms: i64`, so the store can account for live bytes against a retention window.
- `entity_signaling::webrtc::find_counterpart_offer` takes `&[Collected]` where it took
  an `IntoIterator`, plus a third argument, the caller's own peer id. It now returns the
  **newest** unanswered counterpart offer rather than the first one it finds, and skips
  offers this peer has already answered.
- `entity_peer::remote::RemoteState::remove_inbound` is removed; the eviction it wrapped
  is reached through the teardown path that owns it.

**Error enums gained variants, and neither is `#[non_exhaustive]`.** An exhaustive `match`
downstream stops compiling until the new arms are handled:

- `entity_protocol::ProtocolError` — `IncompatibleProtocol`, `InvalidRequest(&'static str)`,
  `InvalidNonce(&'static str)`, `IdentityMismatch(&'static str)`.
- `entity_wire::WireError` — `CborTag { offset }`, `IncludedKeyMismatch { key, actual }`,
  `TruncatedFrame`.

**Public structs gained public fields**, so a full struct literal no longer compiles
(`..Default::default()` is unaffected where a `Default` exists): `PeerConfig`
(`relay_store_retention_ms`, `relay_max_storage_bytes`), `Connection` (`local_protocols`),
`ForwardRequest` (`expires_at`), `AdvertiseLimits` (`max_retention_ms`), `StoredEntry`
(`cost`).

**Refusals a peer can observe changed.** These are wire-visible and a conformance
expectation pinned to the old pair will fail:

- An unimplemented relay operation answers **`501 unsupported_operation`**, not
  `400 unknown_operation`. The old code was a minted synonym in no spec code set, and the
  old status told the caller its request was malformed when the request was fine.
- A CBOR **tag** (major type 6) anywhere in a frame is refused `400 non_canonical_ecf`
  rather than being decoded. Tags are not part of ECF; this is a pre-admission refusal
  distinct from *these bytes do not decode*.
- An EXECUTE whose handler URI names a peer that is not us is refused
  `400 invalid_request`. It was previously served — our handler ran under their address.
- A pre-`hello` `authenticate` is discriminated on the frame's operation rather than on
  connection state, so it is no longer processed as a `hello` and no longer answers
  `400 handshake_failed`.
- Capability `exclude` is honoured at sites where it previously failed open, and the
  authorization subject is the first effective target rather than the raw request path.
  A grant that was accepted before may now be refused; that is the fix.
- Relay storage is bounded: entries carry a byte cost against a retention window, and a
  `put` over the ceiling is refused `507`. A payload over the frame ceiling is `413`.

**Kernel consumers should expect to edit, not just re-pin.** `PeerConfig`, `ProtocolError`
and `WireError` are all on the embedding path, so a downstream peer moving to this release
does more than bump a ref.

### Documentation

- **`AGENTS.md` split into `AGENTS.md` + `docs/agents/memory/`.** It had reached
  217,374 bytes — one file, loaded in full by every agent, holding both *how to
  work here* and every failure mode this implementation has earned. `AGENTS.md`
  is now ~17 KiB of the first thing; the 55 catalogued anti-patterns moved
  verbatim into eight topic files indexed **by symptom** in
  `docs/agents/memory/INDEX.md`. Nothing was deleted, and the scripts that
  performed the move are in `tools/` so the diff is checkable as a move.
- **`README.md`** gained a *Working on this repo* section and had two lines
  corrected that had been wrong for some time: `make check` is `lint + test +
  godot` (not `lint + test`), and the downstream-consumer example pinned a
  release tag that does not exist. The **standalone-build contract is now
  measured** rather than asserted: a clean clone with no sibling checkouts
  present runs `make test` green — 131 suites, 2,774 tests, exit 0.
- **Routing packets moved to `docs/outbox/`**, with the receiving half
  (per-counterpart watermarks) in `docs/status/TRACKER-*.md`. Internal;
  neither publishes.
- **`CANONICAL-DOCS.toml`** now declares what each documentation directory *is*,
  so the release gates stop inferring it from path names.

## [0.9.0] — 2026-08-23

_This number is this implementation's own, not the protocol's_ ([ADR-0002]:
3-field SemVer per implementation, spec level carried out-of-band). **0.9.0 and
not 0.8.1** because the changes below are breaking for a consumer — the `log`
decoder split from `fetch`, optional arrays remodelled from `Option<Vec>` to
`Vec`, the §10.3 seam returning `Result` where it returned `Option`, a new
dispatch-ceiling type in the peer's signature — and pre-1.0 SemVer puts breaking
in MINOR. **0.9.0 and not 0.8.2** because 0.8.2 is `entity-core-protocol`'s
release number and this repo never chose it. `entity-core-go` and
`entity-core-py` independently reached 0.9.0 by their own derivations; that is a
coincidence, not a fleet version.

Work since `v0.8.0` (311 commits on the development line). Curated by consequence
rather than exhaustive — `docs/STATUS.md` carries the per-packet narrative, and
every measurement quoted below is stated here in full: the validation reports it
was drawn from are internal working memory and do not publish.

**Cross-impl state at this entry.** `scripts/validate-complete.sh rust` (core-go's
release gate) — **`REAL_EXIT=0`, all six passes exit 0**, which had not previously
been true at this seat. Pass 1 **1611 · 1601P · 10W · 0F · 0S**; pass 1b **755 · 645P
· 7W · 0F** (103 profile-keyed skips, exempt by V7 §9.0); pass 2 **55/55**; pass 3
**registry_issuer 32/32** + **substitute 8/8**. Two declared exclusions
(`docs/validation/CONFORMANCE-EXCLUSIONS.md`) are *not* passes and are not counted.

### Security

- **Persisted private keys are `0600`, set at creation** — both the Ed25519 and
  Ed448 `save_to_file` arms route through one `write_private_key_file` (`O_CREAT`
  with mode, plus a permission clamp on the open fd so re-minting over an existing
  `0644` key repairs it). Previously world-readable. Release blocker B-1.
- **A tampered interior HAMT node is a forgery, not an absence** — a node whose
  bytes failed verification left `VerifyingFetchStore::get` by the same door as a
  node that was never published, so `resolve` answered `Ok(None)` ("the publisher
  never bound that key") about an origin that had just served a forgery. Reached
  every consumer of a signed root. The mismatch is now latched and checked before
  `resolve` believes a `None`.
- **The in-process sub-dispatch path ran no authorization check of any dimension**
  (§5.2 D1) — proven by enumerating every authorization symbol across the whole
  function, not by grep. Fixed with a new `DispatchCeiling::{PeerRoot,
  Handler(Option<_>)}`, because `Option<CapabilityToken>`'s `None` had to mean
  *deny* for a grantless handler and *allow* for the peer's own entry points.
- **Capability temporal terms cannot wrap on either side of the wire** (CAP-6) — an
  `expires_at` above `i64::MAX` was encoded negative, and an unrepresentable one was
  *decoded as absent*, i.e. ingested as a capability that never expires while
  core-go refused the same bytes. Mint, encode and decode are all bound now.
- **`request`-minted root tokens are clamped** to `MIN(caller_cap.expires_at, now +
  policy.ttl_ms, now + request.ttl_ms)` (§6.2 step 4), and the hypothetical probe
  that made the mint unreachable — every expiring caller got a 403 — is built with
  the clamped value.
- **The §4.3 pin-delta predicate compares raw field bytes**, never decoded structs:
  a decode-then-re-encode compare drops forward-compat keys and reads a changed pin
  list as "no change", rewriting the registry's most privileged row under
  `registry-configure` alone.
- **`compute/apply` on a builtin path rejects a carried `capability`/`resource`**
  (§2.1 Q23) at both arms, including the unrecognized-bare-name fall-through that
  reached external dispatch with them still attached.
- Registry `revoke`/`renew` verify the caller at all three layers; the §6a.6
  by-target revocation index is consistent across its read *and* write shapes;
  `--signaling-node` no longer seeds a `default` capability policy.

### Added

- **COMPUTE v3.24→v3.26** — the four collection primitives (`range`, `group-by`,
  `concat`, `assoc`), their five spec-pinned args types, the v3.25 corner rulings,
  and the contained-error boundary. C-11 Corner 1 (`map`'s output element is a
  contained position, with a carve-out keyed on the shared-resource criterion and
  on the error `code`), C-12, and D3 (`concat-args.collections` as a scalar hash).
- **REGISTRY** — v1.13 TTL cascade and ceilings, v1.19's §4.1b broad/narrow
  classifier, §4.3 `set-resolver-config`/`get-resolver-config`, the §6a.9 peer-issued
  carrier with its manual-approval path, and R-27's four pin-authority clauses.
- **SIGNALING / NETWORK / WebRTC** — the §6.1 sealed deposits, the §6.3 container
  (parametric over key type), §6.5 symmetric originate and mutual minting, §7
  rendezvous-key narrowing, §6.7.1 multi-reflector NAT probing, §6.7.2
  check-reachability, and the browser arm of the §10.3 establisher seam across the
  wasm worker boundary.
- **wasm worker stack** — control plane versioned to `PROTOCOL_VERSION` 12, WebRTC
  provisioning, per-peer install reporting, ICE gathering observability.
- **SDK** — `follow()` subtree mirroring, `FollowMode::Continuation`,
  `ContinuationSpec`, and the §10.3 seam exposed on the builders.
- **Peer/CLI** — §6.9a `--seed-policy` (the third posture between open access and
  the bare floor), `--signaling-node`, `--ws-listen`, signed-root republish on every
  tree-root change, and single-flight establishment per peer.
- **Continuation §3.10 marker collection** — a MUST-write now has a named reaper,
  swept at the top of the bind path, wired at every binder.
- `docs/validation/CONFORMANCE-EXCLUSIONS.md` — declared exclusions, each with the
  in-process satisfaction and the mutation that proves it has teeth.

### Changed

- **`log` takes `start_at`; `fetch` keeps `since`** (§4.4.2). The two operations had
  shared one decoder while `since` meant an exclusive watermark walking newer on one
  and an inclusive cursor walking older on the other — the same argument returned
  disjoint sets with no error anywhere. The decoder and the SDK builder are split.
- Optional arrays are encoded by **absence**, not `[]`, and modelled as a plain
  `Vec` rather than an `Option<Vec>`.
- `system/inbox/delivery` and `system/subscription/notification` are cut — the
  one-round MUST.
- The §4.1 registry filter is a pure function of the name, and `name_constraints`
  is §4's one matcher (both arch rulings; neither seat's original reading survived).

### Fixed

- §4.4.17 V6 exclude-pattern validation at the writer, covering `exclude_types` as
  well as `exclude`; the REGISTRY §4 dispatch grammar refuses nothing, and says so
  at the matcher.
- §4.4.18 revision merge total order at both sites; §4.6 type patterns defer to the
  §5.4 matcher.
- Hash-width assumptions swept per SPECIFICATION-FORMAT §8.4.5 — the content-URL
  builders were already right but one guarding test was a tautology; two genuine
  fixed-width pins (`revision::is_prefix_config_path`, `store::opfs` framing) were
  write-shape/read-shape asymmetries inside a single file.
- The v1.22 §4.3 fail-closed bundler no longer 502s reentrant
  `system/validate/dispatch-outbound` — it reads in-band authority for transport
  assembly while still refusing an unresolvable granter.
- The §A1 eviction no longer kills the loop that owes the §5.4 escalation.
- `canonicalize` resolves `entity://` to the address it names.
- Four v3.24 args-type descriptors were answerable but unadvertised — the third
  registration site.
- **`system/substitute/http` is registered on the peer** (EXTENSION-SUBSTITUTE §6/§7)
  — it was built, tested and reachable from nothing, which is why the release gate
  scored it as an unexercised surface. Registering it exposed four conformance
  defects, all now fixed: §2.3's `entry` was encoded as a CBOR `bstr` where go and py
  carry the source entity as a **value** (our encoder and decoder were wrong
  together, so the round-trip was green throughout); the §7 plaintext refusal
  answered 400 rather than **403**; and §2.2's `content_url_prefix` — REQUIRED, with
  the spec naming optional-with-derivation non-conformant — was derived from
  `tree_url_prefix`, in both the absent and the empty-string forms.

### Known gaps

- The §3 substitute chain-consult orchestrator (`ChainConsultHook`) is not registered
  as a `MissResolver` on any peer. This does not affect wire conformance — Ruling 4
  makes `claimed_source_peer_id` local dispatcher context, so the §3 chain is
  undrivable over the wire in all three implementations by design — but the
  `TV-SS-*` vectors remain satisfied in-process only. Declared in
  `docs/validation/CONFORMANCE-EXCLUSIONS.md`.
- COMPUTE §5.2 has no request field for evaluation **depth**, so a depth-declaring
  conformance vector has no wire representation at any seat. Logged in
  `docs/SPEC-AMBIGUITIES.md` and routed upstream.
- Remaining items tracked in `docs/BACKLOG.md`; spec under-specifications in
  `docs/SPEC-AMBIGUITIES.md`.

## [0.8.0] - 2026-06-21

- Initial public research-preview release.

[ADR-0012]: https://github.com/entity-church/entity-core-rust/blob/master/docs/adr/
</content>
