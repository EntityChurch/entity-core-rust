//! ⭐ The reconcile: the ledger of what it authored, the plan, the pass that re-authors policy and
//! finishes a withdrawal (`B-164`), its status for the surfaces, and [`ShareSync`].

use super::*;

// ---------------------------------------------------------------------------
// The reconcile — policy authoring AND withdrawal, driven by the shares watch
// ---------------------------------------------------------------------------
//
// ⛔⛔ `B-164`. A withdrawal used to be *drop the row; the next pass writes the
// entry empty*. That ended nothing for a peer already connected: the token it
// was handed at the handshake lives the entry's `ttl_ms` (an hour,
// [`SHARE_TOKEN_TTL_MS`]), and narrowing an entry does not touch a token
// already issued. And the pass that would have written the entry empty knew
// which keys to write from a Rust field that started empty at every boot, so a
// withdrawal followed by a reload before the next pass left the grant standing
// with no end at all.
//
// So a withdrawal is two operations, and the reconcile now does both — and
// keeps what it is doing **in the tree**, never in a field:
//
// 1. **The ledger** — one record per policy key it authored, at
//    [`entity_sdk_convention::app_paths::share_policy_ledger_path`]: the grants it wrote, and
//    the grants it is withdrawing and has not yet seen revoked. Written
//    `settled: false` **before** the `configure`, rewritten `settled: true`
//    only after every revoke answered. A crash at any point leaves a record the
//    next boot's pass finishes.
// 2. **The revoke** — every issued token of that key's grantee carrying
//    withdrawn authority ([`entity_sdk::capability::carries_withdrawn_authority`])
//    gets `system/capability:revoke`. A token none of whose grants were
//    withdrawn is not touched; one that also carried a kept grant is revoked
//    whole, and the holder's `connect:renew` mints what policy gives now.
//
// ⛔ **Every read in a pass is a DISPATCHED read**, not the mirror. On the
// Worker arm the mirror can list nothing before its snapshot lands (`B-177`):
// a pass that read the shares from it would conclude every share was withdrawn
// and revoke every grantee's token. A dispatched `system/tree:get` is the store
// on both arms, and a cold body is awaited rather than skipped (`B-161`'s
// partial set cannot happen). The watch is only the trigger.
/// Entity type of a ledger record. App-local: the convention specifies no path
/// and no record for this, and nobody else reads it.
pub const SHARE_POLICY_LEDGER_TYPE: &str = "app/entity-browser/share-policy";

/// What the reconcile authored for one policy key, and what it is withdrawing.
#[derive(Debug, Clone, PartialEq)]
pub struct LedgerRecord {
    pub key: String,
    /// The grants the entry was last written as — or is being written as,
    /// while `settled` is false.
    pub grants: Vec<GrantEntry>,
    /// Grants withdrawn from this key whose tokens are not yet all revoked.
    pub withdrawing: Vec<GrantEntry>,
    /// `true` once the entry is written AND every revoke answered.
    pub settled: bool,
    /// Why the last attempt at this key did not complete, while `settled` is
    /// false. A fact in the tree, so every surface (and a reload) reads the
    /// same failure ([`key_status`]). Absent in records written before it.
    pub last_error: Option<String>,
}

pub(super) fn grants_value(grants: &[GrantEntry]) -> Result<Value, String> {
    grants
        .iter()
        .map(entity_capability::encode_grant_entry)
        .collect::<Result<Vec<_>, _>>()
        .map(Value::Array)
        .map_err(|e| format!("grant encoding failed: {e}"))
}

pub(super) fn decode_grants(v: Option<&Value>, field: &str) -> Result<Vec<GrantEntry>, String> {
    let Some(Value::Array(items)) = v else {
        return Err(format!("ledger: `{field}` is not an array"));
    };
    items
        .iter()
        .map(|g| {
            entity_capability::decode_grant_entry(g).map_err(|e| format!("ledger: `{field}`: {e}"))
        })
        .collect()
}

/// The ledger record as an entity.
pub fn ledger_entity(rec: &LedgerRecord) -> Result<Entity, String> {
    let mut fields = vec![
        (text("grants"), grants_value(&rec.grants)?),
        (text("key"), text(&rec.key)),
    ];
    if let Some(why) = &rec.last_error {
        fields.push((text("last_error"), text(why)));
    }
    fields.push((text("settled"), Value::Bool(rec.settled)));
    fields.push((text("withdrawing"), grants_value(&rec.withdrawing)?));
    let data = to_ecf(&Value::Map(fields));
    Entity::new(SHARE_POLICY_LEDGER_TYPE, data).map_err(|e| e.to_string())
}

/// ⛔ Strict: a record that does not decode is `Err`. The pass then refuses to
/// act on that key — its grants are a fact it cannot establish (`D27`).
pub fn decode_ledger(entity: &Entity) -> Result<LedgerRecord, String> {
    if entity.entity_type != SHARE_POLICY_LEDGER_TYPE {
        return Err(format!(
            "ledger: not a ledger record: {}",
            entity.entity_type
        ));
    }
    let v: Value =
        ciborium::from_reader(entity.data.as_slice()).map_err(|e| format!("ledger: {e}"))?;
    let Value::Map(map) = v else {
        return Err("ledger: not a map".into());
    };
    let field = |k: &str| {
        map.iter()
            .find(|(key, _)| key.as_text() == Some(k))
            .map(|(_, v)| v)
    };
    let key = field("key")
        .and_then(Value::as_text)
        .ok_or("ledger: no `key`")?
        .to_string();
    let settled = field("settled")
        .and_then(Value::as_bool)
        .ok_or("ledger: no `settled`")?;
    Ok(LedgerRecord {
        key,
        grants: decode_grants(field("grants"), "grants")?,
        withdrawing: decode_grants(field("withdrawing"), "withdrawing")?,
        settled,
        last_error: match field("last_error") {
            None => None,
            Some(v) => Some(
                v.as_text()
                    .ok_or("ledger: `last_error` is not text")?
                    .to_string(),
            ),
        },
    })
}

/// Grant identity for set arithmetic: the canonical encoding. Both sides were
/// built by this module's constructors, so equal grants encode equal.
pub(super) fn grant_id(g: &GrantEntry) -> Vec<u8> {
    entity_capability::encode_grant_entry(g)
        .map(|v| to_ecf(&v))
        .unwrap_or_default()
}

/// `a` minus `b`, keeping `a`'s order and dropping duplicates.
pub fn grants_minus(a: &[GrantEntry], b: &[GrantEntry]) -> Vec<GrantEntry> {
    let drop: std::collections::BTreeSet<Vec<u8>> = b.iter().map(grant_id).collect();
    let mut seen = std::collections::BTreeSet::new();
    a.iter()
        .filter(|g| {
            let id = grant_id(g);
            !drop.contains(&id) && seen.insert(id)
        })
        .cloned()
        .collect()
}

pub fn same_grants(a: &[GrantEntry], b: &[GrantEntry]) -> bool {
    let ids = |g: &[GrantEntry]| {
        g.iter()
            .map(grant_id)
            .collect::<std::collections::BTreeSet<_>>()
    };
    ids(a) == ids(b)
}

/// One key a pass has to bring to its intended state.
#[derive(Debug, Clone, PartialEq)]
pub struct KeyStep {
    pub key: String,
    /// What the entry is written as.
    pub write: Vec<GrantEntry>,
    /// What was withdrawn from it and must be revoked from issued tokens.
    pub withdrawn: Vec<GrantEntry>,
}

/// The policy keys a pass visits: the live ones **and every key in the
/// ledger** — the ledger is what replaced the in-memory "authored last time"
/// set, so a key whose last share was withdrawn before a reload is still found.
///
/// **Stated bound:** an entry with neither a share nor a ledger record is not
/// visited, so a grant left in one is not withdrawn. Only a pre-`B-164` dev
/// profile can hold one (no release before the ledger wrote a share policy
/// entry); visiting every entry under `system/capability/policy/` would make
/// this pass the author of entries other hosts write, which is not ours to take.
pub fn plan_keys(
    shares: &[Share],
    ledger: &std::collections::BTreeMap<String, LedgerRecord>,
) -> Vec<String> {
    plan_keys_with(shares, ledger, false)
}

/// [`plan_keys`], and `default` too when `owns_default` — **the host has no other writer of
/// `default`**, so the reconcile keeps it at least [`super::policy::standing_grants`] (every peer that
/// connects may read this peer's name, share or no share).
///
/// ⛔ **Only a host whose `default` nobody else writes.** B writes its own (`backend/src/policy.rs`:
/// the doorbell, the rendezvous, and this floor beside them), and a second writer of one entry is the
/// 11-30 (e) bug — two writers replacing each other's grants whole.
pub fn plan_keys_with(
    shares: &[Share],
    ledger: &std::collections::BTreeMap<String, LedgerRecord>,
    owns_default: bool,
) -> Vec<String> {
    let mut keys: std::collections::BTreeSet<String> = shares
        .iter()
        .flat_map(|s| policy_keys(&s.audience))
        .collect();
    keys.extend(ledger.keys().cloned());
    if owns_default {
        keys.insert(POLICY_FALLBACK_SEGMENT.to_string());
    }
    keys.into_iter().collect()
}

/// ⭐ **The pure half of a pass**: given the complete share set, the ledger and
/// the kernel's entry for each of [`plan_keys`] as read now, which keys need
/// work, and what each is written as and withdraws.
///
/// **What is withdrawn is what the write removes from the entry** — the entry
/// as read immediately before it, with the ledger's `grants` and `withdrawing`
/// (stopping proposal Amendment 1, `SHARE-12`). The ledger alone is not enough:
/// a grant in the entry with no record of being written (a record lost, an
/// entry another host wrote) is replaced by `configure` all the same, and a
/// token carrying it would keep reading (`BR-20d-1`). A key needs work when its
/// entry or its record differs from what the shares ask, when something is
/// withdrawn from it, or when its record is not settled (a pass that a crash or
/// a failure interrupted).
///
/// `established` is whether every share row was read and decoded. When it is
/// not, a step that WITHDRAWS anything is dropped (`D27`: an actor that cannot
/// establish a fact does not act on it — a row it could not read may be the
/// share that still grants this), and a step that only grants proceeds. A key
/// whose **entry** is not established gets no step at all: writing over grants
/// the pass cannot see removes them without revoking them.
pub fn plan_steps(
    shares: &[Share],
    owner: &str,
    ledger: &std::collections::BTreeMap<String, LedgerRecord>,
    entries: &std::collections::BTreeMap<String, Fact<Vec<GrantEntry>>>,
    established: bool,
    request_baseline: &[GrantEntry],
) -> Vec<KeyStep> {
    plan_steps_with(
        shares,
        owner,
        ledger,
        entries,
        established,
        request_baseline,
        false,
    )
}

/// [`plan_steps`] over [`plan_keys_with`]'s keys.
pub fn plan_steps_with(
    shares: &[Share],
    owner: &str,
    ledger: &std::collections::BTreeMap<String, LedgerRecord>,
    entries: &std::collections::BTreeMap<String, Fact<Vec<GrantEntry>>>,
    established: bool,
    request_baseline: &[GrantEntry],
    owns_default: bool,
) -> Vec<KeyStep> {
    let keys = plan_keys_with(shares, ledger, owns_default);
    let writes = policy_writes_for(shares, owner, &keys, request_baseline);
    writes
        .into_iter()
        .filter_map(|(key, write)| {
            let entry: &[GrantEntry] = match entries.get(&key) {
                Some(Fact::Here(g)) => g,
                Some(Fact::Absent) => &[],
                Some(Fact::Loading) | None => return None,
            };
            let rec = ledger.get(&key);
            let mut had = entry.to_vec();
            had.extend(rec.map(|r| r.grants.clone()).unwrap_or_default());
            had.extend(rec.map(|r| r.withdrawing.clone()).unwrap_or_default());
            let withdrawn = grants_minus(&had, &write);
            let needs = !same_grants(entry, &write)
                || !withdrawn.is_empty()
                || rec.is_some_and(|r| !r.settled || !same_grants(&r.grants, &write));
            if !needs || (!established && !withdrawn.is_empty()) {
                return None;
            }
            Some(KeyStep {
                key,
                write,
                withdrawn,
            })
        })
        .collect()
}

/// What one pass did, for its log line and for a gate's `sync_awaited`. A
/// surface reads [`change_status`] instead: the tree holds what a pass did.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PassOutcome {
    /// `(key, configure status)` for every entry written.
    pub wrote: Vec<(String, u32)>,
    /// `(key, tokens revoked)` for every key whose withdrawal completed.
    pub revoked: Vec<(String, usize)>,
    /// `(key, why)` for every step that did not complete; its ledger record
    /// stays unsettled and the next pass resumes it.
    pub failed: Vec<(String, String)>,
    /// A share row was unreadable or undecodable, so no withdrawal was acted on.
    pub unestablished: bool,
}

impl PassOutcome {
    /// Every step completed and nothing was held back.
    pub fn settled(&self) -> bool {
        self.failed.is_empty() && !self.unestablished
    }
}

// ---------------------------------------------------------------------------
// Status — what a surface may say, read from the tree (B-176 item 4)
// ---------------------------------------------------------------------------
//
// `DESIGN-2026-11-20-f-SHARE-STATUS-IS-READ-FROM-THE-TREE-…`. Three facts, all
// in the tree, so the answer is the same on every surface and after a reload:
// the share rows (the person's intent), the ledger record per policy key (what
// the pass is writing and withdrawing, and its last failure), and the kernel's
// own policy entry at `system/capability/policy/{key}`. Nothing here runs a
// pass — `ShareSync` is the only runner — so a surface never races it.
/// One stored fact, as a status reads it. `Loading` is *could not look yet*
/// (a cold body, an unseeded mirror, an unreadable record) — never absence.
#[derive(Debug, Clone, PartialEq)]
pub enum Fact<T> {
    Here(T),
    Absent,
    Loading,
}

/// Where one policy key is, against what the shares ask of it.
#[derive(Debug, Clone, PartialEq)]
pub enum KeyStatus {
    /// A fact it rests on is not read yet.
    Loading,
    /// The entry is not yet what the shares ask for. `failed`: the last attempt's error.
    NotChangedYet { failed: Option<String> },
    /// The entry is written; tokens carrying withdrawn grants are not all revoked.
    Revoking { failed: Option<String> },
    /// The entry is written and nothing is outstanding.
    Settled,
}

/// ⭐ **The pure status of one key.** `shares` is the complete share set (a
/// caller that could not establish it passes nothing and says `Loading`).
pub fn key_status(
    key: &str,
    shares: &[Share],
    owner: &str,
    ledger: &Fact<LedgerRecord>,
    entry: &Fact<Vec<GrantEntry>>,
) -> KeyStatus {
    if matches!(ledger, Fact::Loading) || matches!(entry, Fact::Loading) {
        return KeyStatus::Loading;
    }
    let rec = match ledger {
        Fact::Here(r) => Some(r),
        _ => None,
    };
    let entry: &[GrantEntry] = match entry {
        Fact::Here(g) => g,
        _ => &[],
    };
    let failed = rec.and_then(|r| r.last_error.clone());
    let want = policy_writes_for(shares, owner, &[key.to_string()], &[])
        .into_iter()
        .next()
        .map(|(_, g)| g)
        .unwrap_or_default();
    // The kernel's entry is the fact; the ledger only says what is outstanding.
    if !same_grants(entry, &want) {
        return KeyStatus::NotChangedYet { failed };
    }
    let ledger_map = rec
        .map(|r| (key.to_string(), r.clone()))
        .into_iter()
        .collect();
    let entry_map = [(key.to_string(), Fact::Here(entry.to_vec()))]
        .into_iter()
        .collect();
    match plan_steps(shares, owner, &ledger_map, &entry_map, true, &[])
        .into_iter()
        .find(|s| s.key == key)
    {
        Some(step) if !step.withdrawn.is_empty() => KeyStatus::Revoking { failed },
        _ => KeyStatus::Settled,
    }
}

/// ⭐ **A withdrawal's outcome as a typed value** (stopping-a-share proposal
/// §3.2; field names are `entity-workbench-go`'s `ShareWithdrawalNotice`, so
/// the two hosts' notices line up for `SHARE-6` / `SHARE-11`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct WithdrawalNotice {
    /// The member's entry no longer carries the withdrawn grants: no new token.
    pub policy_written: bool,
    /// Every token carrying a withdrawn grant has been revoked, and answered.
    pub delivered_capability_revoked: bool,
    /// Always `false` here: under core -K a `request` token is recorded, and
    /// the withdrawal revokes it with the rest. Kept for the shared shape.
    pub request_minted_outstanding: bool,
    /// An `app/share/publication`: withdrawal UNLISTS (§2.5), it does not retract.
    pub publication: bool,
    /// The last failure, while not complete.
    pub failed: Option<String>,
}

impl WithdrawalNotice {
    /// Over every key the withdrawal touched. `None`: a fact is not read yet.
    pub fn of(statuses: &[KeyStatus], publication: bool) -> Option<Self> {
        if statuses.contains(&KeyStatus::Loading) {
            return None;
        }
        let failed = statuses.iter().find_map(|s| match s {
            KeyStatus::NotChangedYet { failed } | KeyStatus::Revoking { failed } => failed.clone(),
            _ => None,
        });
        Some(Self {
            policy_written: statuses
                .iter()
                .all(|s| matches!(s, KeyStatus::Revoking { .. } | KeyStatus::Settled)),
            delivered_capability_revoked: statuses.iter().all(|s| *s == KeyStatus::Settled),
            request_minted_outstanding: false,
            publication,
            failed,
        })
    }

    /// Done: nothing more will change what may be said.
    pub fn complete(&self) -> bool {
        self.policy_written && self.delivered_capability_revoked
    }

    /// ⛔ **The strongest claim the convention permits** — *access ended* only
    /// once every revoke has been answered; until then, at most *no new access*
    /// (§3.1). WHICH claim, not its words: the app words it
    /// (`shell::monitor::save_ack::claim_words`), and a surface never composes
    /// its own.
    pub fn claim(&self) -> Claim {
        match (
            self.policy_written,
            self.delivered_capability_revoked,
            &self.failed,
        ) {
            (true, true, _) if self.publication => Claim::Unlisted,
            (true, true, _) => Claim::AccessEnded,
            (true, false, Some(why)) => Claim::NoNewAccessFailed(why.clone()),
            (true, false, None) => Claim::NoNewAccess,
            (false, _, Some(why)) => Claim::NotApplied(why.clone()),
            (false, _, None) => Claim::Applying,
        }
    }
}

/// The six claims a withdrawal may make, strongest first. The `String` is the
/// failure's reason, carried to be shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claim {
    /// A publication, unlisted everywhere it was listed.
    Unlisted,
    /// Every key's policy changed and every delivered capability revoked.
    AccessEnded,
    /// Policies changed; a revoke failed.
    NoNewAccessFailed(String),
    /// Policies changed; revokes still out.
    NoNewAccess,
    /// A policy change failed.
    NotApplied(String),
    /// Still applying.
    Applying,
}

/// What a surface following a share change must subscribe, beside the shares
/// prefix it already watches: the ledger and the kernel's policy entries.
pub fn status_watch_prefixes(owner: &str) -> [String; 2] {
    [
        entity_sdk_convention::app_paths::share_policy_ledger_prefix(
            entity_sdk_convention::app_paths::CONVENTION_NS,
            owner,
        ),
        format!("/{owner}/system/capability/policy/"),
    ]
}

/// The kernel's policy entry for `key` on `owner` (core §6.2 `configure`).
pub fn policy_entry_path(owner: &str, key: &str) -> String {
    format!("/{owner}/system/capability/policy/{key}")
}

/// The grants of a kernel policy entry (`{peer_pattern, grants}`), through
/// the kernel's own grant decoder. Strict: a body that is not one is `Err`.
pub fn decode_policy_entry_grants(entity: &Entity) -> Result<Vec<GrantEntry>, String> {
    let v: Value =
        ciborium::from_reader(entity.data.as_slice()).map_err(|e| format!("policy entry: {e}"))?;
    let Value::Map(map) = v else {
        return Err("policy entry: not a map".into());
    };
    decode_grants(
        map.iter()
            .find(|(k, _)| k.as_text() == Some("grants"))
            .map(|(_, v)| v),
        "grants",
    )
}

/// `system/tree:get` on our own peer, by dispatch. `Ok(None)` is a 404.
pub(super) async fn get_local(
    dispatch: &entity_sdk_dispatch::dispatch_handle::DispatchHandle,
    path: &str,
) -> Result<Option<Entity>, String> {
    let r = dispatch
        .execute(
            "system/tree".into(),
            "get".into(),
            entity_sdk_dispatch::remote_read::empty_params(),
            entity_sdk_dispatch::remote_read::resource_opts(path),
        )
        .await?;
    match r.status {
        200..=299 => Ok(Some(r.result)),
        404 => Ok(None),
        s => Err(format!("get {path}: status {s}")),
    }
}

/// Every entity bound directly under `prefix` on our own peer, by dispatch:
/// the listing (strict — [`entity_sdk::decode_tree_listing`]), then each body.
/// `Err` if any read fails; a child unbound since the listing is skipped.
pub(super) async fn read_prefix(
    dispatch: &entity_sdk_dispatch::dispatch_handle::DispatchHandle,
    prefix: &str,
) -> Result<Vec<(String, Entity)>, String> {
    let Some(listing) = get_local(dispatch, prefix).await? else {
        return Ok(Vec::new());
    };
    let entries =
        entity_sdk::decode_tree_listing(&listing).map_err(|e| format!("{prefix}: {e}"))?;
    let mut out = Vec::new();
    for entry in entries.into_iter().filter(|e| e.hash.is_some()) {
        let path = format!("{prefix}{}", entry.name);
        if let Some(entity) = get_local(dispatch, &path).await? {
            out.push((path, entity));
        }
    }
    Ok(out)
}

/// The complete share set by dispatch, and whether every row was established.
pub(super) async fn read_shares_awaited(
    dispatch: &entity_sdk_dispatch::dispatch_handle::DispatchHandle,
    owner: &str,
) -> Result<(Vec<Share>, bool), String> {
    let prefix = entity_sdk_convention::app_paths::shares_prefix(
        entity_sdk_convention::app_paths::CONVENTION_NS,
        owner,
    );
    let mut established = true;
    let mut shares = Vec::new();
    for (path, entity) in read_prefix(dispatch, &prefix).await? {
        match decode_share(&entity, owner) {
            Ok(s) => shares.push(s),
            // Not a share at all (an old build's `app/share/manifest`): it never
            // contributed a grant, so leaving it out withdraws nothing.
            Err(ShareDecodeError::NotAShare { .. }) => {}
            Err(e) => {
                tracing::warn!(path = %path, error = %e, "share policy: a share row is unreadable; withdrawing nothing");
                established = false;
            }
        }
    }
    Ok((shares, established))
}

pub async fn read_ledger_awaited(
    dispatch: &entity_sdk_dispatch::dispatch_handle::DispatchHandle,
    owner: &str,
) -> Result<std::collections::BTreeMap<String, LedgerRecord>, String> {
    let prefix = entity_sdk_convention::app_paths::share_policy_ledger_prefix(
        entity_sdk_convention::app_paths::CONVENTION_NS,
        owner,
    );
    let mut out = std::collections::BTreeMap::new();
    for (path, entity) in read_prefix(dispatch, &prefix).await? {
        let rec = decode_ledger(&entity).map_err(|e| format!("{path}: {e}"))?;
        out.insert(rec.key.clone(), rec);
    }
    Ok(out)
}

/// The kernel's entry for each key, by dispatch, read immediately before the
/// pass plans — what a write would remove is read from here (`BR-20d-1`). An
/// entry that cannot be read or decoded is `Loading`, and its key gets no step.
pub(super) async fn read_entries_awaited(
    dispatch: &entity_sdk_dispatch::dispatch_handle::DispatchHandle,
    owner: &str,
    keys: &[String],
) -> std::collections::BTreeMap<String, Fact<Vec<GrantEntry>>> {
    let mut out = std::collections::BTreeMap::new();
    for key in keys {
        let fact = match get_local(dispatch, &policy_entry_path(owner, key)).await {
            Ok(None) => Fact::Absent,
            Ok(Some(e)) => decode_policy_entry_grants(&e).map(Fact::Here).unwrap_or_else(|why| {
                tracing::warn!(key = %key, error = %why, "share policy: an entry does not decode; not writing over it");
                Fact::Loading
            }),
            Err(why) => {
                tracing::warn!(key = %key, error = %why, "share policy: an entry is unreadable; not writing over it");
                Fact::Loading
            }
        };
        out.insert(key.clone(), fact);
    }
    out
}

/// Does a token issued to `grantee` belong to policy key `key`? The kernel
/// keys an entry by `hex(identity_hash)`, which is `grantee.to_hex()`; the
/// fallback entry covers anyone. A key that is not in hex form (a PeerID that
/// does not derive locally) cannot be mapped, so it matches every grantee and
/// the withdrawal rule alone decides.
pub(super) fn token_is_under_key(token: &entity_capability::CapabilityToken, key: &str) -> bool {
    let hex_form = !key.is_empty() && key.bytes().all(|b| b.is_ascii_hexdigit());
    key == POLICY_FALLBACK_SEGMENT || !hex_form || token.grantee.to_hex() == key
}

/// Revoke every live issued token under `key` that carries `withdrawn`
/// authority `kept` does not give. The count revoked, or the first failure.
pub async fn revoke_withdrawn(
    dispatch: &entity_sdk_dispatch::dispatch_handle::DispatchHandle,
    owner: &str,
    key: &str,
    withdrawn: &[GrantEntry],
    kept: &[GrantEntry],
) -> Result<usize, String> {
    let now = now_epoch_ms();
    let mut revoked = 0;
    // ⛔ `revoke` checks the caller's own grant against the marker it writes
    // (§6.8 row 1), and a local dispatch's principal is `opts.capability` alone:
    // present the owner capability or every revoke is a `403`. Read by dispatch,
    // so it is the same on both arms. The owner acting as itself — an
    // owner-road use (`B-165`'s census).
    let owner_cap = get_local(
        dispatch,
        &entity_sdk::capability::owner_capability_path(owner),
    )
    .await?
    .ok_or("the owner capability is not bound; nothing can be revoked")?;
    let as_owner = || entity_handler::ExecuteOptions {
        capability: Some(owner_cap.clone()),
        ..Default::default()
    };
    for (path, entity) in
        read_prefix(dispatch, &entity_sdk::capability::issued_prefix(owner)).await?
    {
        let token = entity_capability::CapabilityToken::from_entity(&entity)
            .map_err(|e| format!("{path}: not a token we can judge: {e}"))?;
        if !entity_sdk::capability::is_live_root(&token, now)
            || !token_is_under_key(&token, key)
            || !entity_sdk::capability::carries_withdrawn_authority(&token, withdrawn, kept, owner)
        {
            continue;
        }
        let params =
            entity_sdk::capability::revoke_params(&entity.content_hash, Some("share withdrawn"))
                .map_err(|e| e.to_string())?;
        let r = dispatch
            .execute(
                "system/capability".into(),
                "revoke".into(),
                params,
                as_owner(),
            )
            .await?;
        if r.status >= 300 {
            return Err(format!(
                "revoke {}: status {}",
                entity.content_hash, r.status
            ));
        }
        revoked += 1;
    }
    Ok(revoked)
}

/// Bring one key to its intended state: ledger (unsettled) → entry → revokes →
/// ledger (settled, or gone if the key grants nothing). Each step is
/// idempotent, so resuming from any of them is the same as running it whole.
pub(super) async fn apply_step(
    dispatch: &entity_sdk_dispatch::dispatch_handle::DispatchHandle,
    owner: &str,
    step: &KeyStep,
    last_error: Option<String>,
) -> Result<(u32, usize), String> {
    let path = entity_sdk_convention::app_paths::share_policy_ledger_path(
        entity_sdk_convention::app_paths::CONVENTION_NS,
        owner,
        &step.key,
    );
    // A retry keeps the last failure until it succeeds, so a surface does not
    // flicker between *retrying* and *changing* on every attempt.
    let pending = LedgerRecord {
        key: step.key.clone(),
        grants: step.write.clone(),
        withdrawing: step.withdrawn.clone(),
        settled: false,
        last_error,
    };
    dispatch.put(path.clone(), ledger_entity(&pending)?).await?;

    let params = build_configure_params(&step.key, &step.write)?;
    let r = dispatch
        .execute(
            "system/capability".into(),
            "configure".into(),
            params,
            Default::default(),
        )
        .await?;
    if r.status >= 300 {
        return Err(format!("configure: status {}", r.status));
    }

    let revoked = if step.withdrawn.is_empty() {
        0
    } else {
        revoke_withdrawn(dispatch, owner, &step.key, &step.withdrawn, &step.write).await?
    };

    if step.write.is_empty() {
        dispatch.remove(path).await?;
    } else {
        let settled = LedgerRecord {
            withdrawing: Vec::new(),
            settled: true,
            last_error: None,
            ..pending
        };
        dispatch.put(path, ledger_entity(&settled)?).await?;
    }
    Ok((r.status, revoked))
}

/// The folder id of a `files/{id}/` share target **of `owner`'s**, or `None`
/// for any other prefix.
pub fn person_folder_id<'a>(prefix: &'a str, owner: &str) -> Option<&'a str> {
    let rest = prefix.strip_prefix(&crate::person_files::domain_prefix(owner))?;
    let id = rest.split('/').next().filter(|id| !id.is_empty())?;
    crate::person_files::valid_folder_id(id).then_some(id)
}

/// ⭐ **One reconcile pass**, awaited: read the shares and the ledger, plan,
/// and apply each step. `Err` only if the pass could not read what it plans
/// from; a step that fails is in [`PassOutcome::failed`] and does not stop the
/// others.
pub async fn reconcile_pass(
    dispatch: &entity_sdk_dispatch::dispatch_handle::DispatchHandle,
    owner: &str,
) -> Result<PassOutcome, String> {
    reconcile_pass_with(dispatch, owner, false).await
}

/// [`reconcile_pass`], keeping `default` too when `owns_default` ([`plan_keys_with`]).
async fn reconcile_pass_with(
    dispatch: &entity_sdk_dispatch::dispatch_handle::DispatchHandle,
    owner: &str,
    owns_default: bool,
) -> Result<PassOutcome, String> {
    let (shares, established) = read_shares_awaited(dispatch, owner).await?;
    let ledger = read_ledger_awaited(dispatch, owner).await?;
    let entries = read_entries_awaited(
        dispatch,
        owner,
        &plan_keys_with(&shares, &ledger, owns_default),
    )
    .await;
    let steps = plan_steps_with(
        &shares,
        owner,
        &ledger,
        &entries,
        established,
        &[],
        owns_default,
    );
    let mut out = PassOutcome {
        unestablished: !established,
        ..Default::default()
    };
    if !steps.is_empty() {
        tracing::debug!(peer = %owner, shares = shares.len(), keys = ?steps.iter().map(|s| &s.key).collect::<Vec<_>>(), "share policy: reconciling");
    }
    for step in &steps {
        let last_error = ledger.get(&step.key).and_then(|r| r.last_error.clone());
        match apply_step(dispatch, owner, step, last_error.clone()).await {
            Ok((status, revoked)) => {
                out.wrote.push((step.key.clone(), status));
                if !step.withdrawn.is_empty() {
                    out.revoked.push((step.key.clone(), revoked));
                }
            }
            Err(e) => {
                tracing::warn!(key = %step.key, error = %e, "share policy: a step did not complete; it resumes on the next pass");
                // The failure goes in the tree, where every surface reads it.
                // Written only when it changed: a ledger write wakes the pass.
                if last_error.as_deref() != Some(e.as_str()) {
                    let rec = LedgerRecord {
                        key: step.key.clone(),
                        grants: step.write.clone(),
                        withdrawing: step.withdrawn.clone(),
                        settled: false,
                        last_error: Some(e.clone()),
                    };
                    let path = entity_sdk_convention::app_paths::share_policy_ledger_path(
                        entity_sdk_convention::app_paths::CONVENTION_NS,
                        owner,
                        &step.key,
                    );
                    match ledger_entity(&rec) {
                        Ok(entity) => {
                            if let Err(w) = dispatch.put(path, entity).await {
                                tracing::warn!(key = %step.key, error = %w, "share policy: the failure could not be recorded");
                            }
                        }
                        Err(w) => {
                            tracing::warn!(key = %step.key, error = %w, "share policy: the failure could not be encoded")
                        }
                    }
                }
                out.failed.push((step.key.clone(), e));
            }
        }
    }
    Ok(out)
}

/// ⭐ **The reconcile's scheduler: the watch that triggers a pass, and whether
/// one is running** — over [`crate::port::HostPeer`], so the page and B run
/// the same one (`DESIGN-2026-11-27-j` §6.1, S4.2). **It holds no memory of
/// what it authored**: that is the ledger, in the tree (`B-164`).
///
/// ⭐ **Why B needs it, not only the page:** keeping a folder shares our copy
/// back to its owner ([`crate::folder_sync::share_back`]), and only a pass
/// authors the grant that share names. A peer that ran the folder loop without
/// this would keep one way only.
///
/// **Scope, stated:** one peer, the one whose shares it reconciles.
pub struct ShareSync {
    watch: Box<dyn crate::port::Watch>,
    peer_id: String,
    /// A pass is in flight; a tick does not start a second one.
    running: std::rc::Rc<std::cell::Cell<bool>>,
    /// A pass that did not settle (or could not start) asks for another.
    again: std::rc::Rc<std::cell::Cell<bool>>,
    /// The reconcile keeps `default` as well ([`plan_keys_with`]). Off unless a host says so.
    owns_default: bool,
}

impl ShareSync {
    /// Subscribe the shares prefix and the ledger. The watch starts dirty, so
    /// the first [`tick`](Self::tick) performs the boot pass — which is what
    /// finishes a withdrawal a crash interrupted.
    pub fn new(port: &dyn crate::port::HostPeer) -> Self {
        let peer_id = port.peer_id();
        let app = entity_sdk_convention::app_paths::CONVENTION_NS;
        let watch = port.watch(&[
            entity_sdk_convention::app_paths::shares_prefix(app, &peer_id),
            entity_sdk_convention::app_paths::share_policy_ledger_prefix(app, &peer_id),
        ]);
        ShareSync {
            watch,
            peer_id,
            running: Default::default(),
            again: Default::default(),
            owns_default: false,
        }
    }

    /// ⭐ **This host has no other writer of `default`**: the reconcile keeps it, at least the standing
    /// floor (`policy::standing_grants`). The page says so; B does not (it writes its own). The next
    /// tick runs a pass.
    pub fn owning_default(mut self) -> Self {
        self.owns_default = true;
        self.again.set(true);
        self
    }

    /// The peer whose shares this reconciles.
    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    /// Called every frame, or on a host's interval. Cheap unless the shares or
    /// the ledger changed. The pass runs on the host's spawner.
    pub fn tick(&mut self, port: &dyn crate::port::HostPeer) {
        if let Some(pass) = self.plan(port) {
            crate::spawn::run_local(pass);
        }
    }

    /// ⭐ **The pass that is due now, as one future that borrows nothing** —
    /// `None` if one is running or nothing changed. A pass that did not settle
    /// asks for another after a pause, so a transient failure does not leave a
    /// withdrawal half done until the next change.
    pub fn plan(
        &mut self,
        port: &dyn crate::port::HostPeer,
    ) -> Option<impl std::future::Future<Output = ()> + 'static> {
        if self.running.get() {
            return None;
        }
        // Both read, so neither flag is left set behind the other.
        let changed = self.watch.take_dirty();
        let retry = self.again.replace(false);
        if !changed && !retry {
            return None;
        }
        let Some(dispatch) = port.dispatch() else {
            self.again.set(true);
            return None;
        };
        self.running.set(true);
        let (running, again, owner, owns_default) = (
            self.running.clone(),
            self.again.clone(),
            self.peer_id.clone(),
            self.owns_default,
        );
        Some(async move {
            let settled = match reconcile_pass_with(&dispatch, &owner, owns_default).await {
                Ok(o) => {
                    tracing::debug!(wrote = ?o.wrote, revoked = ?o.revoked, failed = ?o.failed, "share policy: pass");
                    o.settled()
                }
                Err(e) => {
                    tracing::warn!(error = %e, "share policy: the pass could not read what it plans from");
                    false
                }
            };
            if !settled {
                entity_sdk_dispatch::dispatch_handle::delay_ms(5_000).await;
                again.set(true);
            }
            running.set(false);
        })
    }

    /// ⭐ **The awaited pass**, for a spawned flow or a gate: the product's own
    /// path, so a gate measures what ships instead of a hand-rolled policy.
    /// Runs a pass whether or not the watch is dirty, and consumes the flag.
    pub async fn sync_awaited(&mut self, port: &dyn crate::port::HostPeer) -> PassOutcome {
        let _ = self.watch.take_dirty();
        let Some(dispatch) = port.dispatch() else {
            return PassOutcome {
                failed: vec![(String::new(), "no dispatch handle for our own peer".into())],
                ..Default::default()
            };
        };
        reconcile_pass_with(&dispatch, &self.peer_id, self.owns_default)
            .await
            .unwrap_or_else(|e| PassOutcome {
                failed: vec![(String::new(), e)],
                ..Default::default()
            })
    }
}
