//! What a share GRANTS: the policy keys, the `system/capability` entries and the token
//! configure params a share set implies.

use super::*;

/// The policy-table keys an audience is filed under — **one per member**, and
/// empty when the audience authorizes nobody.
///
/// **Plural because §3 is plural.** *"A group audience is materialized at
/// authoring time as one `audience-entry` per member, each with its own minted
/// token whose `grantee` is that member"* — so a record with three members
/// implies three policy entries, and the singular version this replaced could
/// only ever express one. There is no group identifier anywhere in the check
/// path, and both alternatives that would put one there are foreclosed by
/// landed core text.
///
/// **Not the same string as the grant's `peers` scope**, and conflating the two
/// is a trap: inside a [`GrantEntry`] a public audience is `peers: ["*"]`, but
/// the *policy path segment* has its own grammar
/// (`extensions/capability::is_valid_peer_pattern` — the literal
/// [`POLICY_FALLBACK_SEGMENT`] `"default"`, a §3.5 invariant-pointer hex, or a
/// Base58 PeerID). `"*"` is **not** a valid segment, so a public share files
/// under `default`, the entry the kernel falls back to for a peer with no
/// entry of its own.
///
/// **A publication still files under `default`, and §2.5 is not contradicted by
/// that.** *"No audience and no grant"* is a statement about the audience
/// model — there is no per-member token and nobody to enumerate — not an
/// instruction to author nothing. On this substrate a read still passes
/// `check_permission`, so `default` is *how* the promise that follows it
/// (*"authorization at fetch is none required, pull-only"*) is delivered:
/// the fallback entry is what makes a stranger holding no token of their own
/// able to fetch. Authoring nothing would leave the bytes unreachable under
/// real enforcement, which is the opposite of what the type means.
///
/// A **self-only** audience returns no keys at all: there is nobody to author a
/// policy for, and writing an entry keyed by our own id would be authorizing
/// ourselves against our own tree.
///
/// ⛔⛔ **A member is keyed by their IDENTITY HASH, not their PeerID, whenever the
/// PeerID derives one** — and this is not a style choice. The kernel reads the
/// hex form first and treats a Base58 entry as the **pre-contact** affordance:
/// on first match after a handshake it re-binds that entry under the hex key
/// and deletes the Base58 one (V7 §3.6 v7.65, `lookup_policy_entry`). So a
/// writer that keys by PeerID authors exactly once: every later change — a
/// second folder, *let them keep it in sync* — lands under a Base58 key the
/// kernel no longer reads, shadowed for good by the hex entry it made from our
/// first write. Measured (`folder_sync::two_peer_tests`): reconcile `200`,
/// renew `Ok`, the renewed grant without the new entry, `revision:fetch` `403`.
///
/// A PeerID that does not derive locally (SHA-256 form, or a test's fake id)
/// keeps the Base58 form, which is what that form exists for.
pub fn policy_keys(audience: &Audience) -> Vec<String> {
    match audience {
        Audience::Public => vec![POLICY_FALLBACK_SEGMENT.to_string()],
        Audience::Direct(members) => members.iter().map(|m| policy_key_for(&m.grantee)).collect(),
    }
}

/// The policy path segment the kernel reads for `peer_id` — see [`policy_keys`].
pub fn policy_key_for(peer_id: &str) -> String {
    entity_crypto::PeerId::from(peer_id)
        .identity_hex_local()
        .unwrap_or_else(|| peer_id.to_string())
}

/// Group every share into the policy entries they collectively imply:
/// `(policy_key, grants)`, sorted by key.
///
/// **This is the whole reason the function exists, and it is a silent-data-loss
/// guard.** `system/capability:configure` writes ONE entry per `peer_pattern`
/// and *replaces* it (`handle_configure` ends in `location_index.set`, storing
/// the params entity as-is). So a naive "author this share's grant" call is
/// last-write-wins: sharing a second file with the same audience would revoke
/// the first, and nothing would report it — the first share's row would still
/// be listed, still look shared, and no longer be readable.
///
/// The entry for a key is therefore the **union of the grants of every share
/// filed under it**, recomputed and rewritten whenever the share set changes —
/// on publish *and* on withdrawal. Callers must pass the complete share set,
/// never a delta.
pub fn policy_entries(
    shares: &[Share],
    owner: &str,
    request_baseline: &[GrantEntry],
) -> Vec<(String, Vec<GrantEntry>)> {
    let mut by_key: std::collections::BTreeMap<String, Vec<GrantEntry>> =
        std::collections::BTreeMap::new();
    for share in shares {
        // One grant per member: a record naming three peers authorizes each of
        // them separately, which is §3's per-member-token model and not a
        // group identifier smuggled into a key.
        //
        // ⭐⭐ **And each member's own ROLE** (11-29 (b)): the versions half is
        // derived from that member's entry, so one member who can edit widens
        // nobody else. A publication's readers can only view.
        let keyed: Vec<(String, bool)> = match &share.audience {
            Audience::Public => policy_keys(&share.audience)
                .into_iter()
                .map(|k| (k, false))
                .collect(),
            Audience::Direct(members) => members
                .iter()
                .map(|m| (policy_key_for(&m.grantee), m.versions))
                .collect(),
        };
        for (key, versions) in keyed {
            let grants = by_key.entry(key).or_default();
            // One copy of an entry two shares both derive (the signature half).
            for g in share.grants_for(owner, versions) {
                if !grants.contains(&g) {
                    grants.push(g);
                }
            }
        }
    }
    union_request_baseline(&mut by_key, request_baseline);
    union_standing(&mut by_key, owner);
    // ⛔ **No delivery-callback grant** — *you may dispatch `receive` at me* is
    // not authored for anyone (`B-191`). Under deliver-token DRAFT 2 a
    // publisher presents the deliver token the subscriber minted in
    // `subscribe_at`, so a watch needs nothing from us beyond the share.
    by_key.into_iter().collect()
}

/// **`APP-CONVENTION-SHARE` v0.2.1 §2.5's `[SHOULD]`, and it runs in the
/// opposite direction from everything else in this module.**
///
/// Every other rule here is about *granting* — this one is about not silently
/// *revoking* something we never granted.
///
/// `ENTITY-CORE-PROTOCOL` §6.2 makes the **same** `default` entry a **union
/// term** at §4.4's authenticate-response and a **per-peer ceiling** at
/// `system/capability:request`. Both are intended, and §6.2 also says that with
/// **no** entry the request-time flow *"works by skipping the policy ceiling —
/// step 3 only enforces bounds that exist."*
///
/// > **So writing a `default` entry where a deployment had none converts *no
/// > request-time ceiling* into *this request-time ceiling*, for every peer
/// > holding no entry of its own.**
///
/// **The failure is silent in the direction that hides it:** the publication
/// becomes fetchable, so the change looks right, while unrelated `request`s
/// from unlisted peers start failing subset-validation. That is the
/// 13/13 → 7 P/6 F shape the kernel's own comment records, arriving through the
/// fix rather than through the ambiguity. `SHARE-10` is the vector, and **both
/// its halves are required** — a run asserting only *the publication is
/// fetchable* reports success while the regression is live.
///
/// **The rule, stated minimally: if we write the fallback key at all, we must
/// not write it NARROWER than what the deployment already intends to allow.**
/// We do not author the entry when we have nothing to say, because an absent
/// entry is a ceiling of *nothing at all*, which is the safe direction.
///
/// **Nothing supplies a baseline today, and that is measured rather than
/// assumed:** the reconcile ([`reconcile_pass`]) is the only writer of any
/// policy entry on our own peer (`backend_auth` writes to a *backend* peer, keyed by that
/// peer's id, never `default`). A deployment that grows a second writer must
/// thread its intent through here — this is the seam, and the alternative
/// (reading the live entry back before replacing it) is a sync read of a cache
/// mirror on the Worker arm, which is AP41's shape, plus an unanswerable
/// question about which grants in it were ours.
pub(super) fn union_request_baseline(
    by_key: &mut std::collections::BTreeMap<String, Vec<GrantEntry>>,
    request_baseline: &[GrantEntry],
) {
    if request_baseline.is_empty() {
        return;
    }
    // ONLY when the fallback key is already being written. Authoring it
    // otherwise would install a ceiling on a deployment that had none — the
    // exact defect this function exists to avoid, committed by the guard
    // meant to prevent it.
    let Some(grants) = by_key.get_mut(POLICY_FALLBACK_SEGMENT) else {
        return;
    };
    for entry in request_baseline {
        if !grants.contains(entry) {
            grants.push(entry.clone());
        }
    }
}

/// ⭐ **The standing floor: what every peer this one admits may read, share or no share** — today one
/// grant, `system/tree` `get` on the owner's feed profile (`/{owner}/app/feed/profile`, arch's FEED
/// F-6 draft §2.1: *a peer that wants its name seen by the peers it admits grants them read on this
/// path*). One path, `get` only: not a listing, not the feed, not the picture.
///
/// **Composed into EVERY key the reconcile writes** ([`policy_entries`], [`policy_writes_for`]),
/// `default` included when it is written, because an entry of a peer's own suppresses `default`
/// (core §4.4): a floor only in `default` would be withdrawn from exactly the peers something was
/// shared with. And because the floor is derived here, the status a surface reads
/// (`reconcile::change_status`) derives the same entry and never reads it as *not changed yet*.
pub fn standing_grants(owner: &str) -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".to_string()]),
        resources: PathScope::new(vec![entity_sdk_convention::feed::profile_path(owner)]),
        operations: IdScope::new(vec!["get".to_string()]),
        peers: None,
        constraints: None,
        allowances: None,
    }]
}

/// Add [`standing_grants`] to every entry in `by_key`.
fn union_standing(by_key: &mut std::collections::BTreeMap<String, Vec<GrantEntry>>, owner: &str) {
    let floor = standing_grants(owner);
    for grants in by_key.values_mut() {
        for g in &floor {
            if !grants.contains(g) {
                grants.push(g.clone());
            }
        }
    }
}

/// `/{owner}/system/signature/*` — every invariant pointer the owner signs at
/// (`ENTITY-CORE-PROTOCOL` §3.5). Granted `get`-only by every share
/// ([`Share::grants`]' signature half).
pub fn signature_pointers(owner: &str) -> String {
    format!("/{owner}/system/signature/*")
}

/// `/{owner}/system/signature/` — the LISTING address of [`signature_pointers`], excluded beside it
/// (CHAT DRAFT 5 §6a.4, §13; arch `-20-g` A-20g-1). A listing is a `get` at the prefix with its
/// trailing `/` (core §1.4), and §5.4's subtree arm admits it under `p/*`; an exclude without a
/// trailing `*` takes the exact-match arm, so it refuses the listing and nothing below it.
pub fn signature_listing(owner: &str) -> String {
    format!("/{owner}/system/signature/")
}

/// Build the `configure`-op params entity for one policy key. Same body shape
/// as `adapters::desktop::backend_auth::build_authorize_params` (the app) — a `grants` array plus
/// the `peer_pattern` the writer keys by — but authored on **our own** tree
/// rather than a backend's, which is the half buildout item 22 says is missing.
pub fn build_configure_params(policy_key: &str, grants: &[GrantEntry]) -> Result<Entity, String> {
    // Refuses an unreadable grant rather than re-emitting one the granter never
    // signed (§5.2 `grant_readable`, 0.8.3.24). Nothing in this crate decodes a
    // grant — every entry reaching here was built by `ShareRow::grant` or a
    // request baseline, so it is `readable: true` by construction — but the
    // error is propagated, not unwrapped: this function already returns
    // `Result`, and a panic here would be a share dialog that disappears.
    let arr: Vec<Value> = grants
        .iter()
        .map(entity_capability::encode_grant_entry)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("configure params: grant encoding failed: {e}"))?;
    let data = to_ecf(&Value::Map(vec![
        (text("grants"), Value::Array(arr)),
        (text("peer_pattern"), text(policy_key)),
        (text("ttl_ms"), integer(SHARE_TOKEN_TTL_MS as i64)),
    ]));
    Entity::new(entity_types::TYPE_CAP_POLICY_ENTRY, data)
        .map_err(|e| format!("configure params: {e}"))
}

/// How long a token minted from one of our share policy entries may live.
///
/// **This is the withdrawal latency on the `capability:request` path**, and it
/// is the only bound that exists there: V7 §6.2's `request` contract bounds a
/// minted token's `grants` and says nothing about its lifetime, §5.6's
/// child-must-not-outlive-parent rule does not reach a `request`-minted token
/// (it is a fresh root, `parent: null`), and a requester supplies its own
/// `ttl_ms`. So without a policy ceiling a peer whose own capability expires in
/// an hour can mint one valid for ten years — *temporal attenuation is the one
/// dimension a requester can escape*. Arch's
/// `PROPOSAL-CAPABILITY-MINT-TEMPORAL-CEILING-AND-THE-WITHDRAWAL-BOUND`.
///
/// **Honoured by core-py today and by nobody else** — py clamps with
/// `min(caller_expires, now + policy.ttl_ms, now + request.ttl_ms)`
/// (`capability.py`), which is §5.6's ROLE construction generalized; core-go
/// and core-rust do not clamp at all. Emitting it is therefore *free and
/// forward-compatible*: it binds on py now and on the others when they land the
/// ceiling. Emitting nothing binds nothing anywhere.
///
/// **One hour**, because a share is a read grant and re-requesting is cheap: a
/// whole transfer is bounded by `crate::bytes::MAX_OFFER_BYTES` (16 MiB) pulled
/// in ~4 MiB batches, so no legitimate operation comes close to the window,
/// while an hour keeps withdrawal latency short on the one path where the empty
/// policy entry cannot act retroactively.
///
/// **Do not quote this number in the UI** until the ceiling is normative — on
/// go and rust it currently bounds nothing, and a UI that promises an hour
/// while the substrate promises forever is the lie this constant exists to
/// avoid making. (`AGENTS.md`, share-withdrawal entry.)
pub(crate) const SHARE_TOKEN_TTL_MS: u64 = 60 * 60 * 1000;

/// The policy writes a share-set change implies for `keys` — **one entry per
/// requested key, including keys with no shares left**.
///
/// [`policy_entries`] only yields keys that still have shares, which makes it
/// exactly wrong for a withdrawal: the withdrawn share's key simply disappears
/// from the map, nothing rewrites it, and the stale entry keeps granting access
/// to a thing we just "stopped sharing". Same shape as the listing lesson this
/// repo already paid for — *a listing that only inserts cannot show a
/// withdrawal* (`FsBrowseCache::apply_offers`, which must apply an empty answer
/// too).
///
/// So callers name the affected keys and get a write for each, empty or not. An
/// empty `grants` array is a real, meaningful policy entry: *this peer pattern
/// is granted nothing.*
/// **The withdrawal path is where §2.5's `[SHOULD]` bites hardest, and it is
/// sharper than `SHARE-10` as written.** `SHARE-10` is about *creating* a
/// `default` entry; this function *empties* one, which is the same hazard at
/// full strength — an empty grants array is a ceiling that permits **nothing**,
/// so every unlisted peer's `request` fails subset-validation.
///
/// That is right for a named peer (an empty entry **is** the revocation) and
/// wrong for the fallback segment, where *revoked* and *no ceiling* are
/// different states and only one of them is expressible by writing.
/// [`union_request_baseline`] is what keeps the floor: with a baseline, the
/// last withdrawal writes the baseline rather than nothing.
///
/// **Stated bound, narrowed by the standing floor (browser-rust `B-441`):** the
/// last withdrawal writes [`standing_grants`] alone, never an empty `default`, so
/// a peer with no entry of its own keeps the one read the floor gives and
/// nothing a publication did. *No entry at all* is still not expressible
/// (`system/capability:configure` has no removal verb), a convention question
/// rather than a call-site fix.
pub fn policy_writes_for(
    shares: &[Share],
    owner: &str,
    keys: &[String],
    request_baseline: &[GrantEntry],
) -> Vec<(String, Vec<GrantEntry>)> {
    let live: std::collections::BTreeMap<String, Vec<GrantEntry>> =
        policy_entries(shares, owner, request_baseline)
            .into_iter()
            .collect();
    let mut out: std::collections::BTreeMap<String, Vec<GrantEntry>> = keys
        .iter()
        .map(|k| (k.clone(), live.get(k).cloned().unwrap_or_default()))
        .collect();
    // Re-apply to the keys the caller named, so a `default` being written
    // EMPTY (every publication withdrawn) still carries the deployment's
    // request baseline. `policy_entries` above cannot do it — with no public
    // shares left, `default` is not one of its keys at all.
    union_request_baseline(&mut out, request_baseline);
    // …and the floor, to every key named — so the last share withdrawn from a peer leaves it the
    // floor, never an empty entry that would take its name away with the folder.
    union_standing(&mut out, owner);
    out.into_iter().collect()
}

// ---------------------------------------------------------------------------
// Read / publish / withdraw
// ---------------------------------------------------------------------------
/// Wall-clock ms since the epoch, for [`Share::created_at`].
///
/// Deliberately **not** `app.rs`'s `now_ms`, which is `performance.now()` —
/// milliseconds since navigation start, not since the epoch. §2.2 says *ms
/// since epoch, sharer's clock*, and the two differ by about fifty-five years.
///
/// Same cfg pair as `selection::now_epoch_ms` and `connections::now_epoch_ms`.
/// Three copies of a two-line clock read is not C15's drift risk — there is no
/// rule here to express two ways — but it is the shape that becomes one, so if
/// a fourth appears it should be hoisted rather than copied again.
#[cfg(target_arch = "wasm32")]
pub fn now_epoch_ms() -> u64 {
    js_sys::Date::now() as u64
}

#[cfg(not(target_arch = "wasm32"))]
pub fn now_epoch_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod standing_floor_tests {
    use super::*;

    /// The floor is in every key a pass writes, so the last share withdrawn from a peer leaves it
    /// able to read the name, and never an empty entry.
    #[test]
    fn every_key_written_carries_the_floor_even_with_nothing_shared() {
        let keys = vec![POLICY_FALLBACK_SEGMENT.to_string(), "abcd".to_string()];
        let writes = policy_writes_for(&[], "OWNER", &keys, &[]);
        assert_eq!(writes.len(), 2);
        for (key, grants) in writes {
            assert_eq!(grants, standing_grants("OWNER"), "{key}");
        }
    }

    #[test]
    fn the_floor_is_one_get_on_the_owners_profile() {
        let g = standing_grants("OWNER");
        assert_eq!(g.len(), 1);
        assert_eq!(
            g[0].resources.include,
            vec!["/OWNER/app/feed/profile".to_string()]
        );
        assert_eq!(g[0].operations, IdScope::new(vec!["get".to_string()]));
    }

    /// Only a host that says it owns `default` has it planned (B writes its own).
    #[test]
    fn default_is_planned_only_when_the_host_owns_it() {
        let none = std::collections::BTreeMap::new();
        assert!(super::super::reconcile::plan_keys(&[], &none).is_empty());
        assert_eq!(
            super::super::reconcile::plan_keys_with(&[], &none, true),
            vec![POLICY_FALLBACK_SEGMENT.to_string()]
        );
    }
}
