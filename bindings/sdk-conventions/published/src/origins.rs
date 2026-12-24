//! **Where a publisher is served, as a reader recorded it**: the origin registry's record
//! (`app/state/site_origin` at `app_paths::site_origin_path`). The one decoder of the record, and
//! ⭐ **the one lookup** ([`origin_of`], [`list_origins_marked`]) over any host's port
//! (`DESIGN-2026-12-08-j` §3, `B-341` 1b).
//!
//! **Superseded registrations are resolved here, on every host** (AP44). Until 1b the page resolved a
//! re-keyed publisher to its successor and B read the row as written, so after a re-key B found no
//! origin for the successor. The decision is [`apply_supersession`]'s; who replaced whom is the
//! host's reading of its own tree ([`HostPeer::resolve_peer`]). The page's `content_site::origins`
//! module doc carries the incident history (2026-09-05) and the registry's writers.

use entity_entity::Entity;
use entity_sdk_convention::app_paths::{self, CONVENTION_NS};
use entity_sdk_port::port::HostPeer;

/// The origin registry record's type.
pub const ORIGIN_TYPE: &str = "app/state/site_origin";

/// The value of a row's `for` field when the deployment lists the publisher for its **apps only**
/// (`apps_only`, `B-257` chunk 4).
pub const FOR_APPS: &str = "apps"; // i18n-ignore — a stored token

/// The record: `origin` (trailing slash trimmed), who wrote it (`source`), and the apps-only mark
/// as its own field (`for`). A row without the mark is byte-identical to one written before it existed.
pub fn origin_record(origin: &str, source: &str, apps_only: bool) -> Entity {
    let data = if apps_only {
        entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "origin" => entity_ecf::text(origin.trim_end_matches('/')),
            "source" => entity_ecf::text(source),
            "for" => entity_ecf::text(FOR_APPS)
        })
    } else {
        entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "origin" => entity_ecf::text(origin.trim_end_matches('/')),
            "source" => entity_ecf::text(source)
        })
    };
    Entity::new(ORIGIN_TYPE, data).unwrap()
}

/// Read the origin out of a registry record.
///
/// ⭐⭐ **A RECORDED EMPTY ORIGIN IS SAME-ORIGIN. It is not an absent record,
/// and reading it as one made one click un-name a publisher permanently
/// (found in production on 2026-09-17, by the operator, on the first real
/// registry walk).**
///
/// `""` is this codebase's spelling of *"this SPA's own origin"* and says so in
/// four places: [`PinnedPublisher::origin`](super::signed_fetch::PinnedPublisher)
/// (*"`\"\"` = same-origin"*), `RegistryBrowserModel::pin` (*"an empty origin is
/// legitimate — it means same-origin"*), the `registry_pin` handler (*"that is
/// same-origin, a legitimate and common answer, not a missing one"*), and
/// `deployment_config::expand_origin`, whose whole first arm it is. Every URL
/// builder downstream already handles it — [`PublishLayout::conventional`] trims
/// the origin and emits root-relative URLs, which is exactly right for a
/// publisher hosted where the app is.
///
/// This function was the one place that read it as *nothing*, silently. The
/// consequence, measured end to end against a live review deployment:
///
/// - `open_in_site_browser` is the only product caller of [`set_origin`] and it
///   stores the binding's origin **verbatim**. A single-domain deployment binds
///   its publisher same-origin, so the stored value is `""`.
/// - So the write succeeded and the row was **invisible to its own reader**:
///   [`list_origins`] dropped it, [`get_origin`] answered `None`.
/// - And it **overwrote** the concrete origin boot had adopted — at
///   [`SOURCE_USER`], which D25 deliberately refuses to overwrite. The product's
///   own boot line said so every reload afterwards:
///   `outcome = KeptUserOverride { theirs: "" }`. **Nothing in the product could
///   repair it**: boot refuses by design, and `unname_withdrawn_origins` skips
///   `user` rows by design.
/// - Both surfaces that enumerate publishers went dark. The Feed window rendered
///   *"this deployment does not know where they are hosted"* about a publisher
///   one relative URL away, and the Site Browser rail rendered **"No sites
///   yet"** on the same boot that logged
///   `warm_peer_sites: cached 7 foreign site manifest(s)` — the bytes were in
///   the store, the name was gone.
///
/// ⇒ ***the fix belongs at the reader, not at the writer.*** Expanding `""` in
/// `open_in_site_browser` (which is what boot does, and boot's comment states
/// the rule — *"the registry treats an empty origin as unregistered, so we store
/// the concrete URL"*) would have repaired this one caller and left the rule as
/// a thing the next writer has to know: AP44, *if the rule needs the word
/// "every", the structure has to enforce it*. It would also have pinned a
/// concrete host into a `user`-marked row that is never refreshed again, which
/// is AP50's shape one field over — where storing `""` relocates itself if the
/// domain moves.
///
/// **Three facts stay three facts (AP40).** No row at all → `None` (the
/// resolver falls back to a local read, and `feed_gatherers`' *a gatherer we
/// have no route to contributes no leg* still holds). An `origin` key that is
/// absent or not text → `None`, because a record we cannot read is not a
/// registration. A **recorded** `""` → `Some("")`, same-origin, because
/// somebody wrote it down.
pub fn decode_origin(entity: &Entity) -> Option<String> {
    let value: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
    value.as_map()?.iter().find_map(|(k, v)| match k.as_text() {
        Some("origin") => v.as_text().map(str::to_string),
        _ => None,
    })
}

/// A row the **deployment** wrote: the deployer said this peer is part of the estate. The page's
/// `content_site::origins` carries why the mark exists (a moved CDN stranding every profile, AP30).
pub const SOURCE_DEPLOYMENT: &str = "deployment";
/// A peer the **user** went and opened (the Registry Browser's *Open in Site Browser*). A deployment
/// document does not overwrite one of these; it says so and leaves it.
pub const SOURCE_USER: &str = "user";

/// Who wrote a registry row — **an unmarked row reads as deployment-written**, and that default is a
/// decision, not an accident: every row written before the field existed came from the boot
/// registration, and there has never been a surface where a person types an origin by hand.
pub fn decode_source(entity: &Entity) -> String {
    let Ok(value) = ciborium::from_reader::<ciborium::Value, _>(entity.data.as_slice()) else {
        return SOURCE_DEPLOYMENT.to_string();
    };
    value
        .as_map()
        .and_then(|m| {
            m.iter().find_map(|(k, v)| match k.as_text() {
                Some("source") => v.as_text().map(str::to_string),
                _ => None,
            })
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| SOURCE_DEPLOYMENT.to_string())
}

/// ⭐ **`target`'s origin, as this host's registry records it, resolved across a re-key**, or `None`.
///
/// Defined in terms of [`list_origins_marked`], deliberately: ONE expression of *which publisher is
/// live*. A keyed read of `target`'s row would hand back a retired publisher's origin, and answer
/// `None` for a live successor whose origin is only carried by the retired row (C15).
pub fn origin_of(port: &dyn HostPeer, target: &str) -> Option<String> {
    let live = port.resolve_peer(target);
    list_origins_marked(port)
        .into_iter()
        .find(|(peer, _, _)| *peer == live)
        .map(|(_, origin, _)| origin)
}

/// **Every registered `(target, origin, source)`** in this host's registry, sorted by peer, with
/// superseded rows resolved ([`apply_supersession`]). The mark travels with the row because the
/// carry-forward arm emits a row under a successor that has no registration of its own (`AP77`).
pub fn list_origins_marked(port: &dyn HostPeer) -> Vec<(String, String, String)> {
    apply_supersession(list_origins_raw(port), |p| port.resolve_peer(p))
        .into_iter()
        .map(|(peer, (origin, source))| (peer, origin, source))
        .collect()
}

/// How many registry rows the supersession resolve **changed**, and to whom — a boot-time D13
/// report: `(rows_before, rows_after, resolved_pairs)`. Empty pairs on every boot but the one after a
/// re-key, which is the point.
pub fn supersession_effect(port: &dyn HostPeer) -> (usize, usize, Vec<(String, String)>) {
    let raw = list_origins_raw(port);
    let resolved: Vec<(String, String)> = raw
        .iter()
        .filter_map(|(peer, _)| {
            let live = port.resolve_peer(peer);
            (live != *peer).then(|| (peer.clone(), live))
        })
        .collect();
    let after = apply_supersession(raw.clone(), |p| port.resolve_peer(p)).len();
    (raw.len(), after, resolved)
}

/// What is literally in the registry, **unresolved**: `(target, (origin, source))`.
///
/// **PRIVATE, and that is the enforcement point (AP44).** The 2026-09-05 incident was a surface
/// reading rows nobody had resolved, so there is no way to obtain an unresolved listing from outside
/// this module. ⛔ It must never call [`origin_of`], which reads this (the first cut of that fix
/// recursed until the stack died).
fn list_origins_raw(port: &dyn HostPeer) -> Vec<(String, (String, String))> {
    use entity_sdk::body_copy::HeldRead;
    let me = port.peer_id();
    let prefix = app_paths::site_origins_prefix(CONVENTION_NS, &me);
    let mut out: std::collections::BTreeMap<String, (String, String)> =
        std::collections::BTreeMap::new();
    for entry in port.list(&prefix) {
        let Some(rest) = entry.path.strip_prefix(&prefix) else {
            continue;
        };
        let target = rest.trim_start_matches('/');
        // One level: `{prefix}/{target}`. Skip empties and anything deeper.
        if target.is_empty() || target.contains('/') {
            continue;
        }
        // One read for both facts: two could answer about a row the first rejected.
        let HeldRead::Ready(entity) =
            port.read(&app_paths::site_origin_path(CONVENTION_NS, &me, target))
        else {
            continue;
        };
        if let Some(origin) = decode_origin(&entity) {
            out.insert(target.to_string(), (origin, decode_source(&entity)));
        }
    }
    out.into_iter().collect()
}

/// Rewrite a raw registry listing so it names **live** publishers. Pure, and takes the resolver as an
/// argument, so the whole decision is gated without a store. Three cases, and the middle one is the
/// one a naive version gets wrong:
///
/// - **Not superseded** → kept verbatim.
/// - **Superseded, successor is separately registered** → the retired row is **dropped**: the
///   successor's own registration came from the live deployment document, which outranks anything
///   inferred.
/// - **Superseded, successor NOT registered** → the origin is **carried forward** under the
///   successor's id. A re-key is normally the same publisher at the same origin, so dropping the only
///   row naming that origin would turn a recoverable re-key into an unreachable publisher.
///
/// Two retired peers collapsing onto one unregistered successor: first wins over the sorted list.
/// ⚠ **Generic over the row's payload, and that is load-bearing**: the carry-forward row has no
/// registration, so anything a caller needs about it must travel with it (`AP77`).
pub fn apply_supersession<P: Clone>(
    raw: Vec<(String, P)>,
    resolve: impl Fn(&str) -> String,
) -> Vec<(String, P)> {
    let registered: std::collections::BTreeSet<&str> =
        raw.iter().map(|(p, _)| p.as_str()).collect();
    let mut out: std::collections::BTreeMap<String, P> = std::collections::BTreeMap::new();
    for (peer, payload) in &raw {
        let live = resolve(peer);
        if live == *peer {
            out.insert(peer.clone(), payload.clone());
        } else if !registered.contains(live.as_str()) {
            out.entry(live).or_insert_with(|| payload.clone());
        }
        // else: superseded AND the successor speaks for itself — drop.
    }
    out.into_iter().collect()
}
