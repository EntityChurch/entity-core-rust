//! **The person's files, at the address the convention gives them** —
//! `APP-CONVENTION-FILES` DRAFT 2 (`B-106` step 1).
//!
//! ## What this module is, and what it is not yet
//!
//! `files/` holds **folders**. A folder is the prefix `files/{id}/`, its label
//! lives in a record *inside* the prefix at `files/{id}/.folder`, and **the id
//! is what makes it the same folder on two devices** (F-1). That sentence is
//! the whole reason this module exists: until it did, the person's files were
//! at `app/entity-browser/files/{blob-hex}` — under *this app's* namespace,
//! keyed by the hash of the bytes, with no folder and therefore **no identity a
//! sync could pull** (`B-106`).
//!
//! ⛔ **Step 1 writes the records beside the existing model; it moves nothing.**
//! `domain::files::user_files` (the app) is still the writer the Files window's *My files*
//! place reads through, and the two are both visible on purpose. A migration
//! moves a person's bytes, which `R8` governs (*"the publisher's bytes can be
//! fetched again; the person's cannot"*) — so it is its own increment with its
//! own read-back gate, and the cheap half is this one: **the records are
//! expressible before anything is migrated.**
//!
//! ## ⛔⛔ VOCABULARY — *versioning* is `EXTENSION-REVISION`; *history* is a DIFFERENT EXTENSION
//!
//! **Read this before naming anything in here, because this module got it wrong
//! once and shipped it** (2026-11-10, corrected by the operator the same day).
//! Two independent extensions, and `EXTENSION-HISTORY` §8.3 says so in as many
//! words: *"A peer can have history without versioning (local audit and undo).
//! A peer can have versioning without history (collaboration without per-write
//! audit). **They're independent extensions** sharing the emit pathway as the
//! integration point."*
//!
//! | | what it is | ops | what it is FOR |
//! |---|---|---|---|
//! | **versioning** — `EXTENSION-REVISION` | version entries: **multi-path snapshots with a parent DAG** over a *prefix* | `config` · `commit` · `log` · `fetch` · `fetch-entities` · `merge` · `pull` … (20) | keeping a folder the same on two devices — F-11, `pull`, sync |
//! | **history** — `EXTENSION-HISTORY` | a **per-path transition chain**: who, when, under what capability, grouped by `chain_id` | **`query` · `rollback`** (two) | local audit, and **undo / redo** |
//!
//! ⇒ **What this module switches on is VERSIONING** ([`enable_versioning`]).
//! `system/history` is **not installed here and is not called** — so *undo* is
//! not a thing this file provides, and [`VersioningState`] is not a claim about
//! one. ⚠ `EXTENSION-HISTORY` §8.1 is the bridge worth knowing: between two
//! version entries, history is what says *which paths changed, by whom, under
//! what authority* — so the two compose, and neither substitutes for the other.
//!
//! ⚠⚠ **And the collision is partly inherited, which is why it is written down
//! rather than just fixed.** `APP-CONVENTION-FILES` F-7 calls an
//! `auto_version` revision config *"a history"*, and F-12 calls a
//! `system/revision` `fetch` + `fetch-entities` grant *"the **history**
//! grant"* — while the extension named HISTORY is independent of both. Where
//! this file says *history* (the F-7 attachment list, and [`needs_rebind`]'s
//! note) it is **quoting the convention**, not naming the extension. Routed to
//! arch, because a host reading F-12 cannot tell which extension it must
//! install.
//!
//! ## The rules this file is the enforcement point for
//!
//! | rule | here |
//! |---|---|
//! | **F-1** a folder is an id with a label; the id is opaque, ≥128 random bits, never derived from the label, never repeated in the record | [`mint_folder_id`], [`Folder`], [`folder_record_path`] |
//! | **F-2** a file record is its bytes and nothing a disk observed; **its name is its path** | [`FileRecord`] — no `path`, no `name`, no `written` |
//! | **F-3** unchanged bytes are not a write | [`needs_rebind`] |
//! | **F-4** a name is NFC on every device, compared as bytes, never case-folded | [`normalize_segment`] |
//! | **F-5** a directory is inferred; a record holds an empty one | [`DIRECTORY_TYPE`], [`FolderListing::empty_directories`] |
//! | **F-8** a reader checks the type before decoding, and one bad row costs that row | [`read_record`], [`read_folder`] |
//!
//! ## ⛔ F-6 — a folder serves only bytes delivered into it
//!
//! F-6 is **ruled in direction and open in mechanism** (`EXTENSION-REVISION`
//! §8.6a); `APP-CONVENTION-FILES` A5-2 lets a host *"admit by its own record of
//! what it placed"*, and that is what this host does: **the ledger**
//! ([`delivered_path`], outside `files/`, never synced, never granted).
//!
//! ⛔ **What this paragraph said until 2026-11-29 was false.** It said a record
//! another party bound (a *Can edit* member's pull, case 3 below) had its bytes
//! *"only through `hold_from` from that peer"*. `file_offer::hold_into` read our
//! own store FIRST, so a record naming a hash we held for another folder was
//! walked as held, called kept, and served to everyone the folder is shared
//! with. The gate it cited checked grants, and the write came in by a pull.
//!
//! A blob is delivered into a folder — and [`mark_delivered`] is written — only:
//! 1. by [`place_stream`] / [`place_bytes`], whose caller supplies the bytes;
//! 2. by a move from a folder it was delivered into (`app_fs::move_entry`);
//! 3. by `folder_sync::hold`, when the member whose version names it **served
//!    its manifest at its own path** (`file_offer::hold_into`, `Holder::File`);
//! 4. once, at the ledger's beginning, for every record already bound
//!    (`entity_sdk_files_handler::admit_what_is_bound`) — what was served
//!    before is still served.
//!
//! **Read on every road:** the handler's `get-request` (its step 4), and our own
//! surfaces through [`read_bytes`] / [`read_blob`] / [`read_range`]. An
//! undelivered record is F-6's kind 2: listed, with no bytes.
//!
//! ⚠ **What it does not close:** the chunks a delivered manifest lists may still
//! come from our store (`B-60`'s delta), so a member that holds a manifest
//! without its chunks could have us supply them. Nothing in this host leaves a
//! manifest without its chunks (`hold_into` keeps the manifest last); the
//! lasting answer is still writes through the handler (`B-189` S6).
//!
//! ## Where the bytes live, and who may read them (`B-189`)
//!
//! **Stored** in [`NAMESPACE`] (`user-files`) on this peer. **Read by another
//! peer only through the folder**: `entity_sdk_files_handler`'s `get-request` on
//! the file's own path, under the grant on that path (CONTENT §4.1–§4.2). No
//! share grants `system/content` on a folder's bytes, so the namespace is
//! storage and not an access boundary, and knowing a hash grants nothing.
//!
//! ⛔ **What this replaced, and why** (`DESIGN-2026-11-22-a-…`): `B-187` made
//! the namespace the boundary — one per folder, granted by each share — which
//! is a second authority beside the tree's grant on the folder, and LOCAL-FILES
//! v1.6 R2 §3.2 rejects it by name (*"two authorities for one fact"*). Before
//! `B-187` every folder shared one granted namespace, so a share of one folder
//! reached the bytes of all of them (`FILES` A4-2, `W-21t-1`).

use entity_ecf::{text, to_ecf, Value};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;

use crate::bytes::MAX_OFFER_BYTES;
use crate::file_offer;

// ---------------------------------------------------------------------------
// The vocabulary (§2)
// ---------------------------------------------------------------------------
/// `app/files/folder` — the folder record at `files/{id}/.folder`, carrying the
/// label and nothing else (F-1).
pub const FOLDER_TYPE: &str = "app/files/folder";

use entity_sdk_files_handler::{body_of, field};
/// FILES Amendment 14's entries and declaration — core-rust's one codec, through
/// the handler's package (`CR-10s-1`). Read since `B-328` step 1, written since step 3.
pub use entity_sdk_files_handler::{
    declared_prefix, floor_key, lowest_declaration, BundleEntry, Declaration,
    BUNDLE_DIRECTORY_TYPE, BUNDLE_FILE_TYPE, BUNDLE_LINK_TYPE, DECLARATION_TYPE, DECLARED_DIR,
};
/// F-6's ledger — the handler reads it, so it is defined there.
pub use entity_sdk_files_handler::{delivered_entity, delivered_path, folder_of};
/// `app/files/file` and F-2's record live in the files handler's package, which
/// reads them on both arms (`entity_sdk_files_handler`).
pub use entity_sdk_files_handler::{FileRecord, FILE_TYPE};

/// `app/files/directory` — F-5's **retired** empty-directory record (FILES A14-1).
/// Read, never written since `B-328` step 3: [`directory_entity`] binds
/// `app/file-bundle/directory`.
pub const DIRECTORY_TYPE: &str = "app/files/directory";

/// The reserved segment at the top of a folder. **No file is bound here** — the
/// label record is, and a disk entry of this name at a mount's root is a
/// conflict the bridge reports (F-1).
pub const FOLDER_RECORD: &str = ".folder";

/// ⛔ **Nothing at or below `files/{id}/.folder` is a file** (FILES A14-2, F-1's
/// reservation widened): the folder record, and every declaration under
/// `.folder/declared/`. `rel` is relative to the folder's prefix. **Every reader
/// of a folder asks this, never `rel == FOLDER_RECORD`**: a recursive scan that
/// skipped only the record listed each declaration as an unreadable file.
pub fn is_folder_reserved(rel: &str) -> bool {
    rel == FOLDER_RECORD
        || rel
            .strip_prefix(FOLDER_RECORD)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Where this peer **stores** the bytes of the person's folders: the same
/// `system/content` namespace the legacy `user_files` model uses. Storage only:
/// no share grants it (`B-189`, module note). ⛔ **Defined HERE and read by
/// `user_files`**, never the reverse: the legacy model (`AP57`) stays in the app,
/// and the package this module is leaving for must not reach into it
/// (`DESIGN-2026-11-27-a` slice 4).
pub const NAMESPACE: &str = "user-files";

/// ⚠ **Where `dev` builds before `B-189` stored a folder's bytes**
/// (`user-files/{folder_id}`, `B-187`'s design, about five hours on `dev`, never
/// released). Our own reads ask it after [`NAMESPACE`] so a file placed then still
/// opens here; nothing writes or grants it. **Remove with the first release cut.**
pub fn b187_namespace(folder_id: &str) -> String {
    format!("{NAMESPACE}/{folder_id}")
}

/// The namespaces our own reads of `folder_id`'s bytes ask, in order.
pub fn own_namespaces(folder_id: &str) -> [String; 2] {
    [NAMESPACE.to_string(), b187_namespace(folder_id)]
}

/// How many bytes of a folder id are minted. **16 = 128 bits, which is F-1's
/// floor**, from the one random source this crate already compiles on both
/// targets.
pub const FOLDER_ID_BYTES: usize = 16;

// ---------------------------------------------------------------------------
// Paths — the person's domain, NOT this app's namespace
// ---------------------------------------------------------------------------
//
// ⛔ These helpers are deliberately NOT in `entity_sdk_convention::app_paths`, whose whole
// subject is `app/{app_id}/…`. `files/` is a **peer-concern domain**
// (`GUIDE-PEER-CONCERNS-AND-NAMESPACES` §4.2a) — the person's, not an
// application's — and a second host reading this tree addresses it without
// knowing our app id. A helper under `app_paths` would read as though the
// domain were ours to name.
/// `/{peer_id}/files/` — the domain. Holds **folders and nothing else** (F-1).
pub fn domain_prefix(peer_id: &str) -> String {
    format!("/{peer_id}/files/")
}

/// `/{peer_id}/files/{id}/` — one folder's prefix, the coordinate every
/// attachment binds to (F-7).
pub fn folder_prefix(peer_id: &str, folder_id: &str) -> String {
    format!("/{peer_id}/files/{folder_id}/")
}

/// `/{peer}/system/revision/{ph}/head` — where a versioned prefix's head is
/// (`EXTENSION-REVISION` §3.1), for an absolute prefix `/{peer}/…/`. The path a
/// standing follow subscribes to (FILES F-11's realization row).
pub fn revision_head_path(peer_id: &str, absolute_prefix: &str) -> String {
    format!(
        "/{peer_id}/system/revision/{}/head",
        entity_revision::prefix_hash(absolute_prefix)
    )
}

/// `/{peer_id}/files/{id}/.folder` — where the label lives. **Inside the
/// prefix, so it travels with the folder** (F-1).
pub fn folder_record_path(peer_id: &str, folder_id: &str) -> String {
    format!("{}{FOLDER_RECORD}", folder_prefix(peer_id, folder_id))
}

/// `/{peer_id}/files/{id}/{rel}` — a file's path, which **is its name** (F-2).
///
/// ⚠ Takes `rel` as given. Normalize it with [`normalize_relative`] first; a
/// formatter that silently rewrote a caller's path would hide the refusal F-4
/// requires.
pub fn file_path(peer_id: &str, folder_id: &str, rel: &str) -> String {
    format!("{}{rel}", folder_prefix(peer_id, folder_id))
}

/// What a surface reading this domain must subscribe (`D27` — a synchronous
/// read of shared state is a read of a *subscription*).
pub fn watch_prefixes(peer_id: &str) -> Vec<String> {
    vec![domain_prefix(peer_id)]
}

// ---------------------------------------------------------------------------
// F-1 — the id
// ---------------------------------------------------------------------------
/// Mint a folder id: 128 bits of randomness, lower-case hex.
///
/// ⭐ **The entropy is `Nonce::generate`'s, and that is a reuse rather than a
/// shortcut.** F-1's floor is *"at least 128 bits from a random source, so that
/// two of a person's devices creating folders while apart do not collide"*, and
/// this crate has exactly one random source that compiles for wasm32 **and** for
/// native: the signaling nonce the §6.5 rendezvous mints on every offer. Adding
/// a `rand`/`getrandom` edge of our own would be a second source of the same
/// 16 bytes, with the wasm `getrandom` backend to configure twice.
///
/// ⛔ **Never derived from the label** (F-1), and nothing may parse it (Q4).
pub fn mint_folder_id() -> String {
    let nonce = entity_signaling::coordination::Nonce::generate();
    let bytes = nonce.as_bytes();
    debug_assert!(
        bytes.len() >= FOLDER_ID_BYTES,
        "a folder id is at least 128 bits"
    );
    bytes
        .iter()
        .take(FOLDER_ID_BYTES)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Is `id` a folder id this host will address? **A valid path segment** (F-1),
/// which here means: non-empty, no `/`, no control characters, not `.` or `..`,
/// and not the reserved [`FOLDER_RECORD`].
///
/// ⚠ **It does NOT require our own minting shape.** An id arrives from another
/// of the person's devices and keeps its id (F-1); a check that demanded 32 hex
/// characters would refuse a conformant host's folder, which is the opposite of
/// what the id is for. Q4: *nothing parses it*.
pub fn valid_folder_id(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && id != FOLDER_RECORD
        && !id.contains('/')
        && entity_entity::path_rules_hold(id)
}

// ---------------------------------------------------------------------------
// F-4 — a name is one string on every device
// ---------------------------------------------------------------------------
/// `entity-registry`'s case-normalization knob, spelled for *no case folding*.
///
/// ⛔ Its only special value is `"lower"`; anything else means NFC alone. F-4 is
/// explicit — **no case folding, anywhere**: `Notes` and `notes` are two files.
/// Named rather than inlined because `""` at a call site reads like an omission.
const NO_CASE_FOLD: &str = "nfc-only";

/// Normalize one path segment of a person's file name to F-4's form, or refuse
/// it.
///
/// **NFC, compared as bytes, never case-folded.** The normalizer is
/// `entity-registry`'s `normalize_name` — the seat that already implements
/// `EXTENSION-REGISTRY` §6.3's identical NFC rule, and a second spelling of a
/// Unicode normalization is `C15` drift with another implementation's bytes on
/// the far end of it.
///
/// ⛔⛔ **The SAFETY half is the kernel's `path_rules_hold`, and it is NOT
/// `entity-registry`'s `validate_name_safety` — this was measured, and taking
/// the whole of theirs would have refused every filename with a space in it.**
/// A registry name and a person's file name are different subjects: §6.3 refuses
/// `U+0000–U+0020`, i.e. SPACE, because a registry name is typed and resolved;
/// §1.4 — *the* path rule, through its one predicate — refuses **C0 and DEL
/// only** and says in as many words that *"SPACE is admitted; it is a naming
/// character."* A host that refused `my notes.txt` would refuse a path the
/// cohort stores, which is the replication break at the seam that D-16's
/// one-set argument exists to prevent, pointing the other way. **That answers
/// F-4's Q1 for this host:** the filenames a person actually uses pass the
/// core's segment rules.
///
/// Refused on top of the kernel's: `/` (one segment, not a path), `.` and `..`
/// (a path segment that is not a name), and [`FOLDER_RECORD`] (reserved by F-1).
pub fn normalize_segment(segment: &str) -> Result<String, String> {
    let nfc = entity_registry::data::normalize_name(segment, NO_CASE_FOLD);
    if nfc.is_empty() {
        return Err("a name cannot be empty".into());
    }
    if nfc.contains('/') {
        return Err(format!("{nfc:?} is a path, not one name"));
    }
    if !entity_entity::path_rules_hold(&nfc) {
        return Err(format!("{nfc:?} holds a control character (§1.4)"));
    }
    if nfc == "." || nfc == ".." {
        return Err(format!("{nfc:?} is a path segment, not a name"));
    }
    if nfc == FOLDER_RECORD {
        return Err(format!(
            "{FOLDER_RECORD} at the top of a folder is the label record (F-1)"
        ));
    }
    Ok(nfc)
}

/// Normalize a `/`-separated path relative to a folder's prefix — every segment
/// through [`normalize_segment`].
///
/// ⚠ **An empty path, a trailing slash and a doubled slash are refusals, not
/// repairs.** A path this function rewrote would be bound under a name the
/// caller did not ask for, and F-4's whole point is that *the same name* means
/// the same bytes on every device.
pub fn normalize_relative(rel: &str) -> Result<String, String> {
    if rel.is_empty() {
        return Err("a file's path inside a folder is its name, and cannot be empty".into());
    }
    let mut out = Vec::new();
    for segment in rel.split('/') {
        out.push(normalize_segment(segment)?);
    }
    Ok(out.join("/"))
}

// ---------------------------------------------------------------------------
// The three records (§2)
// ---------------------------------------------------------------------------
/// F-1's folder record: a label, and the folder's merge rule when the person set
/// one (F-13). The id is not in it: a record carrying its own id could disagree
/// with the path it is bound at, and then a reader has two answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folder {
    /// What the person calls it. Any string; **never parsed as a path segment.**
    pub label: String,
    /// F-13. ⛔ `None` is the convention's default, and **only the person's act
    /// writes `Some`** — never a host restating the default (an explicit default
    /// and an absent one are two different records of one folder).
    pub merge: Option<MergeRule>,
}

impl Folder {
    pub fn labelled(label: impl Into<String>) -> Self {
        Folder {
            label: label.into(),
            merge: None,
        }
    }

    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut fields = vec![(text("label"), text(self.label.clone()))];
        if let Some(rule) = &self.merge {
            fields.push((text("merge"), rule.to_value()));
        }
        Entity::new(FOLDER_TYPE, to_ecf(&Value::Map(fields))).map_err(|e| e.to_string())
    }

    /// This record's `label` and `merge` written **over `read`, the record as it
    /// is now**: every field this host does not know is kept. A field a newer
    /// device added is that device's, and a rename or a rule change from here
    /// must not drop it. `read` that is not a folder map is replaced whole.
    pub fn over(&self, read: &Entity) -> Result<Entity, String> {
        let Ok(Value::Map(mut fields)) = body_of(read, FOLDER_TYPE) else {
            return self.to_entity();
        };
        fields.retain(|(k, _)| !matches!(k.as_text(), Some("label" | "merge")));
        fields.push((text("label"), text(self.label.clone())));
        if let Some(rule) = &self.merge {
            fields.push((text("merge"), rule.to_value()));
        }
        Entity::new(FOLDER_TYPE, to_ecf(&Value::Map(fields))).map_err(|e| e.to_string())
    }

    /// Decode a folder record. **The type is checked first** (F-8); a `label`
    /// that is absent or not a string is an error, never `""` — an empty label
    /// and *no record* are different answers, and F-1 lets a host show the id
    /// for the second.
    pub fn from_entity(entity: &Entity) -> Result<Self, String> {
        let value = body_of(entity, FOLDER_TYPE)?;
        let label = field(&value, "label")
            .and_then(|v| v.as_text().map(str::to_string))
            .ok_or_else(|| "folder record has no label".to_string())?;
        Ok(Folder {
            label,
            merge: field(&value, "merge").and_then(MergeRule::from_value),
        })
    }
}

/// F-13's `app/files/merge-rule`, **kept verbatim** — a value this host does not
/// know is held, not dropped, so [`agreed_rule`] can see it and refuse to guess.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeRule {
    /// Edit against edit: `three-way` · `keep-both` · `manual`.
    pub strategy: String,
    /// Delete against edit; absent means `preserve-on-conflict`.
    pub deletion_resolution: Option<String>,
}

/// F-13's default — **a constant of the convention, never a host's setting.**
/// ⭐ FILES DRAFT 6 (Q6 closed, arch `ROUTING-2026-11-13-h-…` §1): absent
/// `merge` means `keep-both` + `preserve-on-conflict`, so a folder on the
/// default rule never holds an open conflict. *Let me choose* is an explicit
/// `three-way` record ([`MergeRule::choose`]).
pub(crate) const DEFAULT_STRATEGY: &str = "keep-both";

/// What a pull carries when the two sides' rules DISAGREE — unchanged by DRAFT
/// 6: a collision becomes a conflict entity and neither side's rule decides.
const DISAGREE_STRATEGY: &str = "three-way";

pub(crate) const DEFAULT_DELETION: &str = "preserve-on-conflict";

/// The rule a pull carries when the two sides disagree: a collision becomes a
/// conflict entity and nothing is resolved by either side's rule.
const DISAGREE_DELETION: &str = "three-way-fallthrough";

const KNOWN_STRATEGIES: [&str; 3] = ["three-way", "keep-both", "manual"];

const KNOWN_DELETIONS: [&str; 3] = [
    "preserve-on-conflict",
    "deletion-wins",
    "three-way-fallthrough",
];

impl MergeRule {
    #[cfg(any(test, feature = "test-rig"))]
    pub fn keep_both() -> Self {
        MergeRule {
            strategy: "keep-both".into(),
            deletion_resolution: None,
        }
    }

    /// *Let me choose*: an edit on both sides becomes a conflict the person
    /// settles. Explicit, because since DRAFT 6 the absent rule keeps both.
    pub fn choose() -> Self {
        MergeRule {
            strategy: "three-way".into(),
            deletion_resolution: None,
        }
    }

    fn to_value(&self) -> Value {
        let mut fields = vec![(text("strategy"), text(self.strategy.clone()))];
        if let Some(dr) = &self.deletion_resolution {
            fields.push((text("deletion_resolution"), text(dr.clone())));
        }
        Value::Map(fields)
    }

    fn from_value(value: &Value) -> Option<Self> {
        Some(MergeRule {
            strategy: field(value, "strategy")?.as_text()?.to_string(),
            deletion_resolution: field(value, "deletion_resolution")
                .and_then(|v| v.as_text().map(str::to_string)),
        })
    }

    /// `(strategy, deletion_resolution)` with F-13's defaults filled in, so an
    /// absent rule and an explicitly written default compare equal.
    pub fn effective(rule: Option<&MergeRule>) -> (String, String) {
        match rule {
            Some(r) => (
                r.strategy.clone(),
                r.deletion_resolution
                    .clone()
                    .unwrap_or_else(|| DEFAULT_DELETION.into()),
            ),
            None => (DEFAULT_STRATEGY.into(), DEFAULT_DELETION.into()),
        }
    }

    pub fn keeps_both(rule: Option<&MergeRule>) -> bool {
        MergeRule::effective(rule).0 == "keep-both"
    }
}

/// The path a `keep-both` copy was made beside, when `rel` is one:
/// `{path}.keep-both-{8 hex}` (`EXTENSION-REVISION` §2.3, *KeepBoth path
/// naming*: the first 8 hex of the second entity's hash). A file the person
/// happened to name that way reads as a copy too; the surface only labels it.
pub fn keep_both_original(rel: &str) -> Option<&str> {
    let (path, hex) = rel.rsplit_once(".keep-both-")?;
    (!path.is_empty() && hex.len() == 8 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then_some(path)
}

/// ⭐ **F-13: the rule a pull of this folder carries.** Both halves, every pull,
/// the default included. The two **effective** rules equal and both known ⇒
/// that rule; otherwise `three-way` + `three-way-fallthrough`, so the round in
/// which a rule changes resolves nothing by guessing and both sides converge.
/// `theirs: None` is *their record says nothing* — the default — and the caller
/// passes [`MergeRule::effective`]-equivalent `None` for it; a record it could
/// not READ is a disagreement, which the caller says with `unread_theirs`.
pub fn agreed_rule(
    ours: Option<&MergeRule>,
    theirs: Option<&MergeRule>,
    unread_theirs: bool,
) -> entity_sdk::revision::PerCallMergeRule {
    let (a, b) = (MergeRule::effective(ours), MergeRule::effective(theirs));
    let known = |(s, d): &(String, String)| {
        KNOWN_STRATEGIES.contains(&s.as_str()) && KNOWN_DELETIONS.contains(&d.as_str())
    };
    let (strategy, deletion) = if !unread_theirs && a == b && known(&a) {
        a
    } else {
        (DISAGREE_STRATEGY.to_string(), DISAGREE_DELETION.to_string())
    };
    entity_sdk::revision::PerCallMergeRule {
        strategy: Some(strategy),
        deletion_resolution: Some(deletion),
    }
}

/// F-5's empty directory, as A14-1 binds it: `app/file-bundle/directory` `{}`.
/// Bound at a directory's path only to hold a directory with nothing in it; a
/// reader treats a recorded directory and an inferred one as the same directory.
pub fn directory_entity() -> Result<Entity, String> {
    BundleEntry::Directory.to_entity()
}

/// What an entity bound under `files/` **is** — F-8's check, as a type.
///
/// ⛔ `None` means *not a record of this convention*, which is **not** an empty
/// or zero-valued one. A share can deliver any entity to a path, and a decoder
/// that fits whatever fields happen to align reads one record as another without
/// failing: a document record has decoded cleanly as a file record and reported
/// the right size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    Folder(Folder),
    /// A file, of either generation ([`FileRecord::from_entity`]).
    File(FileRecord),
    /// An empty directory (F-5), of either generation.
    Directory,
    /// A link (A14-1): its target **as bytes**, as written. Listed with its
    /// target; never resolved, never followed, never opened as a file.
    Link(Vec<u8>),
}

/// Read whatever is bound at a path under `files/`, by its type tag (F-8).
/// `Err` carries why — a row that does not decode is *reported*, never silently
/// absent.
pub fn read_record(entity: &Entity) -> Result<Record, String> {
    match entity.entity_type.as_str() {
        FOLDER_TYPE => Folder::from_entity(entity).map(Record::Folder),
        FILE_TYPE | BUNDLE_FILE_TYPE => FileRecord::from_entity(entity).map(Record::File),
        DIRECTORY_TYPE => Ok(Record::Directory),
        BUNDLE_DIRECTORY_TYPE | BUNDLE_LINK_TYPE => match BundleEntry::from_entity(entity)? {
            BundleEntry::Link { target } => Ok(Record::Link(target)),
            _ => Ok(Record::Directory),
        },
        other => Err(format!("{other} is not a record of app/files")),
    }
}

// ---------------------------------------------------------------------------
// F-3 — unchanged bytes are not a write
// ---------------------------------------------------------------------------
/// Does binding `content` at a path whose current record is `bound` **change**
/// anything? (F-3)
///
/// ⛔ **A party that re-saves a file whose bytes hash to the `content` already
/// bound at that path MUST NOT rebind the path.** Without this, a peer that
/// re-reads what it was sent sends it back as a change, every history layered
/// over the folder records a version for a file nobody touched, and a share
/// bounces once per round trip.
///
/// ⭐ **A pure function, because the caller is the only party that can read the
/// bound record.** [`DispatchHandle`] has no `get` — the Worker proxy has no
/// async tree read — so the surface that *has* `&Peers` does the read and hands
/// the answer in. Keeping the decision here is what makes it testable rather
/// than a condition spelled differently at each writer.
pub fn needs_rebind(bound: Option<&FileRecord>, content: &Hash) -> bool {
    match bound {
        Some(record) => &record.content != content,
        None => true,
    }
}

/// [`needs_rebind`] over the whole entry (A14-3's F-3): content **and** flag, so
/// a change to the flag alone is a write. A legacy record reads with no flag,
/// so the same bytes over it are unchanged, as before.
pub fn entry_changed(bound: Option<&FileRecord>, next: &FileRecord) -> bool {
    match bound {
        Some(record) => record.content != next.content || record.executable != next.executable,
        None => true,
    }
}

// ---------------------------------------------------------------------------
// Reading a folder (§2, F-5, F-8)
// ---------------------------------------------------------------------------
/// One folder, as a listing of the domain found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderEntry {
    /// The opaque path segment. **This is the identity** (F-1).
    pub id: String,
    /// The label from the folder's record, or `None` when the folder has no
    /// record — in which case a host MAY show the id (F-1).
    pub label: Option<String>,
}

impl FolderEntry {
    /// What to show when there is no label: F-1's own fallback, the id.
    pub fn label_or_id(&self) -> &str {
        self.label.as_deref().unwrap_or(&self.id)
    }
}

/// One file inside a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderFile {
    /// The path relative to the folder's prefix. **This is the name** (F-2).
    pub rel: String,
    pub record: FileRecord,
}

/// What a folder holds, plus what could not be read (F-8).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FolderListing {
    pub files: Vec<FolderFile>,
    /// Paths of F-5 empty-directory records, relative to the folder.
    pub empty_directories: Vec<String>,
    /// `(relative path, target bytes)` for every link (A14-1).
    pub links: Vec<(String, Vec<u8>)>,
    /// `(relative path, why)` for every entity under the folder that is not a
    /// record of this convention.
    ///
    /// ⛔ **One row that does not decode costs that row, never the listing**
    /// (F-8): a person cannot tell an empty folder from a folder whose listing
    /// failed, so the rest is shown and this one is reported as unreadable.
    pub unreadable: Vec<(String, String)>,
}

/// What to call each folder on a surface, with same-label folders told apart.
///
/// ⛔ **Two folders with the same label are two folders** (F-1) — two devices
/// that each created *Photos* while apart hold two after they meet, and a host
/// MUST NOT combine them without the person's act. A list that showed both as
/// *Photos* would be a surface claiming they are one thing, so a collision
/// carries a short piece of the id, which is the only thing that distinguishes
/// them.
///
/// Presentation, not a record (F-10): nothing is stored, and the label itself is
/// never rewritten.
pub fn display_labels(folders: &[FolderEntry]) -> Vec<(String, String)> {
    const SHORT: usize = 6;
    folders
        .iter()
        .map(|folder| {
            let base = folder.label_or_id().to_string();
            let collides = folder.label.is_some()
                && folders
                    .iter()
                    .any(|other| other.id != folder.id && other.label_or_id() == base);
            let shown = if collides {
                let short: String = folder.id.chars().take(SHORT).collect();
                format!("{base} ({short})")
            } else {
                base
            };
            (folder.id.clone(), shown)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// The root of *My files* — one of the person's folders, and nothing more
// ---------------------------------------------------------------------------
/// Entity type of the pointer naming which folder is the root of *My files*.
/// **App tier, not the convention**: `APP-CONVENTION-FILES` has no notion of a
/// root, so which folder this host shows at the top is this host's setting —
/// the folder itself is an ordinary F-1 folder, shareable and syncable like any.
pub const ROOT_POINTER_TYPE: &str = "app/entity-browser/files-root";

/// `/{peer_id}/app/entity-browser/settings/files-root` — the pointer's path.
pub fn root_pointer_path(peer_id: &str) -> String {
    entity_sdk_convention::app_paths::settings_path(
        entity_sdk_convention::app_paths::CONVENTION_NS,
        peer_id,
        "files-root",
    )
}

/// The folder id a pointer names, or `None` for anything that is not one.
pub fn root_from_entity(entity: &Entity) -> Option<String> {
    let value = body_of(entity, ROOT_POINTER_TYPE).ok()?;
    let id = field(&value, "folder")?.as_text()?.to_string();
    (!id.is_empty()).then_some(id)
}

/// One entity from this peer's OWN tree, read awaited (`system/tree:get`, local).
pub async fn read_own_entity(
    dispatch: &DispatchHandle,
    path: &str,
) -> Result<Option<Entity>, String> {
    tree_get(dispatch, None, path)
        .await
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Writing — the person's acts (F-1, F-9)
// ---------------------------------------------------------------------------
/// Create a folder: mint an id, bind the label record inside the prefix, and
/// return the id. **The person's act** (F-1).
pub async fn create_folder(
    dispatch: &DispatchHandle,
    label: &str,
) -> Result<FolderCreated, String> {
    let label = label.trim();
    if label.is_empty() {
        return Err("a folder needs a name".into());
    }
    let id = mint_folder_id();
    let peer_id = dispatch.local_peer_id();

    // ⭐⭐ **The config comes BEFORE the record, and the order is the design.**
    // `folder_record_path` is INSIDE `folder_prefix` (F-1, *"so it travels with
    // the folder"*), so configuring first makes the label's own write the
    // folder's **first version**. The other order leaves `.folder` outside
    // versioning, and a `pull` would then deliver a folder with no name — the
    // defect would show up two increments away, on another device, as an
    // untitled folder.
    let versioning = enable_versioning(dispatch, &id).await;

    dispatch
        .put(
            folder_record_path(&peer_id, &id),
            Folder::labelled(label).to_entity()?,
        )
        .await?;
    Ok(FolderCreated { id, versioning })
}

/// What [`create_folder`] made, and **whether its versioning is on** (`B-103`
/// increment 0).
///
/// ⛔ **Two fields rather than one id, because the degraded mode has to have a
/// surface.** `F1` of the Feature Doctrine: *a state with no surface is an
/// observability violation by construction.* A folder whose `revision:config`
/// was refused is a **working folder that keeps no versions** — F-12 has a name for
/// what a reader of one gets (*a live view*) — so the creation succeeds, and the
/// caller is told what it does not have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderCreated {
    /// The folder id, as [`mint_folder_id`] minted it.
    pub id: String,
    /// Whether `auto_version` is tracking this folder's prefix.
    pub versioning: VersioningState,
}

/// Is this folder's prefix versioned? [`VersioningState::Off`] **carries the
/// reason**, never a bare flag (`F3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersioningState {
    /// ⛔⛔ **`revision:config` ACCEPTED the config — which is not the same as
    /// *versioning is on*, and the difference is `K-19` exactly.** All this variant
    /// can honestly carry is a status below 400. **Measured, by falsifying the
    /// gate:** building the very same call with `auto_version: false` still
    /// yields `On` here, because the handler accepts that config too and simply
    /// tracks nothing.
    ///
    /// ⇒ **acceptance is proven by the status; TRACKING is proven only by a
    /// version existing**, which is
    /// `versioning_tests::a_folder_made_through_the_product_is_versioned_and_a_placed_file_advances_it`'s
    /// job and not this type's. A surface that needs *is versioning really on for
    /// this folder* must ask `revision:log`, never this flag. Deliberately not
    /// verified at creation: it would cost a second dispatch per folder, and the
    /// property it would check is a standing one that a gate holds better than a
    /// one-shot read.
    On,
    /// It did not, and this is what it said. ⚠ **The folder still exists** — see
    /// [`FolderCreated`].
    Off(String),
}

impl VersioningState {
    pub fn is_on(&self) -> bool {
        matches!(self, VersioningState::On)
    }
}

/// The `name` a folder's revision config is labelled with.
///
/// ⚠ **A label, not an address.** `K-18`'s contract is that **`prefix`
/// addresses a config and `name` labels it**, and the pair has to be the same on
/// the `set` and on the `delete` or the delete resolves nothing (the round trip
/// that returned 404 before a fix in `entity-core-rust` and 400 after). So it
/// is derived from the folder id and nothing else — never from the label, which
/// a relabel moves (F-1).
pub(crate) fn versioning_config_name(folder_id: &str) -> String {
    format!("files-{folder_id}")
}

/// ⭐ **Switch on a folder's versioning** — `system/revision:config` `set` with
/// `auto_version` over `files/{id}/` (`EXTENSION-REVISION` §4.4.17, F-11).
///
/// **This is ladder step 1: the operation is the kernel's, the params builder is
/// the SDK's, and what is ours is only *when* to call it.** Nothing here is a
/// mechanism (`AGENTS.md`'s substrate-inventory rule; arch's
/// `GUIDE-APPLICATION-COMPOSITION` §0).
///
/// ⚠ **`exclude` / `exclude_types` are empty, and that is a measured decision
/// rather than a default.** The engine adopts the tracked root directly only
/// when both are empty — an empty pair is the `O(1)` fast path, and a filtered
/// config pays a **trie build per write**. `revision_probe::config_params`
/// carries the same note and the measurement behind it.
///
/// ⭐⭐ **The prefix is the fully-qualified form, which is the house data model
/// and is now also the form that works.** `K-19` was that an absolute prefix
/// canonicalized to `{peer}/…` while the matcher compared a peer-relative event
/// path, so an absolute config matched nothing: *status 200, a tracking config,
/// and no version, ever.* Fixed in `entity-core-rust` (verified an
/// ancestor of the tree this builds against), where one
/// `local_canonical_prefix` came to feed all five readers of the prefix.
/// ⇒ there is **one** prefix string in this system — the one `.folder` and every
/// file path are built from — and not a second spelling for the versioner.
///
/// ## Which peer carries this
///
/// **The prefix names it, so this function has no opinion.** `files/` is a
/// peer-concern domain and the config addresses `/{peer_id}/files/{id}/`, so
/// moving the person's files to a peer of their own later changes **no record,
/// no config shape and no line here** — only which peer the prefix names. The
/// cost scales with *folders that are versioned × writes to them*, never with the
/// size of the peer's tree.
pub async fn enable_versioning(dispatch: &DispatchHandle, folder_id: &str) -> VersioningState {
    if !valid_folder_id(folder_id) {
        return VersioningState::Off(format!("not a folder id: {folder_id:?}"));
    }
    let peer_id = dispatch.local_peer_id();
    let prefix = folder_prefix(&peer_id, folder_id);
    let params = entity_sdk::revision::build_config_params(
        versioning_config_name(folder_id),
        "set",
        Some(entity_sdk::revision::RevisionConfigInput {
            prefix: prefix.clone(),
            auto_version: true,
            merge_order: None,
            oscillation_depth: None,
            exclude: Vec::new(),
            exclude_types: Vec::new(),
            checkout_under_auto_version: None,
        }),
        None,
    );
    match dispatch
        .execute(
            "system/revision".into(),
            "config".into(),
            params,
            Default::default(),
        )
        .await
    {
        // ⚠ **A status is checked, not just an `Ok`.** A dispatch that reaches
        // the handler and is refused returns `Ok` with a 4xx, and treating that
        // as success is exactly how `K-19` hid for weeks.
        Ok(result) if result.status < 400 => VersioningState::On,
        Ok(result) => {
            VersioningState::Off(format!("the peer refused it (status {})", result.status))
        }
        Err(e) => VersioningState::Off(e.to_string()),
    }
}

/// ⭐⭐⭐ **What a `pull` did, in the only vocabulary a person's surface should
/// carry** — `B-121`'s ruling: REVISION is our **sync engine**, not a
/// version-control product, so nothing here exposes a version, a head or a DAG.
/// The person's question is *are my files the same on both devices*, and the
/// answer is one of these four.
///
/// ⚠ **`changed` and `removed` count PATHS the merge rebound, never versions.**
/// A version count would be the engine's business and would also be a lie as a
/// measure of work: `EXTENSION-REVISION` §3 lets a covering config produce
/// intermediate entries that were never stable tree states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PullOutcome {
    /// The other device's work is now in this device's folder.
    ///
    /// `status` is the handler's own `merge-result.status` kept **verbatim**
    /// (`fast_forward` · `merged` · `merged_with_conflicts`), because a
    /// diagnostic surface and a log need what the engine actually did and we
    /// cannot re-derive it from the counts.
    Merged {
        status: String,
        changed: u64,
        removed: u64,
        conflicts: Vec<String>,
    },
    /// Nothing came over, **and that is the correct answer** — the two devices
    /// are already the same (`already_in_sync`), or this one is ahead
    /// (`already_ahead`). ⛔ Not an error, and not a failure state in any
    /// surface: *nothing to do* is what success looks like most of the time.
    NothingToBringOver { status: String },
    /// The other device has no such folder — `remote_empty`, which the handler
    /// answers **`200`** and not as an error (their `-10-d` §2.1). Distinct from
    /// [`PullOutcome::Refused`] on purpose: *they have not got it* and *they
    /// would not give it to us* are different things to tell a person.
    RemoteEmpty,
    /// It did not run, and this carries why (`F3` — a failure names its reason).
    Refused(String),
    /// ⭐ **Not asked, on purpose**: the other device has conflicts open on this
    /// folder ([`crate::share::Share::unsettled`]), so its head holds
    /// placeholders and taking it would overwrite our work with an answer nobody
    /// gave (`B-136` §3). Neither a failure nor *current*.
    Held(String),
}

impl PullOutcome {
    /// Did both devices edit the same file? The merge kept both sides' work and
    /// these are the paths a person has to look at.
    pub fn conflicts(&self) -> &[String] {
        match self {
            PullOutcome::Merged { conflicts, .. } => conflicts,
            _ => &[],
        }
    }
}

/// ⭐⭐⭐ **Bring a folder current from another device** — `system/revision:pull`
/// (`EXTENSION-REVISION` §4.4.8), which is `APP-CONVENTION-FILES` **F-11**'s
/// on-demand leg.
///
/// **Ladder step 1 again: the operation is the kernel's, the params builder is
/// the SDK's, and what is ours is only *which two prefixes* and *when*.**
///
/// ## ⛔ Why this is the only road, so a later session does not go looking again
///
/// F-11 and arch's composition guide both describe `pull` as *"`fetch`, then
/// `fetch-entities`, then `merge`"*, which reads as three dispatches this
/// function could make itself. **It is not.** Between the two fetches
/// `handle_pull` ingests `envelope.included` straight into the **local content
/// store**, then runs `collect_missing_pull_hashes` — a recursive trie-closure
/// walk over that store — re-issuing `fetch-entities` for up to
/// `PULL_MAX_ROUNDS = 32` rounds. That is L0 store access plus the pull
/// algorithm; reimplementing it here would hand the cohort a second
/// implementation of convergence written by a UI seat (`A-140`, routed).
///
/// ## ⭐⭐ Why `remote_prefix` is ALWAYS sent, and never `None`
///
/// The SDK documents it as naming the counterpart's subtree *"when it differs
/// from `prefix`"*. **Here it always differs**, because our tree paths are fully
/// qualified — `/{peer_id}/files/{id}/` — so the two prefixes carry different
/// peer-ids even when the folder id is identical on both devices. ⇒ the
/// optionality in that signature never applies to this product, and a pull that
/// omitted it would address **our own** prefix on the remote and find nothing.
/// This is `K-26`'s whole reason: before `entity-core-rust` fixed it, the SDK's
/// only params builder (`build_fetch_params`) could express neither `remote` nor
/// `remote_prefix`, so no consumer of this SDK could name the peer to pull from.
///
/// ## Which peer dispatches it
///
/// **This one** — `pull` runs at the **follower** and reaches out, so the
/// granter never dispatches it and no grant of ours can cover it. What the
/// *serving* side must grant is `system/revision` `fetch` + `fetch-entities` on
/// the folder's prefix, which is exactly what `Share::with_versions(true)`
/// derives (F-12, built).
///
/// ⚠ **What this brings is the folder's RECORDS, not its BYTES.** The version
/// DAG covers the bindings under the prefix; a file's bytes live in the content
/// namespace and are fetched by hash. See
/// `two_peer_tests::a_folder_pulled_from_another_device_arrives_with_its_files`,
/// which measures exactly where that line falls.
pub async fn pull_folder(
    dispatch: &DispatchHandle,
    remote_peer_id: &str,
    remote_folder_id: &str,
    local_folder_id: &str,
    rule: &entity_sdk::revision::PerCallMergeRule,
) -> PullOutcome {
    if remote_peer_id.trim().is_empty() {
        return PullOutcome::Refused("no device to pull from".into());
    }
    if !valid_folder_id(remote_folder_id) {
        return PullOutcome::Refused(format!("not a folder id: {remote_folder_id:?}"));
    }
    if !valid_folder_id(local_folder_id) {
        return PullOutcome::Refused(format!("not a folder id: {local_folder_id:?}"));
    }
    let peer_id = dispatch.local_peer_id();
    if remote_peer_id == peer_id {
        return PullOutcome::Refused("a device cannot pull from itself".into());
    }
    // ⛔ **History depth, and where to stop** (found 2026-11-13, 1000-file gate):
    // `revision:fetch` returns 50 versions by default, and under auto_version a
    // version is one write — so after 100 edits on the other device the common
    // ancestor was out of reach, the merge had no base, and EVERY changed file
    // came back a conflict (B had edited none). `since` = our head stops the walk
    // where our history joins theirs (the common case: nothing, or only their
    // edits, since the last pull); the depth bounds the walk when it does not.
    let since = folder_head_hash(dispatch, local_folder_id).await;
    // F-13: both halves on every pull, the default included ([`agreed_rule`]).
    let params = entity_sdk::revision::build_pull_params_with_rule(
        folder_prefix(&peer_id, local_folder_id),
        remote_peer_id.to_string(),
        Some(folder_prefix(remote_peer_id, remote_folder_id)),
        Some(PULL_HISTORY_DEPTH),
        since,
        rule,
    );
    // K-35: the apply runs with this folder's auto-version suspended, then one
    // version records where it landed ([`PullVersioning`]).
    let suspended = PullVersioning::suspend(dispatch, local_folder_id).await;
    let dispatched = dispatch
        .execute(
            "system/revision".into(),
            "pull".into(),
            params,
            Default::default(),
        )
        .await;
    if let Some(suspended) = suspended {
        suspended.resume(dispatch).await;
    }
    let result = match dispatched {
        // ⚠ **The status is checked, not just the `Ok`** — a dispatch that
        // reaches the handler and is refused comes back `Ok` with a 4xx, and
        // treating that as success is `K-19`'s shape and increment 0's lesson
        // (*a status proves acceptance, never effect*).
        Ok(result) if result.status < 400 => result,
        // ⚠ **The handler's own code and message are carried, not just the
        // status** (`F3`). A bare *"status 502"* is unactionable: `502` here is
        // `remote_fetch_failed`, which covers *no route*, *the grant refused the
        // inner fetch* and *the remote has no such prefix* — three different
        // things to tell a person, and the message is the only place they are
        // distinguishable.
        //
        // ⭐ **And the INNER code now arrives too** — our `-11-a` §6.1 reported a
        // `502 remote_fetch_failed … status=403 ` whose code was blank, and the
        // cause was that `core/peer`'s `connection.rs` built every sub-dispatch
        // refusal as type `compute/error` while `decode_error_entity` reads only
        // `system/protocol/error`. Fixed in `entity-core-rust`: eight
        // refusal sites now go through the shared `entity_handler::error_entity`.
        // ⇒ the `(None, None)` arm below is no longer the one a capability
        // refusal lands in; it is a real fallback again rather than the common
        // case. ⚠ It stays — a handler is not obliged to attach an error entity,
        // and a surface that assumed one would render *"refused: "*.
        Ok(result) => {
            let (code, message) = match entity_handler::decode_error_entity(&result.result) {
                Some((code, message)) => (code, message),
                None => (None, None),
            };
            return PullOutcome::Refused(match (code, message) {
                (Some(code), Some(message)) => {
                    format!("status {} {code}: {message}", result.status)
                }
                (Some(code), None) => format!("status {} {code}", result.status),
                (None, Some(message)) => format!("status {}: {message}", result.status),
                (None, None) => format!("the other device refused it (status {})", result.status),
            });
        }
        Err(e) => return PullOutcome::Refused(e.to_string()),
    };
    let merge = match entity_sdk::revision::decode_merge_result(&result.result) {
        Ok(merge) => merge,
        Err(e) => {
            return PullOutcome::Refused(format!("the pull ran and its result did not decode: {e}"))
        }
    };
    match merge.status.as_str() {
        "remote_empty" => PullOutcome::RemoteEmpty,
        "already_in_sync" | "already_ahead" => PullOutcome::NothingToBringOver {
            status: merge.status,
        },
        _ => PullOutcome::Merged {
            status: merge.status,
            changed: merge.merged_count,
            removed: merge.deleted_count,
            conflicts: merge.conflicts,
        },
    }
}

/// ⭐ **A pull applies with the folder's auto-version SUSPENDED, then commits
/// once** — `K-35`, the operator's ruling 2026-11-13: *a delay is acceptable, a
/// freeze is not.*
///
/// `EXTENSION-REVISION`'s merge advances head to V_merge and then writes the N
/// merged paths one by one; under `auto_version` every write mints an
/// intermediate whose §6.1 carry-forward compares the partial tree with V_merge.
/// That is Θ(N) per write — a 1000-file pull froze a Direct tab ~20 s — **and
/// each intermediate binds the not-yet-applied paths to the deletion marker**
/// (measured: `folder_sync::two_peer_tests::pull_intermediates_assert_deletions_probe`).
///
/// ⭐ **The spec names this workaround itself** (§4.4.4, *"disable auto-version
/// for the prefix during the merge (and re-enable after)"*), so this is a
/// composition of `revision:config` and `revision:commit`, not a mechanism. The
/// commit after re-enabling captures anything written while the pull ran and
/// dedups to V_merge when nothing was. Arch's ruling on the merge order itself
/// is still owed (`K-35`); when it lands this goes.
///
/// ⚠ **Only a folder with a revision config is touched**, and the config is
/// rewritten with every other field as read. A tab that dies between the two
/// halves leaves the folder unversioned until its next pull, which resumes it —
/// every pulled folder is pulled again at the duty's next pass over it.
pub struct PullVersioning {
    folder_id: String,
    config: entity_revision::engine::RevisionConfig,
}

impl PullVersioning {
    pub async fn suspend(dispatch: &DispatchHandle, folder_id: &str) -> Option<Self> {
        let me = dispatch.local_peer_id();
        let ph = entity_revision::prefix_hash(&folder_prefix(&me, folder_id));
        let entity = read_own_entity(dispatch, &format!("/{me}/system/revision/{ph}/config"))
            .await
            .ok()
            .flatten()?;
        // ⚠ **Not gated on `auto_version` being on.** A pull abandoned between
        // the two halves (a dropped tab, [`crate::folder_sync`]'s give-up) leaves
        // it OFF, and a gate here would read that as the person's choice and never
        // resume it. Nothing in the product switches a folder's versioning off, so
        // a folder with a config is a versioned folder: every pull ends with it on.
        let config = entity_revision::engine::decode_revision_config(&entity.data)?;
        let this = PullVersioning {
            folder_id: folder_id.to_string(),
            config,
        };
        match this.set(dispatch, false).await {
            Ok(()) => Some(this),
            Err(e) => {
                tracing::warn!(folder_id, %e, "folder-sync: could not suspend versioning for the pull; pulling with it on");
                None
            }
        }
    }

    pub async fn resume(self, dispatch: &DispatchHandle) {
        if let Err(e) = self.set(dispatch, true).await {
            tracing::warn!(folder_id = %self.folder_id, %e, "folder-sync: versioning NOT resumed after the pull; the next pull retries");
            return;
        }
        let params = entity_sdk::revision::build_prefix_params(
            "system/revision/commit-params",
            self.config.prefix.clone(),
        );
        match dispatch
            .execute(
                "system/revision".into(),
                "commit".into(),
                params,
                Default::default(),
            )
            .await
        {
            Ok(r) if r.status < 400 => {}
            Ok(r) => {
                tracing::warn!(folder_id = %self.folder_id, status = r.status, "folder-sync: the post-pull commit was refused")
            }
            Err(e) => {
                tracing::warn!(folder_id = %self.folder_id, %e, "folder-sync: the post-pull commit did not run")
            }
        }
    }

    async fn set(&self, dispatch: &DispatchHandle, on: bool) -> Result<(), String> {
        let c = &self.config;
        let params = entity_sdk::revision::build_config_params(
            versioning_config_name(&self.folder_id),
            "set",
            Some(entity_sdk::revision::RevisionConfigInput {
                prefix: c.prefix.clone(),
                auto_version: on,
                merge_order: Some(c.merge_order.clone()),
                oscillation_depth: c.oscillation_depth,
                exclude: c.exclude.clone(),
                exclude_types: c.exclude_types.clone(),
                checkout_under_auto_version: Some(c.checkout_under_auto_version.clone()),
            }),
            None,
        );
        match dispatch
            .execute(
                "system/revision".into(),
                "config".into(),
                params,
                Default::default(),
            )
            .await
        {
            Ok(r) if r.status < 400 => Ok(()),
            Ok(r) => Err(format!("status {}", r.status)),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// **Place** bytes into a folder at `rel` — a file the person added from this
/// device is *placed*, not imported (F-9).
///
/// `bound` is the record currently at that path, read by the caller: F-3 makes
/// an unchanged re-save **not a write** ([`needs_rebind`]). ⛔ Read it awaited
/// ([`read_own_entity`]) just before this call, never earlier: a record read
/// when a job was queued said *unchanged* for a file deleted since (`B-184`).
///
/// ⚠ **The ingest is not skipped when the rebind is.** F-3 governs the
/// *binding*; F-6 governs the *bytes*, and the way a record stays served is that
/// its writer supplied them. Re-ingesting bytes the store already holds is a
/// hash-keyed no-op; skipping it to save a dispatch would leave a record whose
/// bytes might never have been delivered.
pub async fn place_bytes(
    dispatch: &DispatchHandle,
    folder_id: &str,
    rel: &str,
    raw: &[u8],
    media_type: Option<String>,
    modified_at: Option<u64>,
    bound: Option<&FileRecord>,
) -> Result<FileRecord, String> {
    let read =
        |start: u64, end: u64| std::future::ready(Ok(raw[start as usize..end as usize].to_vec()));
    place_stream(
        dispatch,
        folder_id,
        rel,
        raw.len() as u64,
        read,
        media_type,
        modified_at,
        bound,
    )
    .await
}

/// [`place_bytes`] for a file of `size` bytes read a piece at a time through
/// `read(start, end)` ([`file_offer::ingest_stream`]): a file the tab never
/// holds whole (`B-153` P3).
#[allow(clippy::too_many_arguments)]
pub async fn place_stream<F, R>(
    dispatch: &DispatchHandle,
    folder_id: &str,
    rel: &str,
    size: u64,
    read: F,
    media_type: Option<String>,
    modified_at: Option<u64>,
    bound: Option<&FileRecord>,
) -> Result<FileRecord, String>
where
    F: FnMut(u64, u64) -> R,
    R: std::future::Future<Output = Result<Vec<u8>, String>>,
{
    // A14-1 / A14-6: *keep the flag on a content edit*. The bytes come from a
    // source that keeps no mode (a picker, an app's save), so the flag is the
    // bound entry's — the parent bundle's.
    let executable = bound.is_some_and(|b| b.executable);
    place_stream_as(
        dispatch,
        folder_id,
        rel,
        size,
        read,
        (media_type, modified_at, executable),
        bound,
    )
    .await
}

/// [`place_stream`] with the flag named by the caller: `(media_type,
/// modified_at, executable)`. A copy carries its source's flag into a folder
/// that has no bound entry to take it from.
async fn place_stream_as<F, R>(
    dispatch: &DispatchHandle,
    folder_id: &str,
    rel: &str,
    size: u64,
    read: F,
    (media_type, modified_at, executable): (Option<String>, Option<u64>, bool),
    bound: Option<&FileRecord>,
) -> Result<FileRecord, String>
where
    F: FnMut(u64, u64) -> R,
    R: std::future::Future<Output = Result<Vec<u8>, String>>,
{
    if !valid_folder_id(folder_id) {
        return Err(format!("not a folder id: {folder_id:?}"));
    }
    let rel = normalize_relative(rel)?;
    if size > MAX_OFFER_BYTES {
        return Err(file_offer::too_large_message(&rel, size));
    }
    let blob = file_offer::ingest_stream(dispatch, NAMESPACE, size, read).await?;
    // F-6: the caller supplied these bytes, so they are delivered into this
    // folder — before the record, so the record is never served short of it.
    mark_delivered(dispatch, folder_id, &blob.content_hash).await?;
    let record = FileRecord {
        content: blob.content_hash,
        size: Some(size),
        executable,
        media_type,
        modified_at,
    };
    if entry_changed(bound, &record) {
        bind_file(dispatch, folder_id, &rel, &record).await?;
        // The head read is a dispatch; pay it only when someone is tracing.
        if tracing::enabled!(tracing::Level::DEBUG) {
            tracing::debug!(
                folder_id, %rel, size, head = ?folder_head(dispatch, folder_id).await, at_ms = now_ms(),
                "files: placed"
            );
        }
    }
    Ok(record)
}

/// ⭐ **Bind one file as A14 writes it** (`B-328` step 3): the writer's
/// declaration beside the entry first, then the entry at `rel`. The only road in
/// this package that binds a file a person or an app wrote.
///
/// - **The entry** is `app/file-bundle/file` `{content, ? executable: true}`,
///   and nothing else (A14-1), so the same bytes are one entity whoever wrote
///   them and whenever.
/// - **The declaration** (`media_type`, `modified_at`) is bound at
///   `.folder/declared/{entry_hex}/{declaration_hex}` (A14-2), **only when the
///   writer declares something and the entry has none in this folder yet**
///   (A14-3: *a writer whose entry already has a declaration adds none*).
///   Before the entry, so a reader never sees the entry without its time.
/// - A declaration that cannot be written costs its fields, never the file: a
///   reader then shows *not known*, as for any undeclared file.
pub async fn bind_file(
    dispatch: &DispatchHandle,
    folder_id: &str,
    rel: &str,
    record: &FileRecord,
) -> Result<(), String> {
    let me = dispatch.local_peer_id();
    let entry = record.entry();
    if let Some(declaration) = record.declaration() {
        if let Err(why) = declare(
            dispatch,
            &folder_prefix(&me, folder_id),
            &entry,
            &declaration,
        )
        .await
        {
            tracing::debug!(folder_id, %rel, %why, "files: the declaration was not written");
        }
    }
    dispatch
        .put(file_path(&me, folder_id, rel), entry.to_entity()?)
        .await
        .map_err(|e| e.to_string())
}

/// A14-2's declaration for `entry` in the folder at `root`, unless it has one.
async fn declare(
    dispatch: &DispatchHandle,
    root: &str,
    entry: &BundleEntry,
    declaration: &Declaration,
) -> Result<(), String> {
    let entry_hex = entity_sdk_files_handler::entry_floor_key(entry)
        .ok_or("the entry's content is not at the floor, so it has no key here")?;
    let prefix = declared_prefix(root, &entry_hex);
    let held = list_children(dispatch, None, &prefix)
        .await
        .map_err(|e| e.to_string())?;
    if held.iter().any(|c| c.bound) {
        return Ok(());
    }
    let entity = declaration.to_entity()?;
    let key = floor_key(&entity).ok_or("a declaration always has a floor key")?;
    dispatch
        .put(format!("{prefix}{key}"), entity)
        .await
        .map_err(|e| e.to_string())
}

/// The version this peer's copy of a folder is at — `…/system/revision/{ph}/head`
/// (`EXTENSION-REVISION` §3.1), short. A diagnostic: which version a write or a
/// pull left the folder at is the first fact a sync that lost an edit has to
/// answer, and it is otherwise invisible from the window.
/// How many of the other device's versions one pull may walk back to find where
/// the two histories meet (`revision:fetch`'s default is 50). One version is
/// one write under auto_version, so this is *edits between two syncs*; each
/// costs ~1.2 KB on the wire (a version entry and its 32-way root node), and
/// `since` keeps the ordinary pull far below it.
const PULL_HISTORY_DEPTH: usize = 1000;

/// The folder's head version hash, in full ([`folder_head`] is its log form).
async fn folder_head_hash(dispatch: &DispatchHandle, folder_id: &str) -> Option<entity_hash::Hash> {
    let me = dispatch.local_peer_id();
    read_own_entity(
        dispatch,
        &revision_head_path(&me, &folder_prefix(&me, folder_id)),
    )
    .await
    .ok()
    .flatten()
    .map(|e| e.content_hash)
}

pub async fn folder_head(dispatch: &DispatchHandle, folder_id: &str) -> Option<String> {
    let me = dispatch.local_peer_id();
    let ph = entity_revision::prefix_hash(&folder_prefix(&me, folder_id));
    let entity = read_own_entity(dispatch, &format!("/{me}/system/revision/{ph}/head"))
        .await
        .ok()
        .flatten()?;
    Some(entity.content_hash.to_hex().chars().take(16).collect())
}

/// Wall-clock milliseconds, for ordering two peers' logs. It said `0` off the
/// browser, so every native log line, B's included, read `at_ms=0`; it is the
/// wall clock on both arms now (`share::now_epoch_ms`).
pub fn now_ms() -> u64 {
    crate::share::now_epoch_ms()
}

/// ⭐⭐ **Read a folder somebody has shared with us** — the consumer half of
/// F-7's share, over whatever connection reaches them.
///
/// Returns the folder's files with their records. ⛔ **A refusal is a refusal**:
/// `remote_read`'s four-outcome split is kept, so *they have not shared this*
/// cannot arrive as *the folder is empty* — which is the one confusion that
/// would make a permission look like an outage.
///
/// ⚠ **It reads records, not bytes.** The bytes are a second act
/// ([`read_peer_file_bytes`]), because a folder listing must be cheap: a person opening
/// a shared folder is not asking for every file in it.
pub async fn read_peer_folder(
    dispatch: &DispatchHandle,
    peer: &str,
    folder_id: &str,
) -> Result<PeerFolderListing, entity_sdk_dispatch::remote_read::RemoteReadError> {
    walk_folder(dispatch, Some(peer), folder_id).await
}

/// [`read_peer_folder`] over **this** peer's own tree, awaited — for a spawned
/// job that holds a dispatch handle and no `Peers` (`folder_sync`'s byte pass).
/// A local dispatch, not `entity://{self}/…`, for [`read_own_entity`]'s reason.
pub async fn read_own_folder(
    dispatch: &DispatchHandle,
    folder_id: &str,
) -> Result<PeerFolderListing, entity_sdk_dispatch::remote_read::RemoteReadError> {
    walk_folder(dispatch, None, folder_id).await
}

/// One `system/tree:get` — at `peer`, or locally for `None`.
async fn tree_get(
    dispatch: &DispatchHandle,
    peer: Option<&str>,
    path: &str,
) -> Result<Option<Entity>, entity_sdk_dispatch::remote_read::RemoteReadError> {
    use entity_sdk_dispatch::remote_read::{
        classify, empty_params, resource_opts, ReadOutcome, RemoteReadError,
    };
    let Some(peer) = peer else {
        let result = dispatch
            .execute(
                "system/tree".to_string(),
                "get".to_string(),
                empty_params(),
                resource_opts(path),
            )
            .await
            .map_err(|detail| RemoteReadError::Unreachable { detail })?;
        return match classify(result.status, path) {
            ReadOutcome::Served => Ok(Some(result.result)),
            ReadOutcome::Absent => Ok(None),
            ReadOutcome::Refused(e) => Err(e),
        };
    };
    entity_sdk_dispatch::remote_read::read_entity_at(dispatch, peer, path).await
}

pub async fn list_keys(
    dispatch: &DispatchHandle,
    peer: Option<&str>,
    prefix: &str,
) -> Result<Vec<String>, entity_sdk_dispatch::remote_read::RemoteReadError> {
    match peer {
        Some(peer) => entity_sdk_dispatch::remote_read::list_keys_at(dispatch, peer, prefix).await,
        None => {
            use entity_sdk_dispatch::remote_read::{
                classify, empty_params, resource_opts, ReadOutcome, RemoteReadError,
            };
            let result = dispatch
                .execute(
                    "system/tree".to_string(),
                    "get".to_string(),
                    empty_params(),
                    resource_opts(prefix),
                )
                .await
                .map_err(|detail| RemoteReadError::Unreachable { detail })?;
            match classify(result.status, prefix) {
                ReadOutcome::Served => {
                    entity_sdk_dispatch::remote_read::listing_keys(&result.result, prefix)
                }
                ReadOutcome::Absent => Ok(Vec::new()),
                ReadOutcome::Refused(e) => Err(e),
            }
        }
    }
}

/// [`list_keys`], keeping what the listing says about each child — whether
/// something is bound there and whether anything is under it (`B-226`).
pub async fn list_children(
    dispatch: &DispatchHandle,
    peer: Option<&str>,
    prefix: &str,
) -> Result<
    Vec<entity_sdk_dispatch::remote_read::ListingChild>,
    entity_sdk_dispatch::remote_read::RemoteReadError,
> {
    match peer {
        Some(peer) => {
            entity_sdk_dispatch::remote_read::list_children_at(dispatch, peer, prefix).await
        }
        None => {
            use entity_sdk_dispatch::remote_read::{
                classify, empty_params, resource_opts, ReadOutcome, RemoteReadError,
            };
            let result = dispatch
                .execute(
                    "system/tree".to_string(),
                    "get".to_string(),
                    empty_params(),
                    resource_opts(prefix),
                )
                .await
                .map_err(|detail| RemoteReadError::Unreachable { detail })?;
            match classify(result.status, prefix) {
                ReadOutcome::Served => {
                    entity_sdk_dispatch::remote_read::listing_children(&result.result, prefix)
                }
                ReadOutcome::Absent => Ok(Vec::new()),
                ReadOutcome::Refused(e) => Err(e),
            }
        }
    }
}

async fn walk_folder(
    dispatch: &DispatchHandle,
    peer: Option<&str>,
    folder_id: &str,
) -> Result<PeerFolderListing, entity_sdk_dispatch::remote_read::RemoteReadError> {
    let owner = peer
        .map(str::to_string)
        .unwrap_or_else(|| dispatch.local_peer_id());
    let root = folder_prefix(&owner, folder_id);
    // ⛔⛔ **A LISTING IS IMMEDIATE CHILDREN, SO THIS WALKS — measured, not
    // assumed.** The first version read one level and asserted the folder's
    // files; the listing came back `[".folder", "notes.md", "trip"]` and the
    // nested file was simply absent. `system/tree:get` on a trailing-slash
    // resource answers the children of that prefix, and F-2 makes a file's name
    // its **whole path inside the folder** — so a one-level read silently
    // reports a folder as shallower than it is, which is the *worst* kind of
    // wrong answer about somebody else's files.
    let mut out = PeerFolderListing::default();
    // ⚠ **Bounded, because the shape is the OTHER peer's to choose.** An
    // unbounded walk over a tree somebody else authored is a denial of service
    // we commit against ourselves (`D23`'s class), so the two caps are explicit
    // and a listing that hit one **says so** rather than returning a short
    // answer that looks complete.
    //
    // ⭐ **The listing already says what each child is** (`EXTENSION-TREE`: `hash`
    // = bound here, `has_children` = something under it, independently). So a
    // record is read only where one is bound, and a prefix is listed only where
    // something is under it — about one round trip per file, where reading every
    // child and listing every child cost two (`B-226`).
    // `(index into out.files, entry_hex)` of each bundle file, whose declaration
    // is read once the walk is done (A14-2).
    let mut bundle_keys: Vec<(usize, String)> = Vec::new();
    let mut queue = vec![(root.clone(), 0usize)];
    while let Some((prefix, depth)) = queue.pop() {
        if depth > MAX_PEER_FOLDER_DEPTH || out.files.len() >= MAX_PEER_FOLDER_ROWS {
            out.truncated = true;
            continue;
        }
        for child in list_children(dispatch, peer, &prefix).await? {
            // The listing answers a child's own segment; the path is ours to
            // build, from the prefix we asked about.
            let path = format!("{prefix}{}", child.name);
            let Some(rel) = path.strip_prefix(&root) else {
                continue;
            };
            if rel.is_empty() || is_folder_reserved(rel) {
                continue;
            }
            if child.bound {
                // ⛔ F-8 one layer out: a row we cannot read costs that row. A
                // refusal on the *listing* is fatal (above); a single unreadable
                // record is not, and dropping the listing for it would hide every
                // readable file.
                let entity = tree_get(dispatch, peer, &path).await.ok().flatten();
                match entity.as_ref().map(read_record) {
                    Some(Ok(Record::File(record))) => {
                        if let Some(key) = entity
                            .as_ref()
                            .filter(|e| FileRecord::is_bundle_entry(e))
                            .and_then(floor_key)
                        {
                            bundle_keys.push((out.files.len(), key));
                        }
                        out.files.push(FolderFile {
                            rel: rel.to_string(),
                            record,
                        })
                    }
                    Some(Ok(Record::Directory)) => out.empty_directories.push(rel.to_string()),
                    Some(Ok(Record::Link(target))) => out.links.push((rel.to_string(), target)),
                    Some(Ok(Record::Folder(_))) | Some(Err(_)) => {
                        out.unreadable.push(rel.to_string());
                    }
                    None => {}
                }
            }
            // ⭐ **Not bound = an INFERRED directory** (F-5), the common case:
            // `trip` exists because `trip/photo.bin` does. `EXTENSION-TREE` lets
            // a path hold an entity *and* have children, so a bound record with
            // children is walked too rather than assumed to be a leaf.
            if child.has_children || !child.bound {
                queue.push((format!("{path}/"), depth + 1));
            }
        }
    }
    // A14-2: a bundle file's writer's time and media type sit beside it. One
    // listing and one read per bundle file that has any; a legacy record carries
    // its own. A declaration that cannot be read costs its fields, never the file.
    for (index, key) in bundle_keys {
        if let Some(declaration) = read_declaration(dispatch, peer, &root, &key).await {
            let file = &mut out.files[index];
            file.record = file.record.clone().declared(&declaration);
        }
    }
    out.files.sort_by(|a, b| a.rel.cmp(&b.rel));
    out.empty_directories.sort();
    out.links.sort();
    out.unreadable.sort();
    Ok(out)
}

/// The declaration a reader shows for the entry keyed `entry_hex` in the folder
/// at `root` — the lowest `{declaration_hex}` (A14-2) — or `None` when there is
/// none or it cannot be read.
async fn read_declaration(
    dispatch: &DispatchHandle,
    peer: Option<&str>,
    root: &str,
    entry_hex: &str,
) -> Option<Declaration> {
    let prefix = declared_prefix(root, entry_hex);
    let children = list_children(dispatch, peer, &prefix).await.ok()?;
    let lowest = lowest_declaration(children.iter().filter(|c| c.bound).map(|c| c.name.as_str()))?;
    let entity = tree_get(dispatch, peer, &format!("{prefix}{lowest}"))
        .await
        .ok()
        .flatten()?;
    Declaration::from_entity(&entity)
        .map_err(|why| tracing::debug!(%prefix, %why, "files: a declaration does not decode"))
        .ok()
}

/// ⭐ **Save a copy of another peer's folder into a new folder of ours** — *Save
/// a copy to my files*, a *Can view* share's one way to keep anything (`B-227`
/// slice 2). The label is theirs; the id is new, so the copy is **our** folder
/// and never merges with theirs (A7-1). **Frozen**: no member record, no
/// follow — a later change at the owner does not reach it.
///
/// ⛔ The walk's caps hold ([`MAX_PEER_FOLDER_ROWS`]): a capped walk is a short
/// copy and the report says so. A file that cannot be read costs that file
/// (over the size limit, refused, gone since the listing), never the copy.
pub async fn copy_peer_folder(
    dispatch: &DispatchHandle,
    owner: &str,
    folder_id: &str,
    label: &str,
) -> Result<FolderCopy, String> {
    let listing = read_peer_folder(dispatch, owner, folder_id)
        .await
        .map_err(|e| e.to_string())?;
    let created = create_folder(dispatch, label).await?;
    let me = dispatch.local_peer_id();
    let mut out = FolderCopy {
        folder_id: created.id.clone(),
        truncated: listing.truncated,
        ..FolderCopy::default()
    };
    for dir in &listing.empty_directories {
        if let Err(why) = dispatch
            .put(file_path(&me, &created.id, dir), directory_entity()?)
            .await
        {
            out.failed.push((dir.clone(), why.to_string()));
        }
    }
    // A14-6: a link travels as written, and a copy carries it.
    for (rel, target) in &listing.links {
        let link = BundleEntry::Link {
            target: target.clone(),
        };
        let put = match link.to_entity() {
            Ok(entity) => dispatch
                .put(file_path(&me, &created.id, rel), entity)
                .await
                .map_err(|e| e.to_string()),
            Err(why) => Err(why),
        };
        if let Err(why) = put {
            out.failed.push((rel.clone(), why));
        }
    }
    for file in &listing.files {
        // An unknown size (a bundle entry whose blob is not here) is bounded by
        // the pull itself, which admits the blob's `total_size` before any chunk.
        let bytes = match file.record.size.map_or(Ok(()), file_offer::admit_received) {
            Ok(()) => file_offer::pull_file(
                dispatch,
                owner,
                &file_path(owner, folder_id, &file.rel),
                &file.record.content,
            )
            .await
            .map_err(String::from),
            Err(why) => Err(why),
        };
        let placed = match bytes {
            Ok(raw) => place_copied(dispatch, &created.id, &file.rel, &raw, &file.record).await,
            Err(why) => Err(why),
        };
        match placed {
            Ok(_) => out.copied += 1,
            Err(why) => out.failed.push((file.rel.clone(), why)),
        }
    }
    out.unreadable = listing.unreadable.len();
    Ok(out)
}

/// One file of [`copy_peer_folder`]: placed as [`place_bytes`] places it, but
/// **with the source's flag** (A14-6: the flag travels) — a new folder has no
/// bound entry to take it from.
async fn place_copied(
    dispatch: &DispatchHandle,
    folder_id: &str,
    rel: &str,
    raw: &[u8],
    source: &FileRecord,
) -> Result<FileRecord, String> {
    let read =
        |start: u64, end: u64| std::future::ready(Ok(raw[start as usize..end as usize].to_vec()));
    place_stream_as(
        dispatch,
        folder_id,
        rel,
        raw.len() as u64,
        read,
        (
            source.media_type.clone(),
            source.modified_at,
            source.executable,
        ),
        None,
    )
    .await
}

/// What [`copy_peer_folder`] made, and what it could not.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FolderCopy {
    /// Our new folder.
    pub folder_id: String,
    pub copied: usize,
    /// `(path inside the folder, why)` for every file or directory not copied.
    pub failed: Vec<(String, String)>,
    /// Rows in theirs that are not records of this convention, so not copied.
    pub unreadable: usize,
    /// ⚠ The walk hit a cap: the copy is SHORT.
    pub truncated: bool,
}

/// How many rows one page of a level shows ([`read_peer_level`]).
pub const LEVEL_PAGE: usize = 100;

/// ⭐ **One level of another peer's folder, one page of it** — what *Shared with
/// me* draws when a folder is opened (`B-226`). `dir` is the path inside the
/// folder (`""` = its top), with no slashes at either end.
///
/// **One listing, then one record read per file on the page.** The listing says
/// which children are folders (nothing bound, something under), so those cost
/// nothing; the walk this replaces read the whole tree before drawing a row.
/// The order is folders first, then by name — a page is a slice of that, so
/// paging never reshuffles a row onto another page.
pub async fn read_peer_level(
    dispatch: &DispatchHandle,
    peer: &str,
    folder_id: &str,
    dir: &str,
    page: usize,
) -> Result<PeerLevel, entity_sdk_dispatch::remote_read::RemoteReadError> {
    let root = folder_prefix(peer, folder_id);
    let prefix = if dir.is_empty() {
        root.clone()
    } else {
        format!("{root}{dir}/")
    };
    let mut children = list_children(dispatch, Some(peer), &prefix).await?;
    children.retain(|c| !(dir.is_empty() && is_folder_reserved(&c.name)));
    // Folders first: an unbound child is a folder by what the listing says, at
    // no cost. A bound one is read to know, so it sorts with the records.
    children.sort_by(|a, b| a.bound.cmp(&b.bound).then_with(|| a.name.cmp(&b.name)));
    let pages = children.len().div_ceil(LEVEL_PAGE).max(1);
    let page = page.min(pages - 1);
    let rel_of = |name: &str| {
        if dir.is_empty() {
            name.to_string()
        } else {
            format!("{dir}/{name}")
        }
    };
    let mut out = PeerLevel {
        dir: dir.to_string(),
        page,
        pages,
        total: children.len(),
        ..PeerLevel::default()
    };
    for child in children.iter().skip(page * LEVEL_PAGE).take(LEVEL_PAGE) {
        let rel = rel_of(&child.name);
        if !child.bound {
            out.dirs.push(rel);
            continue;
        }
        // F-8: a record we cannot read costs its row, never the page.
        let entity = tree_get(dispatch, Some(peer), &format!("{root}{rel}"))
            .await
            .ok()
            .flatten();
        match entity.as_ref().map(read_record) {
            Some(Ok(Record::File(record))) => {
                let record = match entity.as_ref().filter(|e| FileRecord::is_bundle_entry(e)) {
                    Some(entry) => {
                        complete_peer_entry(dispatch, peer, &root, &rel, entry, record).await
                    }
                    None => record,
                };
                out.files.push(FolderFile {
                    rel: rel.clone(),
                    record,
                })
            }
            Some(Ok(Record::Directory)) => {
                out.dirs.push(rel);
                continue;
            }
            Some(Ok(Record::Link(target))) => out.links.push((rel.clone(), target)),
            _ if child.has_children => {}
            _ => out.unreadable.push(rel.clone()),
        }
        // A record with something under it is a folder too (`EXTENSION-TREE`).
        if child.has_children {
            out.dirs.push(rel);
        }
    }
    Ok(out)
}

/// A file-bundle entry listed at another peer carries neither its size nor its
/// writer's time (A14-1, A14-2), and a row the person reads shows both: the
/// declaration beside it, and the size its blob declares, read through the
/// file's own path with no chunk ([`file_offer::declared_size`]). Two reads per
/// file, on a page of at most [`LEVEL_PAGE`]. Either that fails stays *not
/// known yet*, never `0`, and never costs the row.
async fn complete_peer_entry(
    dispatch: &DispatchHandle,
    peer: &str,
    root: &str,
    rel: &str,
    entry: &Entity,
    mut record: FileRecord,
) -> FileRecord {
    if let Some(key) = floor_key(entry) {
        if let Some(declaration) = read_declaration(dispatch, Some(peer), root, &key).await {
            record = record.declared(&declaration);
        }
    }
    if record.size.is_none() {
        let path = format!("{root}{rel}");
        let holder = file_offer::Holder::File {
            peer,
            path: &path,
            blob: record.content,
        };
        record.size = file_offer::declared_size(dispatch, holder, "", &record.content)
            .await
            .map_err(|why| tracing::debug!(%path, %why, "files: a size not read"))
            .ok();
    }
    record
}

/// One page of one level of another peer's folder ([`read_peer_level`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PeerLevel {
    /// The path inside the folder this is the level of (`""` = its top).
    pub dir: String,
    /// Which page this is (from 0), and how many the level has (at least 1).
    pub page: usize,
    pub pages: usize,
    /// Every row the level holds, on every page.
    pub total: usize,
    /// Folders on this page, as paths inside the shared folder.
    pub dirs: Vec<String>,
    /// Files on this page; `rel` is the path inside the shared folder.
    pub files: Vec<FolderFile>,
    /// `(path, target bytes)` for every link on this page (A14-1).
    pub links: Vec<(String, Vec<u8>)>,
    /// Paths on this page that hold something which is not a record of this
    /// convention (F-8).
    pub unreadable: Vec<String>,
}

/// A folder another peer has shared with us, as **their share record** names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedFolder {
    /// Whose folder it is — the namespace the record was read from, never a
    /// field in its body (`decode_share`'s rule).
    pub owner: String,
    pub folder_id: String,
    /// The share's title, which [`crate::share::Share::folder`] sets to the
    /// folder's label. What the person who shared it calls it.
    pub label: String,
    /// Can **we** follow the folder's versions (F-12) — is our role on their
    /// share *Can edit*? Read from our own entry; another member's role is theirs.
    pub versions: bool,
    /// The sharer has conflicts open on it ([`crate::share::Share::unsettled`]).
    pub unsettled: bool,
}

/// ⭐ **Which of `owner`'s folders are shared with `me`** — discovered through
/// the share records themselves, which is what a folder share's grant already
/// covers: the shares prefix to list, and the one manifest that names us
/// ([`crate::share::Share::grants`]). No second grant, no announcement.
///
/// ⛔ **The listing's refusal is fatal; a record's is not.** Every other
/// share `owner` has published is listed to us too, and its manifest is
/// refused — that is the grant working, so a refused row is skipped rather
/// than reported. Only a record that both reads and **names `me` in its
/// audience** counts: being able to read it is the grant's fact, being named
/// in it is the person's.
pub async fn folders_shared_with(
    dispatch: &DispatchHandle,
    owner: &str,
    me: &str,
) -> Result<Vec<SharedFolder>, entity_sdk_dispatch::remote_read::RemoteReadError> {
    let prefix = entity_sdk_convention::app_paths::shares_prefix(
        entity_sdk_convention::app_paths::CONVENTION_NS,
        owner,
    );
    let domain = domain_prefix(owner);
    let mut out = Vec::new();
    for key in entity_sdk_dispatch::remote_read::list_keys_at(dispatch, owner, &prefix).await? {
        if key.is_empty() || key.contains('/') {
            continue;
        }
        let path = format!("{prefix}{key}");
        let Ok(Some(entity)) =
            entity_sdk_dispatch::remote_read::read_entity_at(dispatch, owner, &path).await
        else {
            continue;
        };
        let Ok(share) = crate::share::decode_share(&entity, owner) else {
            continue;
        };
        let crate::share::ShareTarget::Prefix(p) = &share.target else {
            continue;
        };
        let Some(folder_id) = p
            .strip_prefix(&domain)
            .and_then(|rest| rest.strip_suffix('/'))
        else {
            continue;
        };
        if !valid_folder_id(folder_id) || !share.grantees().contains(&me) {
            continue;
        }
        out.push(SharedFolder {
            owner: owner.to_string(),
            folder_id: folder_id.to_string(),
            label: share.title.clone(),
            versions: share.versions_for(me),
            unsettled: share.unsettled,
        });
    }
    out.sort_by(|a, b| a.label.cmp(&b.label).then(a.folder_id.cmp(&b.folder_id)));
    Ok(out)
}

/// **One `connect:renew`, then** [`folders_shared_with`] — so a folder `owner`
/// shared after we connected is found without the person reconnecting
/// (`B-104`; core §4.4).
///
/// ⭐ **Renew FIRST, not on the answer** (`DESIGN-2026-11-27-j` S4.2, measured
/// on B). Since `B-132` the renew ran after a granted listing too, so every call
/// paid it, and paid two reads for it. Renewing first answers with one read, the
/// same answer in every case the old order had, and one case it did not: **over
/// a connection the other side opened**, before a grant from them is held, the
/// read is not refused but walks the establish ladder to *no originating
/// authority* (§7a.2a), ~9 s, and `Unreachable` was never renewed on. B is the
/// accepting side of every browser connection, so that 9 s stood in front of
/// each kept folder's first sync after a boot (`tests/b_keeps_a_folder.rs`).
///
/// A renew that fails (not connected yet, an endpoint with no slot) is logged
/// and the read runs anyway: the person is told what the peer said, not why
/// our renew could not run. Not connected yet is the read's to establish, and
/// a fresh handshake carries the grant the renew would have fetched.
pub async fn folders_shared_with_renewing<R>(
    dispatch: &DispatchHandle,
    owner: &str,
    me: &str,
    renew: R,
) -> Result<Vec<SharedFolder>, entity_sdk_dispatch::remote_read::RemoteReadError>
where
    R: std::future::Future<Output = Result<String, String>>,
{
    // ⛔ **A GRANTED listing needs the renew too** (B-132). Every share grants
    // the shares prefix, so once `owner` has ANY share our handshake covers — a
    // public feed, a file offer, an earlier folder — the listing succeeds, and
    // the kernel lists only the records our grant covers: a folder shared after
    // we connected is simply ABSENT, never refused. Absence after a granted
    // listing cannot be told from *nothing new is shared*, so the renew cannot
    // be skipped on any answer. The cost: one renew per call — one per peer per
    // `folder_sync` tick, plus each Shared-with-me load.
    if let Err(why) = renew.await {
        tracing::debug!(owner, %why, "shared-with-me: renew did not run; reading on the grant we hold");
    }
    folders_shared_with(dispatch, owner, me).await
}

/// How deep a walk of **somebody else's** folder goes, and how many rows it
/// takes. Both are ours to bound: the shape is the other peer's to choose.
const MAX_PEER_FOLDER_DEPTH: usize = 16;

const MAX_PEER_FOLDER_ROWS: usize = 2_000;

/// What another peer's folder holds, as we could read it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PeerFolderListing {
    pub files: Vec<FolderFile>,
    pub empty_directories: Vec<String>,
    /// `(path, target bytes)` for every link (A14-1).
    pub links: Vec<(String, Vec<u8>)>,
    /// Paths that hold something which is not a record of this convention (F-8).
    pub unreadable: Vec<String>,
    /// ⚠ **A cap was hit, so this listing is SHORT.** A surface must say so —
    /// a truncated listing that looks complete is a claim about another party's
    /// files that is simply false.
    pub truncated: bool,
}

/// ⭐ **F-6: `blob`'s bytes arrived in `folder_id` on this peer** — placed
/// here, moved here from a folder they had arrived in, or fetched from the
/// member whose version named them. Never written for a hash a record merely
/// names (the handler's module doc).
pub async fn mark_delivered(
    dispatch: &DispatchHandle,
    folder_id: &str,
    blob: &Hash,
) -> Result<(), String> {
    dispatch
        .put(
            delivered_path(&dispatch.local_peer_id(), folder_id, blob),
            delivered_entity()?,
        )
        .await
        .map_err(String::from)
}

/// Was `blob` delivered into `folder_id` here ([`mark_delivered`])? A read that
/// fails reads *no*: the cost is a file shown without its bytes, never bytes
/// served from another folder.
pub async fn is_delivered(dispatch: &DispatchHandle, folder_id: &str, blob: &Hash) -> bool {
    matches!(
        read_own_entity(
            dispatch,
            &delivered_path(&dispatch.local_peer_id(), folder_id, blob)
        )
        .await,
        Ok(Some(_))
    )
}

/// The refusal a read of an undelivered record gives (F-6 kind 2: *listed, and
/// has no bytes*).
fn not_delivered(blob: &Hash) -> String {
    format!(
        "this file's contents never arrived in this folder ({})",
        blob.to_hex()
    ) // i18n-ignore — a diagnostic
}

/// The bytes of a file in one of the person's folders. Local: no peer, no
/// connection.
///
/// ⛔ **F-6, for our own surfaces too**: only bytes delivered into `folder_id`
/// ([`is_delivered`]). A record a member bound names a hash it chose, and our
/// store may hold that hash for another folder.
pub async fn read_bytes(
    dispatch: &DispatchHandle,
    folder_id: &str,
    record: &FileRecord,
) -> Result<Vec<u8>, String> {
    read_blob(dispatch, folder_id, &record.content).await
}

/// [`read_bytes`] by the blob hash alone — for a caller that carries the
/// pointer and not the record (an export plan).
pub async fn read_blob(
    dispatch: &DispatchHandle,
    folder_id: &str,
    blob: &Hash,
) -> Result<Vec<u8>, String> {
    if !is_delivered(dispatch, folder_id, blob).await {
        return Err(not_delivered(blob));
    }
    let [first, then] = own_namespaces(folder_id);
    match file_offer::read_own_in(dispatch, &first, blob).await {
        Ok(bytes) => Ok(bytes),
        Err(why) => file_offer::read_own_in(dispatch, &then, blob)
            .await
            .map_err(|_| why),
    }
}

/// Bytes `start..end` of a file in one of the person's folders, reading only the
/// chunks that cover them ([`file_offer::read_range_in`]). Returns the bytes
/// and the file's size. Local, as [`read_bytes`].
pub async fn read_range(
    dispatch: &DispatchHandle,
    folder_id: &str,
    record: &FileRecord,
    start: u64,
    end: u64,
) -> Result<(Vec<u8>, u64), String> {
    if !is_delivered(dispatch, folder_id, &record.content).await {
        return Err(not_delivered(&record.content));
    }
    let [first, then] = own_namespaces(folder_id);
    match file_offer::read_range_in(dispatch, &first, &record.content, start, end).await {
        Ok(read) => Ok(read),
        Err(why) => file_offer::read_range_in(dispatch, &then, &record.content, start, end)
            .await
            .map_err(|_| why),
    }
}
