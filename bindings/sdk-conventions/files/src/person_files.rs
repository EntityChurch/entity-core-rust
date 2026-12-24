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
//!    its manifest at its own path** (`file_offer::hold_into`, `Holder::file`);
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

/// The folder's **rule record**, at the top of the folder only (`B-362` R3):
/// a `system/revision/merge-rule` that every merge of this folder reads from
/// the merge base (REVISION DRAFT 2 R-4, §4.3 item 1). The name is the
/// extension's; it is no file, and a person's file of that name at the top is
/// refused ([`normalize_relative`]). `notes/.merge-rule` is an ordinary path.
pub const MERGE_RULE: &str = entity_revision::merge::MERGE_RULE_PATH;

/// ⛔ **Nothing at or below `files/{id}/.folder` is a file** (FILES A14-2, F-1's
/// reservation widened): the folder record, and every declaration under
/// `.folder/declared/`; **nor is [`MERGE_RULE`]**, the folder's rule record
/// (R-4); **nor is `.conflicts` or anything below it** where the build's merge
/// keeps its conflict records there (per-file §9.5 item 1,
/// [`entity_types::is_conflicts_reserved`]). `rel` is relative to the folder's prefix. **Every reader of a folder
/// asks this, never `rel == FOLDER_RECORD`**: a recursive scan that skipped only
/// the record listed each declaration as an unreadable file.
pub fn is_folder_reserved(rel: &str) -> bool {
    rel == FOLDER_RECORD
        || rel == MERGE_RULE
        || entity_types::is_conflicts_reserved(rel)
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

/// `/{peer_id}/files/{id}/.merge-rule` — where the folder's rule record is
/// bound (`B-362` R3). Inside the prefix, so it travels with the folder.
pub fn merge_rule_path(peer_id: &str, folder_id: &str) -> String {
    format!("{}{MERGE_RULE}", folder_prefix(peer_id, folder_id))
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
///
/// ⛔ **[`MERGE_RULE`] is refused at the top of a folder only** (REVISION DRAFT 2
/// §4.3 item 1): there it is the folder's rule record, and a file bound over it
/// would leave every later merge of the folder ruled by each peer's own config.
/// Deeper, it is an ordinary name. **So is `.conflicts`**, in a build whose
/// merge keeps its records there ([`entity_types::CONFLICTS_RESERVED`]).
pub fn normalize_relative(rel: &str) -> Result<String, String> {
    if rel.is_empty() {
        return Err("a file's path inside a folder is its name, and cannot be empty".into());
    }
    let mut out = Vec::new();
    for segment in rel.split('/') {
        out.push(normalize_segment(segment)?);
    }
    if out.first().map(String::as_str) == Some(MERGE_RULE) {
        return Err(format!(
            "{MERGE_RULE} at the top of a folder is the folder's merge rule"
        ));
    }
    // Per-file §9.5 item 1: a file or a directory of that name, at the top.
    if out
        .first()
        .is_some_and(|top| entity_types::is_conflicts_reserved(top))
    {
        return Err(format!(
            "{} at the top of a folder holds the folder's open conflicts",
            out[0]
        ));
    }
    Ok(out.join("/"))
}

// ---------------------------------------------------------------------------
// The three records (§2)
// ---------------------------------------------------------------------------
/// F-1's folder record: a label. The id is not in it: a record carrying its own
/// id could disagree with the path it is bound at, and then a reader has two
/// answers.
///
/// ⛔ **The folder's merge rule is no longer here** (`B-362` R3): it is the rule
/// record at [`MERGE_RULE`], which a merge reads from the merge base. A record
/// written before R3 may still carry `merge`; [`legacy_merge`] reads it once, to
/// write the rule record ([`ensure_rule_record`]), and [`Folder::over`] keeps it
/// as it keeps every field this host does not write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folder {
    /// What the person calls it. Any string; **never parsed as a path segment.**
    pub label: String,
}

impl Folder {
    pub fn labelled(label: impl Into<String>) -> Self {
        Folder {
            label: label.into(),
        }
    }

    pub fn to_entity(&self) -> Result<Entity, String> {
        let fields = vec![(text("label"), text(self.label.clone()))];
        Entity::new(FOLDER_TYPE, to_ecf(&Value::Map(fields))).map_err(|e| e.to_string())
    }

    /// This record's `label` written **over `read`, the record as it is now**:
    /// every field this host does not write is kept. A field a newer device
    /// added is that device's, and a rename from here must not drop it. `read`
    /// that is not a folder map is replaced whole.
    pub fn over(&self, read: &Entity) -> Result<Entity, String> {
        let Ok(Value::Map(mut fields)) = body_of(read, FOLDER_TYPE) else {
            return self.to_entity();
        };
        fields.retain(|(k, _)| k.as_text() != Some("label"));
        fields.push((text("label"), text(self.label.clone())));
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
        Ok(Folder { label })
    }
}

/// The rule a folder record written before R3 carries in `merge` (F-13), or
/// `None` when it carries none. **Read only to write the rule record**
/// ([`ensure_rule_record`]); nothing decides a merge from it any more.
pub fn legacy_merge(folder_record: &Entity) -> Option<MergeRule> {
    let value = body_of(folder_record, FOLDER_TYPE).ok()?;
    MergeRule::from_value(field(&value, "merge")?)
}

/// What a folder's rule says for a person's files: the strategy for an edit on
/// both sides and the resolution of a delete against an edit (F-13). The rule
/// record ([`MergeRule::to_record`]) carries it as its `*` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeRule {
    /// Edit against edit: `three-way` · `keep-both` · `manual`.
    pub strategy: String,
    /// Delete against edit; absent means `preserve-on-conflict`.
    pub deletion_resolution: Option<String>,
}

/// F-13's default — **a constant of the convention, never a host's setting.**
/// ⭐ FILES DRAFT 6 (Q6 closed, arch `ROUTING-2026-11-13-h-…` §1): a folder on
/// the default rule keeps both and never holds an open conflict. *Let me
/// choose* is `three-way` ([`MergeRule::choose`]).
pub(crate) const DEFAULT_STRATEGY: &str = "keep-both";

pub(crate) const DEFAULT_DELETION: &str = "preserve-on-conflict";

/// ⭐ **FILES Amendment 17 (A-D6-5): the later edit keeps the name.** The rule
/// record carries the order (FOLLOWING Am. 5), never a call, so two hosts merging
/// one pair of heads rank it one way (A16-1). The field is the A14-2
/// declaration's, read **beside** the entry (kept-version §3r.1): each side's
/// rank is `modified_at` of the declaration at the smallest key under
/// `.folder/declared/{entry_hex}/` in that side's head. An entry with none ranks
/// by hash, as before.
pub(crate) const KEEP_BOTH_ORDER: &str = "modified_at";

/// A path the rule record's preamble does not name: what [`rule_keeps_both`]
/// asks the record about, so the answer is the one a person's file gets.
const ANY_FILE: &str = "file";

impl MergeRule {
    /// The default rule (F-13): keep both, preserve on conflict.
    pub fn keep_both() -> Self {
        MergeRule {
            strategy: DEFAULT_STRATEGY.into(),
            deletion_resolution: None,
        }
    }

    /// *Let me choose*: an edit on both sides becomes a conflict the person
    /// settles.
    pub fn choose() -> Self {
        MergeRule {
            strategy: "three-way".into(),
            deletion_resolution: None,
        }
    }

    fn from_value(value: &Value) -> Option<Self> {
        Some(MergeRule {
            strategy: field(value, "strategy")?.as_text()?.to_string(),
            deletion_resolution: field(value, "deletion_resolution")
                .and_then(|v| v.as_text().map(str::to_string)),
        })
    }

    /// ⭐ **The folder's rule record** (`B-362` R3, REVISION DRAFT 2 §4.3 item
    /// 1): a `system/revision/merge-rule`, bound at [`MERGE_RULE`]. Three
    /// entries, first match wins:
    /// - **`.folder` and `.merge-rule` keep both, field by field.** Neither is a
    ///   file a person settles: a label changed on two devices, or the rule
    ///   itself, binds one record (H-8 item 1: a field `keep_both_fields` does
    ///   not name takes the side ranked first). Under *Let me choose* a
    ///   collision there would otherwise be a conflict no surface offers.
    /// - **`*`: this rule**, for every file, at any depth (§2.4's match-all).
    ///
    /// `keep_both_fields: ["content"]` (FILES Amendment 1 to DRAFT 6): a file
    /// entry is kept twice only when its bytes changed two ways; a flag changed
    /// on one side and the bytes on the other merge into one entry.
    ///
    /// `keep_both_order: "modified_at"` read beside the entry at
    /// `.folder/declared/` (FILES Amendment 17, [`KEEP_BOTH_ORDER`]): of two
    /// kept versions, the later declared edit keeps the name (A-D6-5).
    ///
    /// ⚠ **Deterministic bytes on purpose**: two devices that each write the
    /// default bind one entity, so the record itself never collides.
    pub fn to_record(&self) -> Result<Entity, String> {
        self.record(true)
    }

    /// The record as written before FILES Amendment 17, with no order: what a
    /// folder made before it holds, so [`ensure_rule_record`] can tell its own
    /// old default from a record somebody else wrote.
    fn record(&self, ordered: bool) -> Result<Entity, String> {
        let entry = |pattern: &str, strategy: &str, deletion: Option<&str>| {
            let mut fields = vec![
                (text("pattern"), text(pattern)),
                (text("strategy"), text(strategy)),
            ];
            if let Some(d) = deletion {
                fields.push((text("deletion_resolution"), text(d)));
            }
            Value::Map(fields)
        };
        let deletion = self
            .deletion_resolution
            .clone()
            .unwrap_or_else(|| DEFAULT_DELETION.into());
        let rules = vec![
            entry(FOLDER_RECORD, DEFAULT_STRATEGY, None),
            entry(MERGE_RULE, DEFAULT_STRATEGY, None),
            entry("*", &self.strategy, Some(&deletion)),
        ];
        let mut members = vec![
            (text("rules"), Value::Array(rules)),
            (
                text("keep_both_fields"),
                Value::Array(vec![text("content")]),
            ),
        ];
        if ordered {
            members.push((text("keep_both_order"), text(KEEP_BOTH_ORDER)));
            members.push((text("keep_both_order_beside"), text(DECLARED_DIR)));
        }
        Entity::new(
            entity_types::TYPE_REVISION_MERGE_RULE,
            to_ecf(&Value::Map(members)),
        )
        .map_err(|e| e.to_string())
    }

    /// The rule a record of this convention's own shape says, ordered or not:
    /// its `*` entry. `None` for any other record (a person's hand-written
    /// one, another host's), which nothing here rewrites.
    fn of_own_record(record: &Entity) -> Option<MergeRule> {
        let value = body_of(record, entity_types::TYPE_REVISION_MERGE_RULE).ok()?;
        let Value::Array(rules) = field(&value, "rules")? else {
            return None;
        };
        let all = rules
            .iter()
            .find(|r| field(r, "pattern").and_then(|p| p.as_text()) == Some("*"))?;
        let rule = MergeRule::from_value(all)?;
        [rule.record(false).ok()?, rule.record(true).ok()?]
            .iter()
            .any(|own| own.content_hash == record.content_hash)
            .then_some(rule)
    }
}

/// ⭐ **Does this folder keep both?** The question the surface asks, answered
/// the way a merge answers it:
/// - a rule record at [`MERGE_RULE`] is read **through the engine's own reader**
///   (`entity_revision::merge::BaseRule`), so what the surface says and what a
///   merge applies cannot drift. An entity there that is no rule record decides
///   nothing, and nothing keeps both;
/// - no rule record yet (a folder from before R3): the rule its folder record
///   carried, else the default. [`ensure_rule_record`] writes exactly that.
pub fn rule_keeps_both(rule_record: Option<&Entity>, folder_record: Option<&Entity>) -> bool {
    use entity_revision::merge::{BaseRule, MergeStrategy};
    match rule_record {
        Some(record) => BaseRule::from_entity(record)
            .is_some_and(|r| r.strategy_for(ANY_FILE) == MergeStrategy::KeepBoth),
        None => folder_record
            .and_then(legacy_merge)
            .is_none_or(|r| r.strategy == DEFAULT_STRATEGY),
    }
}

/// The path a `keep-both` copy was made beside, when `rel` is one. The engine
/// names it `{stem}.keep-both-{8 hex}{ext}`, keeping the last segment's
/// extension (KEPT §3d.3, H-8 item 4: `notes.txt` → `notes.keep-both-{8 hex}.txt`;
/// the 8 hex are the first of the other entity's hash), and
/// [`entity_revision::merge::keep_both_name`] is the one producer: a candidate
/// is answered only if that names `rel` back. ⚠ **A copy made before item 4,
/// `{path}.keep-both-{8 hex}`, still reads as one** — folders hold them. A
/// file the person happened to name either way reads as a copy too; the
/// surface only labels it.
pub fn keep_both_original(rel: &str) -> Option<String> {
    const TAG: &str = ".keep-both-";
    let segment = rel.rfind('/').map_or(0, |i| i + 1);
    let at = segment + rel[segment..].rfind(TAG)?;
    let hex_end = at + TAG.len() + 8;
    let hex = rel.get(at + TAG.len()..hex_end)?;
    if at == segment || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let ext = &rel[hex_end..];
    let original = format!("{}{ext}", &rel[..at]);
    (ext.is_empty() || entity_revision::merge::keep_both_name(&original, hex) == rel)
        .then_some(original)
}

/// ⭐ **Give a folder from before R3 its rule record** (`B-362` R3), **and one
/// from before FILES Amendment 17 its order** (A14-7: rewriting is the host's).
/// - **A record of this convention's own shape with no order** is written again
///   with it, the same rule ([`MergeRule::to_record`]). Every member does the
///   same and writes the same bytes, so the rewrite never collides; the order
///   decides a merge once a merge base holds it (A16-1).
/// - **Anything else bound at [`MERGE_RULE`]** is left alone: a record somebody
///   wrote by hand, another host's, or (from before the name was reserved) a
///   file.
/// - **Nothing there:** the rule the folder record carried, else the default,
///   so the folder's next merge base holds the rule its devices agreed on
///   before.
///
/// Answers whether it wrote.
///
/// ⚠ **Run it after a pull, never before** ([`crate::folder_sync`]): a join's
/// first pull takes the other side's record, and one written here first would
/// meet theirs with no merge base to decide between them.
pub async fn ensure_rule_record(
    dispatch: &DispatchHandle,
    folder_id: &str,
) -> Result<bool, String> {
    if !valid_folder_id(folder_id) {
        return Err(format!("not a folder id: {folder_id:?}"));
    }
    let me = dispatch.local_peer_id();
    let path = merge_rule_path(&me, folder_id);
    if let Some(bound) = read_own_entity(dispatch, &path).await? {
        let Some(rule) = MergeRule::of_own_record(&bound) else {
            return Ok(false);
        };
        let ordered = rule.to_record()?;
        if ordered.content_hash == bound.content_hash {
            return Ok(false);
        }
        dispatch
            .put(path, ordered)
            .await
            .map_err(|e| e.to_string())?;
        return Ok(true);
    }
    let rule = read_own_entity(dispatch, &folder_record_path(&me, folder_id))
        .await?
        .as_ref()
        .and_then(legacy_merge)
        .unwrap_or_else(MergeRule::keep_both);
    dispatch
        .put(path, rule.to_record()?)
        .await
        .map_err(|e| e.to_string())?;
    Ok(true)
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
    // ⭐ The folder carries its rule from its first versions (`B-362` R3), so
    // every merge base another device ever computes for it holds one.
    dispatch
        .put(
            merge_rule_path(&peer_id, &id),
            MergeRule::keep_both().to_record()?,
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
    Refused(Refusal),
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

/// Why a pull did not run: the sentence, and the FACTS it was made from.
///
/// ⛔ **A surface decides by the codes, never by `why`** (H-14, arch's `B-519`
/// ruling): `why` is shown to a person and may be reworded by whoever wrote it.
/// [`crate::folder_sync::Failure::of`] is the one reader that classifies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Refusal {
    /// For a person and a log (`F3`).
    pub why: String,
    /// `revision:pull`'s own answer. `None`: it never answered — refused here
    /// before it was asked, or the dispatch itself failed.
    pub status: Option<u32>,
    /// Its `code` (H-14: `service_unavailable`, a transport code,
    /// `remote_refused`, `protocol_error`, `incomplete_walk`, …).
    pub code: Option<String>,
    /// For `502 remote_refused` only: what the REMOTE answered (H-14 row 3).
    pub remote_status: Option<u32>,
    pub remote_code: Option<String>,
}

impl Refusal {
    /// A refusal this side made before anything was asked: no codes.
    pub fn here(why: impl Into<String>) -> Self {
        Refusal {
            why: why.into(),
            ..Refusal::default()
        }
    }

    /// `revision:pull`'s error answer, read off its `system/protocol/error`.
    fn of_answer(status: u32, error: &Entity) -> Self {
        let mut r = Refusal {
            status: Some(status),
            ..Refusal::default()
        };
        let mut message = None;
        if let Some((code, msg)) = entity_handler::decode_error_entity(error) {
            (r.code, message) = (code.filter(|c| !c.is_empty()), msg);
            if let Ok(Value::Map(map)) = ciborium::from_reader::<Value, _>(error.data.as_slice()) {
                for (k, v) in map {
                    match (k.as_text(), v) {
                        (Some("remote_code"), Value::Text(s)) => r.remote_code = Some(s),
                        (Some("remote_status"), Value::Integer(n)) => {
                            r.remote_status = u32::try_from(n).ok()
                        }
                        _ => {}
                    }
                }
            }
        }
        r.why = match (&r.code, message) {
            (Some(code), Some(message)) => format!("status {status} {code}: {message}"),
            (Some(code), None) => format!("status {status} {code}"),
            (None, Some(message)) => format!("status {status}: {message}"),
            (None, None) => format!("the other device refused it (status {status})"),
        };
        r
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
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
/// function could make itself. **It is not.** `handle_pull` reads every `fetch`
/// page, stages what arrives (nothing is stored until the transfer is whole,
/// §15.1), closes each trie with `collect_missing_pull_hashes` and
/// `fetch-entities`, deepens once at a shallow boundary (R-3), and only then
/// merges. That is L0 store access plus the pull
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
) -> PullOutcome {
    if remote_peer_id.trim().is_empty() {
        return PullOutcome::Refused(Refusal::here("no device to pull from"));
    }
    if !valid_folder_id(remote_folder_id) {
        return PullOutcome::Refused(Refusal::here(format!(
            "not a folder id: {remote_folder_id:?}"
        )));
    }
    if !valid_folder_id(local_folder_id) {
        return PullOutcome::Refused(Refusal::here(format!(
            "not a folder id: {local_folder_id:?}"
        )));
    }
    let peer_id = dispatch.local_peer_id();
    if remote_peer_id == peer_id {
        return PullOutcome::Refused(Refusal::here("a device cannot pull from itself"));
    }
    // ⭐ **No depth and no `since`** (`B-362` R4; arch's `B-519` ruling): `pull`
    // starts from its own pointer for this remote (H-15), reads every page
    // (H-12), and deepens once at a shallow boundary (R-3). Our `since` = own
    // head and a 1000-version depth were the workaround for a 50-version
    // default that left the common ancestor out of reach (found 2026-11-13,
    // 1000-file gate: every changed file came back a conflict).
    // ⭐ No rule on the call (`B-362` R3): a per-call rule outranks the merge
    // base's rule record, so passing one would leave the folder's own rule
    // unread. The record at [`MERGE_RULE`] decides, the same at every device.
    let params = entity_sdk::revision::build_pull_params(
        folder_prefix(&peer_id, local_folder_id),
        remote_peer_id.to_string(),
        Some(folder_prefix(remote_peer_id, remote_folder_id)),
        None,
        None,
    );
    // ⭐ No suspension (`B-362` R5): since R5a the engine versions no write under
    // a prefix it is applying and moves head once (KEPT H-11). A folder an older
    // suspension left unversioned is turned back on first.
    PullVersioning::resume_if_left_off(dispatch, local_folder_id).await;
    let mut attempt = 1;
    loop {
        let outcome = pull_once(dispatch, params.clone()).await;
        // ⭐ **`stale_local_head_retry` is a retry, not an answer** (R5a, KEPT §3f.3):
        // this folder's head moved while the pull applied (a write landed and was
        // versioned), so head was not moved and nothing the pull received is lost.
        // Pulling again merges it. A head that keeps moving through every attempt is
        // a failure with the engine's own code, and the next pass tries again.
        match outcome {
            PullOutcome::Merged { ref status, .. } if status == STALE_LOCAL_HEAD_RETRY => {
                if attempt >= PULL_ATTEMPTS {
                    return PullOutcome::Refused(Refusal {
                        why: format!(
                            "this folder kept changing while it was being brought up to date ({attempt} tries)"
                        ),
                        status: Some(200),
                        code: Some(STALE_LOCAL_HEAD_RETRY.to_string()),
                        ..Refusal::default()
                    });
                }
                attempt += 1;
            }
            other => return other,
        }
    }
}

/// `merge-result.status` when this peer's head moved under the apply (R5a).
pub const STALE_LOCAL_HEAD_RETRY: &str = "stale_local_head_retry";

/// How many times one [`pull_folder`] pulls while its own head keeps moving.
pub const PULL_ATTEMPTS: u32 = 3;

/// One `revision:pull`, its answer read as a [`PullOutcome`] (the status, then the codes).
async fn pull_once(dispatch: &DispatchHandle, params: Entity) -> PullOutcome {
    let dispatched = dispatch
        .execute(
            "system/revision".into(),
            "pull".into(),
            params,
            Default::default(),
        )
        .await;
    let result = match dispatched {
        // ⚠ **The status is checked, not just the `Ok`** — a dispatch that
        // reaches the handler and is refused comes back `Ok` with a 4xx, and
        // treating that as success is `K-19`'s shape and increment 0's lesson
        // (*a status proves acceptance, never effect*).
        Ok(result) if result.status < 400 => result,
        // ⚠ **The handler's codes are carried, not just its status** (`F3`,
        // H-14): `502` alone is *the remote refused*, *it answered nonsense* and
        // *it did not serve what its history named*, three things to tell a
        // person. [`Refusal`] keeps the code, and the remote's for
        // `remote_refused`; `Failure::of` decides by those, never the text.
        // ⚠ A handler is not obliged to attach an error entity, so the
        // code-less sentence stays a real fallback.
        Ok(result) => {
            return PullOutcome::Refused(Refusal::of_answer(result.status, &result.result))
        }
        Err(e) => return PullOutcome::Refused(Refusal::here(e.to_string())),
    };
    let merge = match entity_sdk::revision::decode_merge_result(&result.result) {
        Ok(merge) => merge,
        Err(e) => {
            return PullOutcome::Refused(Refusal::here(format!(
                "the pull ran and its result did not decode: {e}"
            )))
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

/// ⭐ **Many writes into a folder with its auto-version SUSPENDED, then one
/// commit** — `K-35`, the operator's ruling 2026-11-13: *a delay is acceptable, a
/// freeze is not.* Under `auto_version` every write mints an intermediate whose
/// §6.1 carry-forward compares the partial tree with the last version: Θ(N) per
/// write (a 1000-file pull froze a Direct tab ~20 s), **and each intermediate
/// binds the not-yet-written paths to the deletion marker** (measured:
/// `folder_sync::two_peer_tests::pull_intermediates_assert_deletions_probe`).
/// The spec names this workaround (§4.4.4, *"disable auto-version for the prefix
/// during the merge (and re-enable after)"*), a composition of `revision:config`
/// and `revision:commit`.
///
/// ⛔ **A pull no longer uses it** (`B-362` R5, core-rust's R5a: KEPT H-11, *one
/// act is one version*): the engine suppresses auto-version over the prefixes it
/// applies and moves head once, last. What still writes many files at once (a
/// host's upload) does.
///
/// ⚠ **Only a folder with a revision config is touched**, and the config is
/// rewritten with every other field as read. A tab that dies between the two
/// halves leaves the folder unversioned until [`Self::resume_if_left_off`], which
/// every pull runs first.
pub struct PullVersioning {
    folder_id: String,
    config: entity_revision::engine::RevisionConfig,
}

impl PullVersioning {
    /// ⭐ **Turn a folder's versioning back on if a suspension was abandoned** (`B-362` R5). Since
    /// R5a a pull no longer suspends anything ([`pull_folder`]), so the pull that used to resume a
    /// folder left off by a dropped tab no longer runs [`Self::resume`]; this does, before each
    /// pull. Nothing in the product switches a folder's versioning off, so *off* is always a
    /// suspension that did not finish. A folder already on is not written.
    pub async fn resume_if_left_off(dispatch: &DispatchHandle, folder_id: &str) {
        if let Some(this) = Self::read(dispatch, folder_id).await {
            if !this.config.auto_version {
                tracing::info!(
                    folder_id,
                    "folder-sync: versioning was left off by an abandoned suspension; resuming it"
                );
                this.resume(dispatch).await;
            }
        }
    }

    async fn read(dispatch: &DispatchHandle, folder_id: &str) -> Option<Self> {
        let me = dispatch.local_peer_id();
        let ph = entity_revision::prefix_hash(&folder_prefix(&me, folder_id));
        let entity = read_own_entity(dispatch, &format!("/{me}/system/revision/{ph}/config"))
            .await
            .ok()
            .flatten()?;
        let config = entity_revision::engine::decode_revision_config(&entity.data)?;
        Some(PullVersioning {
            folder_id: folder_id.to_string(),
            config,
        })
    }

    pub async fn suspend(dispatch: &DispatchHandle, folder_id: &str) -> Option<Self> {
        // ⚠ **Not gated on `auto_version` being on.** A suspension abandoned between
        // the two halves (a dropped tab) leaves it OFF, and a gate here would read
        // that as the person's choice and never resume it. Nothing in the product
        // switches a folder's versioning off, so a folder with a config is a
        // versioned folder: every suspension ends with it on.
        let this = Self::read(dispatch, folder_id).await?;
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
                // The kernel reads no `oscillation_depth` (REVISION R18-6).
                oscillation_depth: None,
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
        let holder = file_offer::Holder::file(peer, &path, record.content);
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

/// What [`rechunk_pre_v3_9`] did across this peer's folders.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Rechunked {
    /// Files re-pointed at the blob their bytes make today.
    pub converted: usize,
    /// `folder_id/rel` of each pre-v3.9 file whose bytes could not be read here:
    /// left as they are, for the reader (`crate::blob`) to answer while it lasts.
    pub unreadable: Vec<String>,
}

/// ⭐⭐ **`B-373` half 2: every file in this peer's own folders whose blob was
/// stored before CONTENT v3.9 is placed again**, so its record names the blob
/// [`file_offer::ingest_stream`] makes of the same bytes today.
///
/// - **Only the current files of our own folders** (the operator, 12-13: the
///   basic case). A past version, a post, a site or another peer's copy keeps
///   its old blob, read by `crate::blob` until the reader is removed.
/// - **Through [`place_bytes`], so it is an ordinary edit:** the bytes are
///   delivered into the folder before the record, the flag and the declaration
///   carry over, and a synced folder sends it as any edit. Two members that
///   convert the same file make the same blob, so they bind the same entry.
/// - **Idempotent.** A v3.9 file is read as far as its blob entity and left; a
///   second run converts nothing.
/// - `Err` when a listing or a write did not complete: run it again. A file
///   whose bytes are not here is reported in [`Rechunked::unreadable`], never
///   an error, so one missing chunk cannot hold every other file back.
pub async fn rechunk_pre_v3_9(dispatch: &DispatchHandle) -> Result<Rechunked, String> {
    let me = dispatch.local_peer_id();
    let mut out = Rechunked::default();
    let folders = list_children(dispatch, None, &domain_prefix(&me))
        .await
        .map_err(|e| format!("the folders could not be listed: {e}"))?;
    for folder in folders.iter().filter(|c| valid_folder_id(&c.name)) {
        let folder_id = folder.name.as_str();
        let listing = read_own_folder(dispatch, folder_id)
            .await
            .map_err(|e| format!("folder {folder_id} could not be listed: {e}"))?;
        if listing.truncated {
            tracing::warn!(
                folder_id,
                "rechunk: the folder is larger than one walk; the rest waits for the next run"
            );
        }
        for file in listing.files {
            if !is_pre_v3_9(dispatch, folder_id, &file.record.content).await {
                continue;
            }
            let bytes = match read_bytes(dispatch, folder_id, &file.record).await {
                Ok(bytes) => bytes,
                Err(why) => {
                    tracing::warn!(folder_id, rel = %file.rel, %why, "rechunk: a pre-v3.9 file is not readable here");
                    out.unreadable.push(format!("{folder_id}/{}", file.rel));
                    continue;
                }
            };
            place_bytes(
                dispatch,
                folder_id,
                &file.rel,
                &bytes,
                file.record.media_type.clone(),
                file.record.modified_at,
                Some(&file.record),
            )
            .await
            .map_err(|e| format!("{folder_id}/{} could not be placed again: {e}", file.rel))?;
            out.converted += 1;
        }
    }
    Ok(out)
}

/// Whether `blob`, as our own reads of `folder_id` find it, is pre-v3.9. Not
/// held in either namespace, or not decodable, is `false`: nothing to convert.
async fn is_pre_v3_9(dispatch: &DispatchHandle, folder_id: &str, blob: &Hash) -> bool {
    for namespace in own_namespaces(folder_id) {
        if let Ok(Some(legacy)) = file_offer::own_blob_is_pre_v3_9(dispatch, &namespace, blob).await
        {
            return legacy;
        }
    }
    false
}

#[cfg(test)]
mod keep_both_name_tests {
    use super::keep_both_original;
    use entity_revision::merge::keep_both_name;

    /// ⭐ H-8 item 4 (core-rust `-11-c`, `CR-11c-1`): **every name the engine
    /// makes reads back as its original**, and a copy from before item 4 still
    /// does. Falsify: return to `rsplit_once(".keep-both-")` (red on every row
    /// with an extension).
    #[test]
    fn a_kept_copy_reads_back_as_its_original_in_either_form() {
        for path in [
            "notes.txt",
            "a.tar.gz",
            "Makefile",
            ".profile",
            "d.x/Makefile",
            "trip/report.final.docx",
            ".folder",
            ".merge-rule",
            "trailing.",
        ] {
            let copy = keep_both_name(path, "0a1b2c3d");
            assert_eq!(keep_both_original(&copy).as_deref(), Some(path), "{copy}");
        }
        assert_eq!(
            keep_both_original("notes.txt.keep-both-0a1b2c3d").as_deref(),
            Some("notes.txt"),
            "a copy made before item 4"
        );
        assert_eq!(
            keep_both_original("trip/a.keep-both-ABCDEF01.md").as_deref(),
            Some("trip/a.md")
        );
        for not in [
            "notes.md",
            "x.keep-both-123",
            "x.keep-both-0a1b2c3g",
            ".keep-both-0a1b2c3d",
            "trip/.keep-both-0a1b2c3d",
            // Names the engine never makes from any original.
            "notes.keep-both-0a1b2c3d.tar.gz",
            "notes.keep-both-0a1b2c3d-x",
            "a.keep-both-0a1b2c3d/b.txt",
        ] {
            assert_eq!(keep_both_original(not), None, "{not}");
        }
    }
}
