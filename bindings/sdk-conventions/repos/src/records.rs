//! **A repository's records** (`APP-CONVENTION-REPOS` §2, §3, §5.1, §13a.1) and the keys they live
//! at. Every key here is **peer-relative**: the publisher (or, for a commit or a listing, the peer that
//! wrote it) is the first segment of the absolute path, and is never a field (§2).
//!
//! What a version *is* — `{root, parents}` — is `EXTENSION-REVISION`'s, and nothing here adds to it
//! (§1.1). These are the records beside it.

use entity_ecf::{bytes as ecf_bytes, text, to_ecf, uinteger, Value};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_sdk_records::entity_ref::EntityRef;

/// §3.1 — what a versioned prefix is, `app/repos/{repo_id}/repo`.
pub const REPO_TYPE: &str = "app/repos/repo";
/// §3.3 — who made a version and what they said about it, `app/repos/commits/{version_hex}`.
pub const COMMIT_TYPE: &str = "app/repos/commit";
/// §3.4 — a publisher's list of its repositories, `app/repos/catalog`.
pub const CATALOG_TYPE: &str = "app/repos/catalog";
/// §5.1 — the log's head, `app/repos/{repo_id}/log`.
pub const LOG_HEAD_TYPE: &str = "app/repos/log-head";
/// §5.1 — one key-addressed log page, `app/repos/{repo_id}/log/{page}`.
pub const LOG_PAGE_TYPE: &str = "app/repos/log-page";
/// §13a.1 — from a version to its bundle name and its root listing, `app/repos/listings/{version_hex}`.
pub const LISTING_TYPE: &str = "app/repos/listing";

/// The namespace this convention owns (§2). Spelled with the leading slash so it reads as a path,
/// not a type tag — the feed's `INDEX_HEAD_REL` explains why the analyzer needs that.
const REPOS_REL: &str = "/app/repos";

pub fn repos_key() -> &'static str {
    REPOS_REL.trim_start_matches('/')
}

/// `app/repos/catalog` — the one mutable pointer (§2).
pub fn catalog_key() -> String {
    format!("{}/catalog", repos_key())
}

/// `app/repos/{repo_id}/repo`. The repository's identity is this path under its publisher (§2).
pub fn repo_key(id: &RepoId) -> String {
    format!("{}/{}/repo", repos_key(), id.as_str())
}

/// `app/repos/commits/{version_hex}` — **keyed by the version alone** (§3.3), so any reader holding a
/// version and an author constructs it, in the upstream and in every fork that mounts the version.
pub fn commit_key(version: &Hash) -> String {
    format!("{}/commits/{}", repos_key(), version.to_hex())
}

/// `app/repos/listings/{version_hex}` (§13a.1), keyed as a commit record is.
pub fn listing_key(version: &Hash) -> String {
    format!("{}/listings/{}", repos_key(), version.to_hex())
}

/// `app/repos/{repo_id}/log` (§5.1).
pub fn log_head_key(id: &RepoId) -> String {
    format!("{}/{}/log", repos_key(), id.as_str())
}

/// `app/repos/{repo_id}/log/{page}` — **the key is the page number** (§5.1: pages are addressed by
/// key, never chained by hash).
pub fn log_page_key(id: &RepoId, page: u64) -> String {
    format!("{}/{page}", log_head_key(id))
}

/// A detached signature's peer-relative key, `system/signature/{hex}` — the kernel's invariant
/// pointer (`SYSTEM-DATA-EXCHANGE` §2.2), derived from its own builder.
pub fn signature_key(signer: &str, target: &Hash) -> String {
    let path = entity_hash::invariant_signature_path(signer, target);
    path.trim_start_matches('/')
        .strip_prefix(signer)
        .unwrap_or(&path)
        .trim_start_matches('/')
        .to_string()
}

// ---------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------

/// Why a repository record was refused. Each names whose defect it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepoError {
    /// Not the type asked for.
    NotARepoEntity {
        want: &'static str,
        entity_type: String,
    },
    /// Unreadable body, or a required field missing or ill-typed.
    Malformed(&'static str),
    /// §2: `repo_id` matches `[a-z0-9]+(-[a-z0-9]+)*`.
    BadRepoId(String),
    /// §3.1: `branch-name` matches `[a-z0-9]+([._-][a-z0-9]+)*`.
    BadBranchName(String),
    /// REPOS Am. 5 (§13b): `commits`, `listings` and `catalog` are the names §2 binds beside the
    /// repositories, never a `repo_id`. A writer refuses one, and a reader that meets one reads it as no
    /// repository.
    ReservedRepoId(String),
    /// §3.1.1, Q1: the prefix is declared, never `""`.
    EmptyPrefix,
    /// ⛔ §2.1 (C2): a record bound inside the prefix the repository versions breaks convergence, so a
    /// prefix that holds `app/repos/` (or lies inside it) is refused.
    PrefixHoldsTheRecords(String),
    /// §3.3.1 (C6): `author` must equal the signer. On the writer: the author is not this peer.
    AuthorIsNotTheSigner { author: String, signer: String },
    /// §3.3.1 (C6), on the reader: the record's detached signature is by another identity than its
    /// `author`. A different claim, so the record is refused rather than shown unattributed.
    SignedBySomeoneElse { author: String },
    /// §2: a record found under one peer that names another as its author.
    AuthorIsNotTheNamespace { author: String, namespace: String },
    /// §3.3, §13a.1: the record at `…/{version_hex}` describes another version (both as hex).
    VersionIsNotTheKey { key: String, version: String },
    /// §5.1: `page` MUST equal its key.
    PageIsNotTheKey { key: u64, page: u64 },
    /// §3.1: `upstream` is a `pinned-ref`.
    UpstreamNotPinned,
    /// Our own encoder failed.
    Encoding(String),
}

impl std::fmt::Display for RepoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RepoError::NotARepoEntity { want, entity_type } => {
                write!(f, "expected {want}, found {entity_type}")
            }
            RepoError::Malformed(what) => write!(f, "malformed: {what}"),
            RepoError::BadRepoId(id) => write!(
                f,
                "{id:?} is not a repository id (a-z, 0-9 and single hyphens)"
            ),
            RepoError::BadBranchName(b) => write!(
                f,
                "{b:?} is not a branch name (a-z, 0-9, and . _ - between them)"
            ),
            RepoError::ReservedRepoId(id) => write!(
                f,
                "{id:?} is a name this convention uses beside repositories"
            ),
            RepoError::EmptyPrefix => {
                write!(f, "a repository versions a prefix, and none was given")
            }
            RepoError::PrefixHoldsTheRecords(p) => {
                write!(f, "the prefix {p:?} would hold the repository's own records, which breaks convergence")
            }
            RepoError::AuthorIsNotTheSigner { author, signer } => {
                write!(
                    f,
                    "the record names {author} as its author and {signer} would sign it"
                )
            }
            RepoError::SignedBySomeoneElse { author } => {
                write!(
                    f,
                    "the record names {author} as its author and is signed by someone else"
                )
            }
            RepoError::AuthorIsNotTheNamespace { author, namespace } => {
                write!(f, "a record under {namespace} names {author} as its author")
            }
            RepoError::VersionIsNotTheKey { key, version } => {
                write!(f, "the record at {key} describes {version}")
            }
            RepoError::PageIsNotTheKey { key, page } => {
                write!(f, "log page {key} says it is page {page}")
            }
            RepoError::UpstreamNotPinned => write!(f, "upstream must be a pinned reference"),
            RepoError::Encoding(e) => write!(f, "could not encode: {e}"),
        }
    }
}

// ---------------------------------------------------------------------------
// The two names
// ---------------------------------------------------------------------------

/// A `repo-id` (§2): `[a-z0-9]+(-[a-z0-9]+)*`, unique within the publisher.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RepoId(String);

impl RepoId {
    /// An id §2's pattern admits that Am. 5 does not reserve. One rule for reading and writing: a
    /// reserved id is no repository either way ([`RepoError::ReservedRepoId`]).
    pub fn parse(s: &str) -> Result<Self, RepoError> {
        if !words(s, |c| c == '-') {
            return Err(RepoError::BadRepoId(s.to_string()));
        }
        if matches!(s, "commits" | "listings" | "catalog") {
            return Err(RepoError::ReservedRepoId(s.to_string()));
        }
        Ok(RepoId(s.to_string()))
    }

    /// [`Self::parse`], spelled for a writer.
    pub fn new(s: &str) -> Result<Self, RepoError> {
        Self::parse(s)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A `branch-name` (§3.1): `[a-z0-9]+([._-][a-z0-9]+)*`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BranchName(String);

impl BranchName {
    pub fn parse(s: &str) -> Result<Self, RepoError> {
        if words(s, |c| matches!(c, '.' | '_' | '-')) {
            Ok(BranchName(s.to_string()))
        } else {
            Err(RepoError::BadBranchName(s.to_string()))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `[a-z0-9]+(SEP[a-z0-9]+)*`: runs of lowercase letters and digits, joined by single separators.
fn words(s: &str, sep: impl Fn(char) -> bool) -> bool {
    let mut run = 0usize;
    for c in s.chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            run += 1;
        } else if sep(c) && run > 0 {
            run = 0;
        } else {
            return false;
        }
    }
    run > 0
}

// ---------------------------------------------------------------------------
// §3.1 — the repository record
// ---------------------------------------------------------------------------

/// `app/repos/repo` (§3.1).
#[derive(Debug, Clone, PartialEq)]
pub struct Repo {
    pub id: RepoId,
    pub name: String,
    pub description: Option<String>,
    /// The versioned tree prefix, e.g. `wt/` (§3.1.1). **A consumer reads it and never assumes one.**
    pub prefix: String,
    pub default_branch: BranchName,
    /// A path inside `prefix`, relative to it.
    pub readme: Option<String>,
    /// An SPDX identifier, or a path inside `prefix`.
    pub license: Option<String>,
    /// §4.3 — set when this repository is a fork. Nothing depends on it.
    pub upstream: Option<EntityRef>,
}

impl Repo {
    /// A record this peer may write: the id mintable, the prefix declared and beside the records.
    pub fn check_writable(&self) -> Result<(), RepoError> {
        RepoId::new(self.id.as_str())?;
        check_prefix(&self.prefix)
    }

    pub fn data_value(&self) -> Value {
        let mut m = vec![
            (text("id"), text(self.id.as_str())),
            (text("name"), text(&self.name)),
            (text("prefix"), text(&self.prefix)),
            (text("default_branch"), text(self.default_branch.as_str())),
        ];
        for (k, v) in [
            ("description", &self.description),
            ("readme", &self.readme),
            ("license", &self.license),
        ] {
            if let Some(v) = v {
                m.push((text(k), text(v)));
            }
        }
        if let Some(up) = &self.upstream {
            m.push((text("upstream"), up.to_value()));
        }
        Value::Map(m)
    }

    pub fn to_entity(&self) -> Result<Entity, RepoError> {
        if self.upstream.as_ref().is_some_and(|u| !u.is_pinned()) {
            return Err(RepoError::UpstreamNotPinned);
        }
        entity(REPO_TYPE, &self.data_value())
    }

    pub fn from_entity(e: &Entity) -> Result<Self, RepoError> {
        let m = body_map(e, REPO_TYPE)?;
        let upstream = match field(&m, "upstream") {
            None => None,
            Some(v) => {
                let r = EntityRef::from_value(v).map_err(|_| RepoError::Malformed("upstream"))?;
                if !r.is_pinned() {
                    return Err(RepoError::UpstreamNotPinned);
                }
                Some(r)
            }
        };
        Ok(Repo {
            id: RepoId::parse(&required_text(&m, "id")?)?,
            name: required_text(&m, "name")?,
            description: optional_text(&m, "description")?,
            prefix: required_text(&m, "prefix")?,
            default_branch: BranchName::parse(&required_text(&m, "default_branch")?)?,
            readme: optional_text(&m, "readme")?,
            license: optional_text(&m, "license")?,
            upstream,
        })
    }
}

/// §3.1.1 and §2.1: a prefix is declared (Q1: never `""`) and lies beside this convention's records,
/// neither holding them nor inside them.
pub fn check_prefix(prefix: &str) -> Result<(), RepoError> {
    let p = prefix.trim_start_matches('/');
    if p.is_empty() {
        return Err(RepoError::EmptyPrefix);
    }
    let records = format!("{}/", repos_key());
    let dir = if p.ends_with('/') {
        p.to_string()
    } else {
        format!("{p}/")
    };
    if records.starts_with(&dir) || dir.starts_with(&records) {
        return Err(RepoError::PrefixHoldsTheRecords(prefix.to_string()));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// §3.3 — the commit record
// ---------------------------------------------------------------------------

/// `app/repos/commit` (§3.3) — **a leaf annotation on a version, never a link in a chain** (§3.3.3):
/// it names one version and nothing else, so it cannot become a second history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    /// The `system/revision/entry` this annotates. Hold-and-fetch: used verbatim (§2.2).
    pub version: Hash,
    /// MUST equal the signer (§3.3.1). Attribution is the signature, never this field.
    pub author: String,
    pub message: Option<String>,
    /// The author's clock. **Orders nothing** (§3.3.2): the DAG orders commits.
    pub authored_at: Option<u64>,
}

impl Commit {
    pub fn data_value(&self) -> Value {
        let mut m = vec![
            (text("version"), ecf_bytes(self.version.to_bytes())),
            (text("author"), text(&self.author)),
        ];
        if let Some(msg) = &self.message {
            m.push((text("message"), text(msg)));
        }
        if let Some(at) = self.authored_at {
            m.push((text("authored_at"), uinteger(at)));
        }
        Value::Map(m)
    }

    pub fn to_entity(&self) -> Result<Entity, RepoError> {
        entity(COMMIT_TYPE, &self.data_value())
    }

    /// Decode a commit record found under `namespace` at `commit_key(key_version)`. Refuses one that
    /// names another author (§2, the namespace is the author) or another version (§3.3: the key is
    /// derived from what it describes).
    pub fn from_entity(e: &Entity, namespace: &str, key_version: &Hash) -> Result<Self, RepoError> {
        let m = body_map(e, COMMIT_TYPE)?;
        let c = Commit {
            version: required_hash(&m, "version")?,
            author: required_text(&m, "author")?,
            message: optional_text(&m, "message")?,
            authored_at: optional_uint(&m, "authored_at")?,
        };
        if c.author != namespace {
            return Err(RepoError::AuthorIsNotTheNamespace {
                author: c.author,
                namespace: namespace.to_string(),
            });
        }
        if c.version != *key_version {
            return Err(RepoError::VersionIsNotTheKey {
                key: key_version.to_hex(),
                version: c.version.to_hex(),
            });
        }
        Ok(c)
    }
}

// ---------------------------------------------------------------------------
// §3.4 — the catalog
// ---------------------------------------------------------------------------

/// `app/repos/catalog` (§3.4). Author-bounded, so a flat list is correct.
#[derive(Debug, Clone, PartialEq)]
pub struct Catalog {
    /// Where the blobs these repositories name are bound.
    pub content_namespace: String,
    pub entries: Vec<CatalogEntry>,
}

/// One row of a catalog. `repo` is authoritative; `name` and `description` are display copies.
#[derive(Debug, Clone, PartialEq)]
pub struct CatalogEntry {
    pub id: RepoId,
    /// The current `app/repos/repo` record's hash.
    pub repo: Hash,
    pub name: Option<String>,
    pub description: Option<String>,
}

/// What a reader makes of one catalog row.
#[derive(Debug, Clone, PartialEq)]
pub enum CatalogRow {
    Entry(CatalogEntry),
    /// §3.4: an `id` listed twice is a publisher error **for that id only** — shown as broken, never
    /// as either entry, and every other row is read.
    Duplicated {
        id: String,
    },
    /// A row that does not decode costs that row, for the same reason.
    Unreadable {
        index: usize,
        why: RepoError,
    },
}

impl Catalog {
    /// Set `entry` in the catalog, replacing a row with its id. What a writer does on create and on
    /// every change to a repository record (`repo` names the record's new hash).
    pub fn with_entry(mut self, entry: CatalogEntry) -> Self {
        self.entries.retain(|e| e.id != entry.id);
        self.entries.push(entry);
        self
    }

    pub fn data_value(&self) -> Value {
        let rows = self
            .entries
            .iter()
            .map(|e| {
                let mut m = vec![
                    (text("id"), text(e.id.as_str())),
                    (text("repo"), ecf_bytes(e.repo.to_bytes())),
                ];
                if let Some(n) = &e.name {
                    m.push((text("name"), text(n)));
                }
                if let Some(d) = &e.description {
                    m.push((text("description"), text(d)));
                }
                Value::Map(m)
            })
            .collect();
        Value::Map(vec![
            (text("content_namespace"), text(&self.content_namespace)),
            (text("entries"), Value::Array(rows)),
        ])
    }

    /// §3.4's MUST NOT, on the writer: one id, one row.
    pub fn to_entity(&self) -> Result<Entity, RepoError> {
        let mut seen = std::collections::BTreeSet::new();
        for e in &self.entries {
            if !seen.insert(e.id.as_str()) {
                return Err(RepoError::Malformed("a catalog lists one id twice"));
            }
        }
        entity(CATALOG_TYPE, &self.data_value())
    }

    /// The catalog's rows as a reader shows them: every good row, each duplicated id once as broken,
    /// each undecodable row as itself, and none for a reserved id (Am. 5). Only a catalog whose own body does not decode is refused.
    pub fn read(e: &Entity) -> Result<(String, Vec<CatalogRow>), RepoError> {
        let m = body_map(e, CATALOG_TYPE)?;
        let ns = required_text(&m, "content_namespace")?;
        let Some(Value::Array(raw)) = field(&m, "entries") else {
            return Err(RepoError::Malformed("entries"));
        };
        let decoded: Vec<Result<CatalogEntry, RepoError>> = raw.iter().map(catalog_entry).collect();
        let mut count = std::collections::BTreeMap::<&str, usize>::new();
        for e in decoded.iter().flatten() {
            *count.entry(e.id.as_str()).or_default() += 1;
        }
        let mut rows = Vec::new();
        let mut said = std::collections::BTreeSet::new();
        for (index, r) in decoded.iter().enumerate() {
            match r {
                // Am. 5: a row naming a reserved id is no repository, not a broken one.
                Err(RepoError::ReservedRepoId(_)) => {}
                Ok(e) if count[e.id.as_str()] > 1 => {
                    if said.insert(e.id.as_str()) {
                        rows.push(CatalogRow::Duplicated {
                            id: e.id.as_str().to_string(),
                        });
                    }
                }
                Ok(e) => rows.push(CatalogRow::Entry(e.clone())),
                Err(why) => rows.push(CatalogRow::Unreadable {
                    index,
                    why: why.clone(),
                }),
            }
        }
        Ok((ns, rows))
    }
}

fn catalog_entry(v: &Value) -> Result<CatalogEntry, RepoError> {
    let m = v
        .as_map()
        .ok_or(RepoError::Malformed("catalog entry is not a map"))?;
    Ok(CatalogEntry {
        id: RepoId::parse(&required_text(m, "id")?)?,
        repo: required_hash(m, "repo")?,
        name: optional_text(m, "name")?,
        description: optional_text(m, "description")?,
    })
}

// ---------------------------------------------------------------------------
// §5.1 — the log
// ---------------------------------------------------------------------------

/// `app/repos/log-head` (§5.1). **Not the authority** (§5.2): a reader that cannot fetch it walks
/// `parents`, and never rejects a version for being unlisted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogHead {
    pub repo: RepoId,
    /// The highest page number in use.
    pub current: u64,
    /// The lowest page still published; absent means 0.
    pub oldest: u64,
    pub updated_at: u64,
}

impl LogHead {
    pub fn to_entity(&self) -> Result<Entity, RepoError> {
        let mut m = vec![
            (text("repo"), text(self.repo.as_str())),
            (text("current"), uinteger(self.current)),
        ];
        if self.oldest != 0 {
            m.push((text("oldest"), uinteger(self.oldest)));
        }
        m.push((text("updated_at"), uinteger(self.updated_at)));
        entity(LOG_HEAD_TYPE, &Value::Map(m))
    }

    pub fn from_entity(e: &Entity) -> Result<Self, RepoError> {
        let m = body_map(e, LOG_HEAD_TYPE)?;
        Ok(LogHead {
            repo: RepoId::parse(&required_text(&m, "repo")?)?,
            current: required_uint(&m, "current")?,
            oldest: optional_uint(&m, "oldest")?.unwrap_or(0),
            updated_at: required_uint(&m, "updated_at")?,
        })
    }
}

/// `app/repos/log-page` (§5.1): versions newest-first **as ordered by the publisher**; never sorted
/// here, and no page size is assumed when reading one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogPage {
    pub page: u64,
    pub versions: Vec<Hash>,
    pub updated_at: u64,
}

impl LogPage {
    pub fn to_entity(&self) -> Result<Entity, RepoError> {
        let versions = self
            .versions
            .iter()
            .map(|h| ecf_bytes(h.to_bytes()))
            .collect();
        entity(
            LOG_PAGE_TYPE,
            &Value::Map(vec![
                (text("page"), uinteger(self.page)),
                (text("versions"), Value::Array(versions)),
                (text("updated_at"), uinteger(self.updated_at)),
            ]),
        )
    }

    /// Decode the page bound at `log_page_key(_, key)`; one whose `page` is not its key is refused.
    pub fn from_entity(e: &Entity, key: u64) -> Result<Self, RepoError> {
        let m = body_map(e, LOG_PAGE_TYPE)?;
        let page = required_uint(&m, "page")?;
        if page != key {
            return Err(RepoError::PageIsNotTheKey { key, page });
        }
        let Some(Value::Array(raw)) = field(&m, "versions") else {
            return Err(RepoError::Malformed("versions"));
        };
        let versions = raw.iter().map(hash_value).collect::<Result<_, _>>()?;
        Ok(LogPage {
            page,
            versions,
            updated_at: required_uint(&m, "updated_at")?,
        })
    }
}

// ---------------------------------------------------------------------------
// §13a.1 — the listing record
// ---------------------------------------------------------------------------

/// `app/repos/listing` (§13a.1): a version's bundle name and the root of that bundle's listing. No
/// author field — the path names who computed it and its signature attributes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    pub version: Hash,
    /// The version's bundle name (`FILE-BUNDLE` §2.2, derivation 1) — what a build input carries (§7).
    pub bundle: Hash,
    /// The bundle's root listing (`FILE-BUNDLE` §2.4).
    pub listing: Hash,
}

impl Listing {
    pub fn to_entity(&self) -> Result<Entity, RepoError> {
        entity(
            LISTING_TYPE,
            &Value::Map(vec![
                (text("version"), ecf_bytes(self.version.to_bytes())),
                (text("bundle"), ecf_bytes(self.bundle.to_bytes())),
                (text("listing"), ecf_bytes(self.listing.to_bytes())),
            ]),
        )
    }

    pub fn from_entity(e: &Entity, key_version: &Hash) -> Result<Self, RepoError> {
        let m = body_map(e, LISTING_TYPE)?;
        let l = Listing {
            version: required_hash(&m, "version")?,
            bundle: required_hash(&m, "bundle")?,
            listing: required_hash(&m, "listing")?,
        };
        if l.version != *key_version {
            return Err(RepoError::VersionIsNotTheKey {
                key: key_version.to_hex(),
                version: l.version.to_hex(),
            });
        }
        Ok(l)
    }
}

// ---------------------------------------------------------------------------
// The body, read and written
// ---------------------------------------------------------------------------

fn entity(ty: &str, v: &Value) -> Result<Entity, RepoError> {
    Entity::new(ty, to_ecf(v)).map_err(|e| RepoError::Encoding(e.to_string()))
}

fn body_map(e: &Entity, want: &'static str) -> Result<Vec<(Value, Value)>, RepoError> {
    if e.entity_type != want {
        return Err(RepoError::NotARepoEntity {
            want,
            entity_type: e.entity_type.clone(),
        });
    }
    let v: Value = ciborium::from_reader(e.data.as_slice())
        .map_err(|_| RepoError::Malformed("body is not CBOR"))?;
    v.as_map()
        .cloned()
        .ok_or(RepoError::Malformed("body is not a map"))
}

fn field<'a>(m: &'a [(Value, Value)], name: &str) -> Option<&'a Value> {
    m.iter()
        .find(|(k, _)| k.as_text() == Some(name))
        .map(|(_, v)| v)
}

fn required_text(m: &[(Value, Value)], name: &'static str) -> Result<String, RepoError> {
    field(m, name)
        .and_then(Value::as_text)
        .map(str::to_string)
        .ok_or(RepoError::Malformed(name))
}

/// Absent is `None`; present and not text is the field's refusal, never `None`.
fn optional_text(m: &[(Value, Value)], name: &'static str) -> Result<Option<String>, RepoError> {
    match field(m, name) {
        None => Ok(None),
        Some(v) => v
            .as_text()
            .map(|s| Some(s.to_string()))
            .ok_or(RepoError::Malformed(name)),
    }
}

fn required_uint(m: &[(Value, Value)], name: &'static str) -> Result<u64, RepoError> {
    optional_uint(m, name)?.ok_or(RepoError::Malformed(name))
}

fn optional_uint(m: &[(Value, Value)], name: &'static str) -> Result<Option<u64>, RepoError> {
    match field(m, name) {
        None => Ok(None),
        Some(v) => v
            .as_integer()
            .and_then(|i| u64::try_from(i128::from(i)).ok())
            .map(Some)
            .ok_or(RepoError::Malformed(name)),
    }
}

fn required_hash(m: &[(Value, Value)], name: &'static str) -> Result<Hash, RepoError> {
    hash_value(field(m, name).ok_or(RepoError::Malformed(name))?)
}

fn hash_value(v: &Value) -> Result<Hash, RepoError> {
    let raw = v
        .as_bytes()
        .ok_or(RepoError::Malformed("content hash is not a byte string"))?;
    Hash::from_bytes(raw).map_err(|_| RepoError::Malformed("content hash is not a hash"))
}
