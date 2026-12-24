//! `APP-CONVENTION-REPOS` §8's checks that a codec and a pure decision can discriminate: C2, C4, C5,
//! C6, the §3.4 catalog rule, §5.1's keyed pages, and §13a.1's listing record.

use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_revision::dag::{build_revision_entry, RevisionEntryData};
use entity_sdk_records::attribution::Unattributed;
use entity_sdk_records::entity_ref::EntityRef;
use entity_sdk_repos::commit::{
    mint_commit, mint_listing, read_commit, read_listing, CommitRead, ListingRead,
};
use entity_sdk_repos::log::{append, PAGE_VERSIONS};
use entity_sdk_repos::offer::{judge, Offered};
use entity_sdk_repos::records::*;
use entity_store::{ContentStore, MemoryContentStore};

fn keys(seed: u8) -> IdentityKeypair {
    IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32]))
}

fn some_hash(tag: &str) -> Hash {
    Entity::new("test/blob", entity_ecf::to_ecf(&entity_ecf::text(tag)))
        .unwrap()
        .content_hash
}

fn repo(prefix: &str) -> Repo {
    Repo {
        id: RepoId::new("entity-core").unwrap(),
        name: "entity-core".into(),
        description: Some("the kernel".into()),
        prefix: prefix.into(),
        default_branch: BranchName::parse("main").unwrap(),
        readme: Some("README.md".into()),
        license: Some("Apache-2.0".into()),
        upstream: None,
    }
}

#[test]
fn ids_and_branch_names_are_the_patterns_section_2_and_3_1_give() {
    for ok in ["a", "entity-core", "v2", "a-b-c"] {
        assert!(RepoId::parse(ok).is_ok(), "{ok}");
    }
    for bad in ["", "-a", "a-", "a--b", "A", "a_b", "a.b", "a/b"] {
        assert!(RepoId::parse(bad).is_err(), "{bad}");
    }
    for ok in ["main", "release-1.2", "feature_x", "v1.0.0"] {
        assert!(BranchName::parse(ok).is_ok(), "{ok}");
    }
    for bad in ["", ".main", "main.", "a..b", "Main", "a/b"] {
        assert!(BranchName::parse(bad).is_err(), "{bad}");
    }
}

/// REPOS Am. 5 (§13b): the three names §2 binds beside the repositories are never a `repo_id`. A
/// writer refuses one; a reader meeting one reads it as no repository: no catalog row, no record.
#[test]
fn a_reserved_id_is_neither_minted_nor_read_as_a_repository() {
    for reserved in ["commits", "listings", "catalog"] {
        assert_eq!(
            RepoId::new(reserved),
            Err(RepoError::ReservedRepoId(reserved.into()))
        );
        assert_eq!(
            RepoId::parse(reserved),
            Err(RepoError::ReservedRepoId(reserved.into()))
        );
    }
    // Someone else's catalog and record, written by hand: we never write either.
    let row = |id: &str| {
        entity_ecf::Value::Map(vec![
            (entity_ecf::text("id"), entity_ecf::text(id)),
            (
                entity_ecf::text("repo"),
                entity_ecf::bytes(some_hash(id).to_bytes()),
            ),
        ])
    };
    let body = entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("content_namespace"),
            entity_ecf::text("repos"),
        ),
        (
            entity_ecf::text("entries"),
            entity_ecf::Value::Array(vec![row("commits"), row("tools")]),
        ),
    ]);
    let (_, rows) =
        Catalog::read(&Entity::new(CATALOG_TYPE, entity_ecf::to_ecf(&body)).unwrap()).unwrap();
    assert!(
        matches!(rows.as_slice(), [CatalogRow::Entry(e)] if e.id.as_str() == "tools"),
        "a reserved row is no repository, and the others read: {rows:?}"
    );
    let mut record = repo("wt/").data_value();
    if let entity_ecf::Value::Map(m) = &mut record {
        m[0].1 = entity_ecf::text("catalog");
    }
    assert_eq!(
        Repo::from_entity(&Entity::new(REPO_TYPE, entity_ecf::to_ecf(&record)).unwrap()),
        Err(RepoError::ReservedRepoId("catalog".into()))
    );
}

/// C2: a commit record bound inside the versioned prefix is non-conformant (§2.1), so a prefix that
/// would hold the records, or lie inside them, is refused before anything is written.
#[test]
fn c2_a_prefix_that_holds_the_records_is_refused() {
    for bad in [
        "app/",
        "app/repos/",
        "app/repos/entity-core/src/",
        "/app",
        "app",
    ] {
        assert!(
            matches!(check_prefix(bad), Err(RepoError::PrefixHoldsTheRecords(_))),
            "{bad}"
        );
    }
    assert_eq!(check_prefix(""), Err(RepoError::EmptyPrefix));
    for ok in ["wt/", "src", "app/files/", "apps/"] {
        assert_eq!(check_prefix(ok), Ok(()), "{ok}");
    }
    assert!(repo("app/repos/x/").check_writable().is_err());
    assert!(repo("wt/").check_writable().is_ok());
}

#[test]
fn a_repo_record_round_trips_and_an_unpinned_upstream_is_refused() {
    let mut r = repo("wt/");
    r.upstream = Some(EntityRef::pin("upstreampeer", some_hash("u")));
    let e = r.to_entity().unwrap();
    assert_eq!(e.entity_type, REPO_TYPE);
    assert_eq!(Repo::from_entity(&e).unwrap(), r);

    r.upstream = Some(EntityRef::live("upstreampeer", "app/repos/x/repo"));
    assert_eq!(r.to_entity(), Err(RepoError::UpstreamNotPinned));
}

#[test]
fn the_keys_are_derived_from_what_they_describe() {
    let id = RepoId::new("entity-core").unwrap();
    let v = some_hash("v");
    assert_eq!(catalog_key(), "app/repos/catalog");
    assert_eq!(repo_key(&id), "app/repos/entity-core/repo");
    assert_eq!(commit_key(&v), format!("app/repos/commits/{}", v.to_hex()));
    assert_eq!(
        listing_key(&v),
        format!("app/repos/listings/{}", v.to_hex())
    );
    assert_eq!(log_head_key(&id), "app/repos/entity-core/log");
    assert_eq!(log_page_key(&id, 3), "app/repos/entity-core/log/3");
    assert_eq!(
        signature_key("me", &v),
        format!("system/signature/{}", v.to_hex())
    );
}

/// C5 (attributed vs unattributed) and the round trip from mint to read: what `mint_commit` writes
/// is what `read_commit` attributes.
#[test]
fn c5_a_signed_commit_is_attributed_and_one_without_its_signature_is_not() {
    let me = keys(1);
    let author = me.peer_id().to_string();
    let version = some_hash("version-1");
    let commit = Commit {
        version,
        author: author.clone(),
        message: Some("first".into()),
        authored_at: Some(7),
    };
    let minted = mint_commit(&me, &commit).unwrap();
    assert_eq!(minted.writes[0].0, commit_key(&version));
    assert_eq!(minted.writes[1].0, signature_key(&author, &minted.hash));
    let (record, sig) = (&minted.writes[0].1, &minted.writes[1].1);

    let read = read_commit(&author, &version, record, Some(sig));
    assert_eq!(read, CommitRead::Attributed(commit.clone()));
    assert!(read.may_name_the_author());

    let read = read_commit(&author, &version, record, None);
    assert_eq!(
        read,
        CommitRead::Unattributed(commit, Unattributed::NoSignature)
    );
    assert!(!read.may_name_the_author());
}

/// C6: `author` must equal the signer — refused where it is minted, and refused where it is read.
#[test]
fn c6_a_commit_whose_author_is_not_its_signer_is_refused() {
    let (me, other) = (keys(1), keys(2));
    let version = some_hash("v");
    let theirs = Commit {
        version,
        author: other.peer_id().to_string(),
        message: None,
        authored_at: None,
    };
    assert!(matches!(
        mint_commit(&me, &theirs),
        Err(RepoError::AuthorIsNotTheSigner { .. })
    ));

    // Their record, carrying a signature `me` made over it: a different claim, refused.
    let record = theirs.to_entity().unwrap();
    let forged = entity_types::SignatureData {
        target: record.content_hash,
        signer: me.peer_identity_hash(),
        signature: me.sign(&record.content_hash.to_bytes()),
    }
    .to_entity()
    .unwrap();
    let author = other.peer_id().to_string();
    assert_eq!(
        read_commit(&author, &version, &record, Some(&forged)),
        CommitRead::Refused(RepoError::SignedBySomeoneElse {
            author: author.clone()
        })
    );
}

#[test]
fn a_commit_under_another_peer_or_at_another_versions_key_is_refused() {
    let me = keys(1);
    let author = me.peer_id().to_string();
    let version = some_hash("v");
    let minted = mint_commit(
        &me,
        &Commit {
            version,
            author: author.clone(),
            message: None,
            authored_at: None,
        },
    )
    .unwrap();
    let (record, sig) = (&minted.writes[0].1, &minted.writes[1].1);
    assert!(matches!(
        read_commit("someoneelse", &version, record, Some(sig)),
        CommitRead::Refused(RepoError::AuthorIsNotTheNamespace { .. })
    ));
    assert!(matches!(
        read_commit(&author, &some_hash("w"), record, Some(sig)),
        CommitRead::Refused(RepoError::VersionIsNotTheKey { .. })
    ));
}

/// §3.4: a duplicated id is broken for that id only; every other row is read.
#[test]
fn a_catalog_listing_one_id_twice_breaks_that_id_only() {
    let row = |id: &str, tag: &str| CatalogEntry {
        id: RepoId::parse(id).unwrap(),
        repo: some_hash(tag),
        name: Some(id.into()),
        description: None,
    };
    let good = Catalog {
        content_namespace: "repos".into(),
        entries: vec![row("a", "1"), row("b", "2")],
    };
    let e = good.to_entity().unwrap();
    let (ns, rows) = Catalog::read(&e).unwrap();
    assert_eq!(ns, "repos");
    assert_eq!(
        rows,
        vec![
            CatalogRow::Entry(row("a", "1")),
            CatalogRow::Entry(row("b", "2"))
        ]
    );

    // We never write one (the MUST NOT), so build the body by hand.
    let bad = Catalog {
        content_namespace: "repos".into(),
        entries: vec![row("a", "1"), row("b", "2"), row("a", "3")],
    };
    assert!(bad.to_entity().is_err());
    let e = Entity::new(CATALOG_TYPE, entity_ecf::to_ecf(&bad.data_value())).unwrap();
    let (_, rows) = Catalog::read(&e).unwrap();
    assert_eq!(
        rows,
        vec![
            CatalogRow::Duplicated { id: "a".into() },
            CatalogRow::Entry(row("b", "2"))
        ]
    );

    // Setting a row replaces the one with its id.
    let set = good.with_entry(row("a", "4"));
    assert_eq!(set.entries, vec![row("b", "2"), row("a", "4")]);
}

/// §5.1: newest first within a page, a new page when one is full, the page number its key, and a page
/// whose number is not its key refused.
#[test]
fn the_log_opens_a_new_keyed_page_when_one_is_full() {
    let id = RepoId::new("r").unwrap();
    let writes = append(&id, None, None, some_hash("0"), 1).unwrap();
    assert_eq!(
        writes.iter().map(|w| w.0.as_str()).collect::<Vec<_>>(),
        ["app/repos/r/log/0", "app/repos/r/log"]
    );
    let mut page = LogPage::from_entity(&writes[0].1, 0).unwrap();
    let mut head = LogHead::from_entity(&writes[1].1).unwrap();

    let second = some_hash("1");
    let writes = append(&id, Some(&head), Some(&page), second, 2).unwrap();
    page = LogPage::from_entity(&writes[0].1, 0).unwrap();
    assert_eq!(page.versions, vec![second, some_hash("0")]);
    // The same version again writes nothing.
    assert!(append(&id, Some(&head), Some(&page), second, 3)
        .unwrap()
        .is_empty());

    page.versions = (0..PAGE_VERSIONS)
        .map(|i| some_hash(&i.to_string()))
        .collect();
    head = LogHead { current: 0, ..head };
    let writes = append(&id, Some(&head), Some(&page), some_hash("next"), 4).unwrap();
    assert_eq!(writes[0].0, "app/repos/r/log/1");
    assert_eq!(LogHead::from_entity(&writes[1].1).unwrap().current, 1);

    assert_eq!(
        LogPage::from_entity(&writes[0].1, 2),
        Err(RepoError::PageIsNotTheKey { key: 2, page: 1 })
    );
}

/// §13a.1: a listing record is attributed to whoever computed it, and one at another version's key
/// is refused.
#[test]
fn a_listing_record_is_attributed_to_the_peer_that_computed_it() {
    let me = keys(3);
    let who = me.peer_id().to_string();
    let listing = Listing {
        version: some_hash("v"),
        bundle: some_hash("b"),
        listing: some_hash("l"),
    };
    let minted = mint_listing(&me, &listing).unwrap();
    let (record, sig) = (&minted.writes[0].1, &minted.writes[1].1);
    assert_eq!(
        read_listing(&who, &listing.version, record, Some(sig)),
        ListingRead::Attributed(listing.clone())
    );
    assert!(matches!(
        read_listing(&who, &listing.version, record, None),
        ListingRead::Unattributed(..)
    ));
    assert!(matches!(
        read_listing(&who, &some_hash("w"), record, Some(sig)),
        ListingRead::Refused(_)
    ));
}

fn version(store: &MemoryContentStore, root: &str, parents: Vec<Hash>) -> Hash {
    let e = build_revision_entry(&RevisionEntryData {
        root: some_hash(root),
        parents,
    })
    .unwrap();
    store.put(e).unwrap()
}

/// C4: an offered head that descends from the held version is newer; one that does not is
/// different, not newer; an ancestor is already held.
#[tokio::test]
async fn c4_an_offer_that_does_not_descend_is_different_not_newer() {
    let store = MemoryContentStore::new();
    let base = version(&store, "base", vec![]);
    let held = version(&store, "held", vec![base]);
    let newer = version(&store, "newer", vec![held]);
    let sideways = version(&store, "sideways", vec![base]);

    assert_eq!(judge(&store, held, held).await.unwrap(), Offered::Held);
    assert_eq!(judge(&store, held, newer).await.unwrap(), Offered::Newer);
    assert!(judge(&store, held, newer).await.unwrap().is_update());
    assert_eq!(
        judge(&store, held, base).await.unwrap(),
        Offered::AlreadyHeld
    );
    assert_eq!(
        judge(&store, held, sideways).await.unwrap(),
        Offered::Different
    );
    assert!(!judge(&store, held, sideways).await.unwrap().is_update());
}

/// C4's floor: a walk that reaches a version whose parents are not held cannot tell newer from
/// different, and says so rather than answering *different*.
#[tokio::test]
async fn an_offer_past_what_is_held_is_cannot_tell_never_different() {
    let store = MemoryContentStore::new();
    let held = version(&store, "held", vec![some_hash("an ancestor not held")]);
    let offered = version(
        &store,
        "offered",
        vec![some_hash("another ancestor not held")],
    );
    assert!(matches!(
        judge(&store, held, offered).await.unwrap(),
        Offered::CannotTell { .. }
    ));
}
