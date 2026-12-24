//! A **Share** — a titled grant.
//!
//! This module is the executable form of the claim in
//! `DESIGN-SHARE-FOLLOW-AND-THE-GRANT-AS-INTERFACE`: capability, peer
//! management and the extension roster are not three systems to integrate, they
//! are three projections of one tuple —
//!
//! ```text
//! GrantEntry { handlers, operations, resources, peers }
//!              which ext  which verb  what       who
//! ```
//!
//! A share is a **human title over one grant entry**. `resources` is what is
//! shared; **the audience is the `grantee`, reached through [`policy_key`]** —
//! *not* the grant's `peers` axis, which is the network dimension ("against
//! whose namespace may this be spent"). We had that wrong until arch ruled Q6
//! on 2026-08-17; the trap is that the two things are both informally called a
//! "peer pattern" and V7 §6.2 says so explicitly.
//!
//! It is deliberately **not** a second, softer permission system beside the
//! real one: there is one authority model, and a share is its label. That is
//! why [`Share::grant`] exists and why every audience question routes through
//! [`policy_key`] rather than through a bespoke `is_visible_to` predicate — a
//! predicate would be the second system arriving by the back door.
//!
//! ## Publishing is a write; authoring is a reconcile
//!
//! Two halves that must not be fused, and fusing them is the mistake this
//! module already made once and reverted:
//!
//! - [`publish_share`] / [`withdraw_share`] write (or drop) the manifest. That
//!   is all they do, which is why they are callable from a spawned ingest task.
//! - [`ShareSync`] watches the shares prefix and runs [`reconcile_pass`]: it
//!   re-authors the `system/capability` policy entries the *complete* current
//!   set implies, and for anything withdrawn **revokes the tokens already
//!   issued** under it — narrowing an entry alone ends nothing for a peer
//!   already connected (`B-164`).
//!
//! Authoring needs the whole set (the union rule, [`policy_entries`]), and a
//! withdrawal needs to know what was authored before — so the pass reads the
//! shares **by dispatch** (never the Worker mirror, which can list nothing
//! before its snapshot lands) and keeps what it authored in a **ledger in the
//! tree**, never in a field. A crash at any point is finished by the next
//! boot's pass.
//!
//! ⭐⭐ **ENFORCEMENT IS ON, ON BOTH ARMS, AND THESE GRANTS ARE NO LONGER INERT.**
//! What stood here — *"enforcement is still off … do not read a `Peer` audience
//! as a control today"* — was true when written and is **deleted with the
//! posture it described** (`AP89`), not left standing beside it:
//!   · **`I-1`** (`entity-core-rust`) removed `debug_open_grants: true`
//!     from all four `PeerManager` constructors ⇒ the browser arms enforce.
//!   · **`B-107`** (2026-11-10) inverted the desktop backend's default ⇒ the last
//!     peer in this product that handed out `handlers:["*"]` no longer does.
//!
//! The design bet that paragraph was making paid off exactly as written: the
//! grants were *shaped* to become enforcement, so the cutover **was** a posture
//! flip and not a redesign. ⇒ **A `Peer` audience IS a control now** — and the
//! consequence runs the other way, which is the part to hold on to: an audience
//! this module fails to author is a capability nobody has, so a feature that
//! "worked" before the flip and does not now is this module not being called
//! (`B-102` was exactly that, and `B-110` was — closed 2026-11-10 by
//! [`Share::feed`] and `domain::feed::feed_disclosure` (the app), which is the act that was
//! missing rather than a mechanism that was).
//!
//! ## Namespace — the TYPE converges, the PATH does not (Q2, ruled)
//!
//! Arch ruled Q2 on 2026-08-17: shares are an **L5 application convention**,
//! and what the convention specifies is a **type vocabulary and no tree path**.
//! So the type tags are `app/share/*` — the cross-impl contract, and the index
//! key for the `type_filter` query that aggregates across peers — while the
//! *path* (`app/entity-browser/shares/`, [`entity_sdk_convention::app_paths::share_path`])
//! stays application-local and is nobody else's business.
//!
//! ## The audience model is a TYPE split, not a field value (§2.5, A-5/A-5b)
//!
//! We emitted `app/share/manifest` with a flat body for two months while
//! `APP-CONVENTION-SHARE` §2 declared `app/share/record`; that was the
//! application tier's only `divergent-family` — two seats, **zero tags in
//! common** — and it was ours to fix. Closed 2026-09-10.
//!
//! **It was never a rename.** The body diverged on four axes at once, and
//! shipping the new tag over the old body would have published entities that
//! *claim* to be `app/share/record` and fail to decode at a conformant reader —
//! strictly worse than the honest divergence, because the failure moves from
//! *"we cannot find your shares"* to *"your shares are corrupt"*:
//!
//! | axis | was | is |
//! |---|---|---|
//! | audience | a token string, `"public"` / `"peer:X"` / `"self"` | **the TYPE** ([`SHARE_PUBLICATION_TYPE`]) plus `[* audience-entry]` |
//! | target | flat sibling keys `blob` / `prefix` | one **tagged** union, §2.2 |
//! | provenance | a self-declared `from` field | the **namespace**, §4 |
//! | authorship time | absent | `created_at`, REQUIRED |
//!
//! **A public share is a different type, not an audience value** — and the
//! reason is that every in-field encoding breaks something already
//! load-bearing. The empty array is taken (*authored, no members yet* — which
//! is the **self-only** state, §2.2 / SHARE-7), a sentinel `grantee` makes that
//! field accept a value that is not a peer-id, and a sibling flag leaves two
//! fields able to disagree with no way for the schema to forbid it. §2.4
//! refused the identical move on the identical grounds when it declined to
//! unify `app/share/follow` with `app/feed/follow`.
//!
//! So [`Audience`] has **two** variants, and `Public` and *self-only* are
//! different variants rather than two values of one — SHARE-7 exists because
//! reading an empty audience as public is the intuitive-and-wrong answer, and a
//! type that cannot express the confusion cannot ship it.
//!
//! ## What we deliberately do NOT put on the wire
//!
//! **Only the declared fields are emitted.** V7 §2.6 makes unknown fields
//! MUST-ignore, so extension fields would interoperate — but SHARE-1/SHARE-2
//! assert that *"the record encoding is byte-stable cross-impl"*, and an
//! encoder that always adds a key of its own can never reproduce a joint
//! fixture's bytes. That is `G-PIN-4`'s lesson arriving one convention early:
//! whatever publishes first is the baseline, so publish the declared shape.
//!
//! Three fields left the wire and the first is an improvement, not a cost:
//!
//! - **`from`** — the publisher is the **namespace**. §4 requires a mirrored
//!   share to sit at `/{publisher}/…` verbatim, so the path is a *fact* where a
//!   `from` field is a stranger's *self-declared claim* about their own
//!   identity. [`decode_share`] therefore takes the publisher as an argument.
//! - **`kind`** — `File` / `Site` was derivable from the target tag in every
//!   case we construct, i.e. C15's two-expressions-of-one-fact. Callers match
//!   [`ShareTarget`].
//! - **`size`** — **a stated bound.** A blob share's size is no longer
//!   persisted. It is recoverable (the content store knows the blob's length)
//!   and a surface that wants it must look it up; today's live file-transfer
//!   listing reads `file_offer`'s own manifest, which is untouched.
//!
//! That split is not a compromise, it is the model: V7 §1.4 requires a mirror
//! of a remote peer's data to sit at *their* path verbatim under `/{them}/…`,
//! so a peer mirroring us copies **our** prefix. Path convergence is therefore
//! neither required nor wanted — *"paths are convention; the entity graph is
//! coherence."* (`REVIEW-THE-UNIVERSAL-NAMESPACE-AND-THE-SHAPE-OF-A-SHARE-2026-08-17`.)
//!
//! ## Groups (Q7, ruled — shippable, not yet shipped)
//!
//! [`Audience`] still has no `Group` variant, but the reason has changed. Q7 is
//! **ruled**: check-time resolution is foreclosed (an id-scope is matched as
//! literal identifiers — F40), and the shape is **per-member minted tokens,
//! revoked on leave**. That falls out of what this module already writes: one
//! policy entry per member, each minting a token whose `grantee` is that member.
//! The honestly-open half is the **join** side — a member who joins after
//! authoring gets nothing until someone re-authors — and any surface offering
//! groups must say so rather than imply it away.

use entity_capability::{GrantEntry, IdScope, PathScope, POLICY_FALLBACK_SEGMENT};
use entity_ecf::{bytes as ecf_bytes, integer, text, to_ecf, uinteger, Value};
use entity_entity::Entity;
use entity_hash::Hash;

use crate::file_offer::{FileOffer, NAMESPACE};

/// `app/share/record` — a share **with** an audience (§2.2).
///
/// A counterpart *lists this on our tree*, so like the offer manifest it
/// preceded, this is app-tier state read by strangers — keep the decoder total
/// ([`decode_share`]).
///
/// **`app/share/*`, not `app/entity-browser/share`** — the L5 convention
/// namespace ruled by arch's `PROPOSAL-SHARE-AS-GRANT-AND-THE-AUDIENCE-CARRIER`
/// §2.1, following `app/embed/{media_type}` and `app/site-*`. A cross-impl
/// convention under one app's prefix is the reinvention the applications domain
/// exists to prevent.
///
/// **This is a TYPE tag, not a tree path**, and the distinction is load-bearing:
/// aggregation across peers is a `type_filter` query with no peer filter (the
/// shape `content_site::discovery::list_all_sites` already uses), so the *type*
/// is the cross-peer index key while the *path* stays application-local. Arch's
/// ruling is explicitly a type vocabulary and no tree path — see
/// `REVIEW-THE-UNIVERSAL-NAMESPACE-AND-THE-SHAPE-OF-A-SHARE-2026-08-17` §4.
pub const SHARE_RECORD_TYPE: &str = "app/share/record";

/// `app/share/publication` — a share with **no** audience (§2.5).
///
/// `share-record` minus `audience`, **and nothing else differs**: the audience
/// model is the only axis the split turns on, so it is the only field that
/// moves. Arch corrected their own first CDDL draft here, which had narrowed
/// `target` to a bare `content: content-hash` and would have re-blocked every
/// [`ShareTarget::Prefix`] share we publish.
///
/// **A publication carrying an `audience` field is invalid** and
/// [`decode_share`] refuses it — SHARE-8, and it is a refusal rather than a
/// tolerated extra key precisely because §2.6's MUST-ignore rule would
/// otherwise silently launder the one shape this type exists to exclude.
pub const SHARE_PUBLICATION_TYPE: &str = "app/share/publication";

/// `app/share/audience-entry` — one audience member's binding within a record
/// (§2.3). Carried **inline** in the record's `audience` array as an
/// entity-shaped `{type, data}` map, which is why it has a type tag despite
/// never being stored at a path of its own.
pub const AUDIENCE_ENTRY_TYPE: &str = "app/share/audience-entry";

// ---------------------------------------------------------------------------
// Target / audience
// ---------------------------------------------------------------------------
/// What the share points at, and what the grant is derived from — which is why
/// an unknown target is fatal to a decode where an unknown `via` is not.
///
/// **Tagged, per §2.2's `share-target`** — `{tag: "blob", hash}` /
/// `{tag: "prefix", path}`. The old encoding put `blob` and `prefix` at the top
/// level as sibling keys and inferred the variant from which one was present,
/// which is the untagged ambiguity the CDDL's comment rules out by hand.
///
/// It is deliberately **not** an `entity-ref`: a share is over the sharer's own
/// content on the sharer's own peer, so the authority term is already known and
/// naming it again would be a third place to put the wrong peer
/// (`APP-CONVENTION-REFERENCE` §3.4's implied-authority form, the rung `site:`
/// occupies).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareTarget {
    /// A content blob, by hash. The bytes live in `system/content`; the share
    /// is what gives the hash a filename.
    Blob(Hash),
    /// A tree prefix on our own peer, fully qualified and trailing-slashed.
    Prefix(String),
}

/// How an audience member came to be in the list. **Informative, for UI** —
/// §2.3 is explicit that `"group"` records that a group membership produced
/// this entry *at authoring time* and is **not** resolved at check time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudienceOrigin {
    Direct,
    Group,
}

impl AudienceOrigin {
    pub fn as_token(&self) -> &'static str {
        match self {
            AudienceOrigin::Direct => "direct",
            AudienceOrigin::Group => "group",
        }
    }

    /// `None` for an unrecognised token. Safe to drop because this field
    /// reaches no authority decision — it is a UI hint, and §2.3 closes the
    /// vocabulary at two values. Contrast the target, where an unreadable
    /// variant fails the whole decode.
    pub fn from_token(s: &str) -> Option<Self> {
        match s {
            "direct" => Some(AudienceOrigin::Direct),
            "group" => Some(AudienceOrigin::Group),
            _ => None,
        }
    }
}

/// One audience member — §2.3's `app/share/audience-entry`.
///
/// `grantee` is **the audience**: it matches the minted token's `grantee`, and
/// it is what [`policy_keys`] files the share under. There is no group
/// identifier anywhere in the check path (§3, and both alternatives are
/// foreclosed by landed core text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudienceMember {
    pub grantee: String,
    pub via: Option<AudienceOrigin>,
    /// ms since epoch, authoring peer's clock.
    pub added_at: u64,
    /// ⭐⭐ **Does THIS member follow the folder's versions** — the person's
    /// *Can edit*, where `false` is *Can view* (`DESIGN-2026-11-29-a` §4(b), the
    /// operator's 11-29 (b) ruling: two roles, chosen per person).
    ///
    /// F-12's versions grant is a disclosure (every retained past version,
    /// deleted files included), so it is decided **per member** and derived per
    /// member ([`policy_entries`]). It was one flag per share until 11-29 (b), and
    /// one member joining to sync widened every other member to the versions
    /// grant without anyone choosing it (`a_member_who_joins_to_edit_widens_nobody_else`).
    ///
    /// ⛔⛔ **A WIRE field, never a host flag** — F-12's third MUST: *"A host's
    /// private flag is not an expression of it, because another peer cannot read
    /// it."* One act of the person is one record, and [`policy_entries`]
    /// **derives** the grant from it. ⚠ **`false` is fail-closed and ABSENT on
    /// the wire**: a decoder that has never heard of it reads a live view rather
    /// than inventing a versions grant.
    ///
    /// ⚠ **Provisional**, by the route the share-level field took (arch `A-131`,
    /// *"name it provisionally, build it, and send us the shape"*; routed as
    /// `history` in `ROUTING-2026-11-10-f`, renamed `versions` the same day).
    /// Arch ruled it the member's (`-12-03-b` A-29c-1) and the record-level
    /// field dropped (A-29c-2); the `APP-CONVENTION-SHARE` amendment folds after
    /// 0.11.0.
    pub versions: bool,
}

impl AudienceMember {
    /// A directly-named member who **can view** — the fail-closed default.
    pub fn direct(grantee: impl Into<String>, added_at: u64) -> Self {
        AudienceMember {
            grantee: grantee.into(),
            via: Some(AudienceOrigin::Direct),
            added_at,
            versions: false,
        }
    }

    /// The same member, with their role set: `true` is *Can edit*.
    pub fn with_versions(self, versions: bool) -> Self {
        AudienceMember { versions, ..self }
    }
}

/// Who a share is for — **and which of the two types it is**.
///
/// This is the axis the §2.5 split turns on, so it is not a field on the wire
/// at all: `Public` *is* [`SHARE_PUBLICATION_TYPE`] and `Direct` *is*
/// [`SHARE_RECORD_TYPE`]. An audience reaches the capability layer through
/// [`policy_keys`] and **nowhere else** — never the grant's `peers` axis, which
/// is the network dimension (see [`Share::grant`]), and never an
/// `is_visible_to` predicate, which would be a second authority system arriving
/// by the back door.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Audience {
    /// Anyone who can reach us — **`app/share/publication`**. No audience, no
    /// per-member token, pull-only. Today's file offers are all of these.
    ///
    /// **The publisher cannot know who fetched it** and §2.5 forbids an
    /// implementation presenting it as though it can.
    Public,
    /// **`app/share/record`** — the members, in authored order.
    ///
    /// **EMPTY IS SELF-ONLY, NEVER PUBLIC.** §2.2 keeps the empty array's
    /// meaning as *an authored share with no members yet*, and SHARE-7 is the
    /// vector that makes reading it as public fail loudly. That is why `Public`
    /// is a sibling variant rather than a value in here: the confusion the
    /// vector guards against is not expressible in this type.
    Direct(Vec<AudienceMember>),
}

impl Audience {
    // NOTE: there was a `peers_scope()` here, and its removal is the point.
    // It turned an audience into the grant's `peers` axis, which is the
    // network dimension and not an audience carrier at all — see the comment
    // at [`Share::grant`]. Do not reintroduce it: an audience reaches a grant
    // through [`policy_keys`] and nowhere else, exactly as this module's doc
    // says of `is_visible_to`.

    /// Published, handed to nobody — a `record` with an empty audience.
    pub fn self_only() -> Self {
        Audience::Direct(Vec::new())
    }

    /// Exactly one named peer.
    pub fn peer(grantee: impl Into<String>, added_at: u64) -> Self {
        Audience::Direct(vec![AudienceMember::direct(grantee, added_at)])
    }

    /// Authored, with no members yet. **Distinct from [`Audience::Public`]**,
    /// and the whole reason SHARE-7 exists.
    pub fn is_self_only(&self) -> bool {
        matches!(self, Audience::Direct(m) if m.is_empty())
    }

    /// Which of the two type tags this audience is published under.
    pub fn entity_type(&self) -> &'static str {
        match self {
            Audience::Public => SHARE_PUBLICATION_TYPE,
            Audience::Direct(_) => SHARE_RECORD_TYPE,
        }
    }
}

// ---------------------------------------------------------------------------
// The share
// ---------------------------------------------------------------------------
/// One published thing, with a title and an audience.
///
/// **Two fields are not on the wire** and the module doc says why: `from` is
/// read back from the *namespace* rather than trusted from the body, and
/// `size` is no longer persisted at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Share {
    /// Human name. For a file this is its filename; for a site, its title.
    /// **Not an identifier** (§2.2) — [`Share::id`] is.
    pub title: String,
    pub target: ShareTarget,
    pub audience: Audience,
    /// Optional human-facing description (§2.2's `? note`). Carried so a
    /// decode/re-encode of another peer's record does not silently drop it.
    pub note: Option<String>,
    /// ms since epoch, sharer's clock. **REQUIRED on the wire**, so it is a
    /// field the caller supplies rather than something the codec invents —
    /// which keeps [`share_entity`] pure and every fixture deterministic.
    /// `EXTENSION-CLOCK` is local state; this is not a coordination point.
    pub created_at: u64,
    /// Size in bytes where meaningful (files). `None` for a prefix share, whose
    /// size is not known without walking it.
    ///
    /// **Not persisted** — see the module doc. A decode always yields `None`;
    /// it survives only in a `Share` built in-process from a
    /// [`crate::file_offer::FileOffer`].
    pub size: Option<u64>,
    /// The peer that published it.
    ///
    /// **Read from the namespace, never from the body.** §4 requires a
    /// mirrored share to live at `/{publisher}/…` verbatim, so the path is a
    /// fact about who authored it while a `from` field would be a stranger's
    /// self-declared claim about their own identity. [`decode_share`] takes it
    /// as an argument for exactly that reason.
    pub from: String,
    /// ⭐ **The sharer has conflicts open on this folder** — its head holds
    /// placeholders a person has not settled yet, so a follower must not take it
    /// as settled (`B-136` §3, arch `A-146`).
    ///
    /// `EXTENSION-REVISION` §2.2 makes a conflict peer-local, and a merge version
    /// with open conflicts travels exactly like a settled one: a follower
    /// fast-forwards onto the placeholder and is never told. Until arch rules on
    /// how a version says so, the sharer says it here and a follower holds its
    /// pull while it is set ([`crate::folder_sync::sync_member`]).
    ///
    /// ⚠ **Provisional.** Emitted only when `true`;
    /// absent or anything but `true` decodes to `false` — the hold is a courtesy
    /// a malformed record cannot turn into a stall.
    pub unsettled: bool,
    /// ⭐ **The folder head at which the sharer last SETTLED** — written when
    /// [`Self::unsettled`] goes from `true` to `false`, cleared when it goes up
    /// (`B-371`'s leg). Without it *not unsettled* is two facts: *settled*, and
    /// *has not marked yet*. A merge is visible to a member before the sharer's
    /// flag goes up, so a member that read the flag in that window carried a
    /// settlement nobody made ([`crate::folder_sync`]'s `carry_their_settlement`
    /// takes only a settlement made at its own head). ⚠ Provisional, as
    /// `unsettled` is; emitted only when present.
    pub settled_at: Option<entity_hash::Hash>,
}

impl Share {
    /// The path segment this share is published under.
    ///
    /// A blob share keys by **hex of the blob hash** — content-derived, so
    /// re-sharing identical bytes is an idempotent overwrite rather than a
    /// duplicate row (the property today's offers already rely on). A prefix
    /// share keys by a slug of the prefix, for the same reason: re-sharing the
    /// same prefix must land on the same row.
    pub fn id(&self) -> String {
        match &self.target {
            ShareTarget::Blob(h) => h.to_hex(),
            ShareTarget::Prefix(p) => slug(p),
        }
    }

    /// **The interface, executable.** Derive the grant entries this share *is*
    /// — **one per handler**.
    ///
    /// `owner` is our own peer id — the peer whose tree holds both the share
    /// manifest and the thing it points at.
    ///
    /// The scopes are exactly the two reads a puller performs, and they are the
    /// pair buildout item 22 names as uncovered: `system/tree` to find and read
    /// the manifest, `system/content` to fetch the bytes. Read-only by
    /// construction — there is no write operation in the scope and a share must
    /// never grow one, because "share" means "you may read this", and a
    /// stranger writing into our tree is a different feature with a different
    /// name.
    ///
    /// # ⛔⛔ Why ONE ENTRY PER HANDLER, and why that is not a style choice
    ///
    /// This returned a **single** `GrantEntry` naming both handlers until
    /// 2026-11-09, and **that entry authorized nothing the moment enforcement
    /// came on.** The §3 advertisement discipline — *a peer MUST NOT grant
    /// authority it does not advertise it serves* — is applied in
    /// `assemble_inbound_grants` as
    /// `advertised.iter().any(|a| grant_axes_subset(entry, a, …))`, and
    /// `advertised_served_scope` emits **one advertised entry per registered
    /// handler pattern**. So the test asks *is this grant entry a subset of
    /// some SINGLE advertised entry* — and a two-handler entry is a subset of
    /// neither the `system/tree` advertisement nor the `system/content` one.
    /// ⇒ **the whole entry was dropped**, not narrowed, and the share
    /// authorized nothing at all.
    ///
    /// ⚠ **It was invisible for as long as it existed**, because the filter is
    /// skipped under `debug_open_grants` and `PeerManager` set that for every
    /// peer until `entity-core-rust` (`I-1`). The grant was authored,
    /// stored verbatim, echoed back, and gated by four tests — and every read it
    /// was meant to allow was succeeding for a different reason.
    ///
    /// ⭐ **And the split is strictly MORE PRECISE, which is why it is the fix
    /// rather than a workaround.** The old entry granted `system/content:list`
    /// over the share-manifest path and `system/tree:get` over the content
    /// namespace — four combinations, of which two are meaningless. Per-handler
    /// resources say what each handler may actually be asked for.
    ///
    /// ✅ **`K-24` is ANSWERED, and one entry per handler is the CONFORMANT
    /// shape rather than a workaround** (`entity-core-rust`, 2026-11-10). We had
    /// asked whether the kernel's `any()` was the right reading of §3 or whether
    /// the test should be against the **union** of the advertised set. It is
    /// `any()`, and the passage decides it: core §5.6 — *"every child grant must
    /// be covered by **some** parent grant"* — is the four-axis
    /// `scope_subset` attenuation relation, and the 2026-08-05 contents ruling
    /// chose **that** relation for the advertisement filter precisely so the
    /// filter and the capability chain could not diverge.
    ///
    /// ⇒ a union would be a **different relation from attenuation**, and it
    /// would also over-cover: each advertised entry carries **its own** handler's
    /// operations, so a union would cover handler A with handler B's operations.
    /// `entity-core-go` reached the same reading independently — two
    /// implementations on one spec sentence, not a shared bug.
    ///
    /// ⇒ **so there is no pending ruling that could make the old single entry
    /// legal again.** The half of `K-24` they did build is a `warn!` naming any
    /// entry the filter drops, which is what makes the failure mode visible;
    /// the drop itself is correct.
    ///
    /// # ⭐⭐ The grant of a member who CAN VIEW — and [`Self::grants_for`] for one who can edit
    ///
    /// The versions half is the member's role, not the share's (11-29 (b)), so
    /// this is the read grant every member of the share holds. [`policy_entries`]
    /// is the one place that asks per member.
    pub fn grants(&self, owner: &str) -> Vec<GrantEntry> {
        self.grants_for(owner, false)
    }

    /// The grant of one member: [`Self::grants`], plus F-12's versions half when
    /// `versions` — that member's *Can edit*.
    pub fn grants_for(&self, owner: &str, versions: bool) -> Vec<GrantEntry> {
        // ── The TREE half: the manifest, the prefix it is discovered in, and
        //    (for a prefix share) the shared subtree itself.
        let mut tree = vec![
            // The manifest itself, so a counterpart can read this row...
            entity_sdk_convention::app_paths::share_path(
                entity_sdk_convention::app_paths::CONVENTION_NS,
                owner,
                &self.id(),
            ),
            // ...and list the prefix to discover it in the first place.
            entity_sdk_convention::app_paths::shares_prefix(
                entity_sdk_convention::app_paths::CONVENTION_NS,
                owner,
            ),
        ];
        if let ShareTarget::Prefix(p) = &self.target {
            // A prefix share grants the subtree — and ONLY the subtree. The
            // `*` is appended to the trailing slash, so `/p/sites/blog/` does
            // not authorize `/p/sites/blog-private/`.
            let p = if p.ends_with('/') {
                p.clone()
            } else {
                format!("{p}/")
            };
            tree.push(format!("{p}*"));
        }

        // ── The CONTENT half. Content is hash-addressed and served out of the
        //    namespace, so the blob and its chunk closure are reachable through
        //    this one resource, for both target kinds.
        //
        // ⛔⛔ **THE NAMESPACE IS THE SUBJECT'S, NOT A CONSTANT — and it was a
        // constant until 2026-11-10, which would have shipped a folder share
        // that grants the records and not the bytes.** `file_offer::NAMESPACE`
        // ("files") is where an *offer's* bytes are ingested; one of the
        // person's **folders** keeps its bytes in `person_files::NAMESPACE`
        // ("user-files"). A counterpart holding the old grant could list the
        // folder, read every `app/files/file` record, and then take **403** on
        // every `system/content:get` — *"it is shared and none of it opens"*,
        // which reads as corruption rather than as a grant one resource short.
        //
        // ⚠ **Found by writing the gate that asserts the grant names the
        // folder** (`a_folder_share_grants_that_folders_prefix_to_that_peer…`),
        // not by a failing read: no gate here pulls bytes over a folder share
        // yet, so nothing would have gone red.
        //
        // ⛔ **And the namespace's LEAVES, not only the namespace (2026-11-21 (f)).** Since core-rust
        // Since A-67 CONTENT, `system/content:get` admits each hash at its own leaf,
        // `{namespace}/{hex(H)}`, against the caller's grant — and §5.4's exact pattern does not
        // cover a child. With the namespace alone every byte of every share answered *missing*,
        // byte-identical to *not held*: fourteen two-peer rows red, not one of them saying 403.
        // ⚠ Stated bound, unchanged by this: the grant reaches every blob BOUND in that namespace,
        // not only this share's (`B-9`). Before A-67 CONTENT it reached every blob held at all.
        //
        // ⭐⭐ **`B-189`: one of the person's FOLDERS grants no `system/content`
        // at all.** Its bytes are read through the folder — the files handler's
        // `get-request` on the same prefix the tree half grants — so the grant
        // on the path is the whole of the authority and knowing a hash grants
        // nothing (`entity_sdk_files_handler`). `None` here; the entry is added below.
        //
        // ⛔ **`B-188`: and a subject that keeps no bytes grants none.** A
        // conversation, the feed and a site have no byte of their own in any
        // namespace a remote reader walks, and they granted the offers' one: so
        // the public feed share went on serving a withdrawn offer's bytes to
        // anyone holding its hash (`withdrawal_tests::a_feed_share_reaches_no_bytes_…`).
        let bytes = match (&self.target, self.content_namespace(owner)) {
            (_, Some(ns)) => {
                let ns = format!("/{owner}/system/content/{ns}");
                Some(self.grant_entry("system/content", vec![ns.clone(), format!("{ns}/*")]))
            }
            (ShareTarget::Prefix(p), None) if person_folder_id(p, owner).is_some() => {
                Some(entity_sdk_files_handler::read_grant(p))
            }
            // ⭐ **`B-364`: the feed's posts serve their own bodies, the same way.** A long post's
            // text is a blob its entry points at; the feed handler's `get-request` on the entry's
            // path is CONTENT §4.1's road, so whoever may read a post may read its body and still
            // nothing in `system/content` is granted (`B-188` stands).
            (ShareTarget::Prefix(p), None)
                if *p == entity_sdk_convention::feed::feed_prefix(owner) =>
            {
                Some(entity_sdk_feed_handler::read_grant(p))
            }
            (ShareTarget::Prefix(_), None) => None,
            (ShareTarget::Blob(_), None) => {
                unreachable!("a blob share's bytes are always a namespace's")
            }
        };

        // ── The SUBSCRIPTION half: *tell me when this changes.*
        //
        // ⭐⭐ **DERIVED from arch's F-11, and it is what makes a share
        // something that can be KEPT CURRENT rather than read once.**
        // `PROPOSAL-APP-CONVENTION-FILES` DRAFT 2 F-11 makes a synced folder a
        // prefix whose version DAG the other side follows, *"standing, by a
        // subscription on the other side's head"* — and a remote subscription
        // dispatches `system/subscription:subscribe` at the **granting** peer
        // (`bindings/sdk/src/subscription.rs`: `entity://{remote}/system/
        // subscription`). A grant naming only `system/tree` and
        // `system/content` cannot authorize it, so **no share could be
        // followed**, only polled.
        //
        // ⚠ **Measured, not reasoned:** every chat gate in
        // `peers::memory_transport_tests` failed `403 capability_denied` on
        // *"capability does not grant access to this handler"* the moment the
        // SDK stopped opening grants (`I-1`), and the handler it names is this
        // one.
        //
        // ⛔ **Why this is not a widening.** `subscribe` over a resource the
        // same grant already permits `get`/`list` on discloses no byte a poller
        // could not have: it changes *when* the reader learns, not *what*. What
        // it does cost is the granter's own work, which is a resource question
        // and the granter's to bound. ⇒ **direction, not ruled** — routed to
        // arch as `A-130`, with the alternative named: a separate *follow*
        // grant, if arch wants *may read* and *may watch* to be two decisions.
        //
        // ⭐ **And the prefix's HEAD, when versions are shared.** FILES F-12 grants the
        // watch *"over the same prefix"*, and F-11's realization row runs a standing
        // follow by `subscribe` *"on the other side's `system/revision/{H}/head`"*, which
        // is outside it. A share granting F-12 alone refused F-11's follow: measured,
        // `entity-workbench-go`'s `folder follow` against ours answered `403
        // capability_denied` (`crossimpl_workbench_folder`). A head discloses only
        // *when* the folder changed, F-12's own reason a read grant includes the watch,
        // and only one prefix's head is named, never `system/revision/*`.
        let subscription = match &self.target {
            ShareTarget::Blob(_) => tree.clone(),
            ShareTarget::Prefix(p) => {
                let p = if p.ends_with('/') {
                    p.clone()
                } else {
                    format!("{p}/")
                };
                let mut watched = vec![format!("{p}*")];
                if versions {
                    watched.push(crate::person_files::revision_head_path(owner, &p));
                }
                watched
            }
        };

        // ── The VERSIONS half: *let me follow this folder's version DAG* —
        //    `FILES` DRAFT 3 **F-12**, arch's `A-131` ruling.
        //
        // ⭐⭐⭐ **This is the one grant in this function that discloses bytes
        // the person DELETED**, so it is derived from the members' own field and
        // from nothing else. `revision:fetch` walks the version history from the
        // head and `fetch-entities` serves what those versions name, so a
        // reader holding it can reach **every retained past version of every
        // file**, as deep as this peer's retention goes (`H-1`) — and **what is
        // fetched cannot be recalled.**
        //
        // ⛔ **Absent field ⇒ no entry at all, not an empty one.** An empty
        // entry is how `policy_entries` spells a *withdrawal*, so emitting one
        // here would be a different statement; a share that never granted
        // versions must simply not name the handler.
        //
        // ⚠ **`fetch` + `fetch-entities` and no more.** Not `pull` — that runs
        // at the FOLLOWER's own peer and reaches out, so the granter never
        // dispatches it (`handle_pull`, `entity-core-rust`) — and not `log`,
        // `checkout` or `revert`, which this grant has no reason to authorize.
        // The pair is exactly F-12's realization row.
        //
        // ⚠ A **blob** share has no version DAG to follow (a version is a
        // prefix's), so the field is inert for `ShareTarget::Blob` rather than
        // granting the peer's whole revision surface.
        let versions = match (&self.target, versions) {
            (ShareTarget::Prefix(p), true) => {
                let p = if p.ends_with('/') {
                    p.clone()
                } else {
                    format!("{p}/")
                };
                Some(format!("{p}*"))
            }
            _ => None,
        };

        let mut out = vec![self.grant_entry("system/tree", tree)];
        out.extend(bytes);
        // ── The SIGNATURE half: *you may fetch my signature over what you read.*
        //
        // ⭐ `ENTITY-CORE-PROTOCOL` §3.5: a signature lives at the invariant
        // pointer `/{signer}/system/signature/{hex(target)}`, outside every
        // share's prefix, and finding it *"is an ordinary `get`"* governed like
        // any path. A share that granted only its prefix served a feed's posts
        // and refused their signatures, so `FEED-R4` showed every post a
        // stranger read as by nobody (`e2e-webrtc-feed`,
        // `feed_peer::…::a_strangers_live_read_of_a_public_feed_is_attributed`).
        //
        // ⛔ **`get` by exact path, and no listing.** A reader fetches the
        // signature over a hash it already holds — the entity's own — and cannot
        // enumerate what the owner has signed. ⚠ The operation alone did not
        // say so: a listing IS a `get` at `p/`, and `p/*` admits it (measured
        // 12-20 at 5 and 25 keys, arch `-20-g`), so the listing address is
        // EXCLUDED ([`signature_listing`], CHAT DRAFT 5 §6a.4). The same entry
        // for every share: `policy_entries` keeps one per key.
        //
        // ⭐ **A prefix over every author's entries held here (`/*/…`) reaches every
        // author's signatures** (CHAT DRAFT 4 §6a.4): a holder serves an entry and
        // its author's signature at the author's own pointer (§6a.3 step 3,
        // `SYSTEM-DATA-EXCHANGE` §2.2), so the owner's pointers alone would serve
        // the lobby room's messages and refuse every signature but the holder's own.
        // Read off the prefix's own peer segment: which namespace it names, not a
        // path matched against a pattern (that is `matches_pattern`'s alone).
        let any_author =
            matches!(&self.target, ShareTarget::Prefix(p) if p.split('/').nth(1) == Some("*"));
        let whose = if any_author { "*" } else { owner };
        let mut signatures = self.grant_entry_ops("system/tree", Vec::new(), &["get"]);
        signatures.resources = PathScope::with_exclude(
            vec![signature_pointers(whose)],
            vec![signature_listing(whose)],
        );
        out.push(signatures);
        out.push(self.grant_entry_ops(
            "system/subscription",
            subscription,
            &["subscribe", "unsubscribe"],
        ));
        if let Some(resource) = versions {
            out.push(self.grant_entry_ops(
                "system/revision",
                vec![resource],
                &["fetch", "fetch-entities"],
            ));
            // ⭐ **`B-371`, FILES A18-2: a past version's BYTES ride the same grant.** The two
            // above serve the records in a past version; what those records name is read
            // through the folder, `app/files` `get-version-request`, and only here: a share
            // without the versions grant cannot reach a displaced or deleted file's bytes.
            if let ShareTarget::Prefix(p) = &self.target {
                if person_folder_id(p, owner).is_some() {
                    out.push(entity_sdk_files_handler::version_grant(p));
                }
            }
        }
        out
    }

    /// Which `system/content` namespace **this share's** bytes are in.
    ///
    /// ⛔ **A namespace IS an access boundary** (CONTENT §6.4.1, namespace-scoped:
    /// `get` serves only what `{ns}/{hex(H)}` binds, against the caller's grant
    /// on that leaf) — so this is the whole of what a share's byte grant reaches.
    /// One function, because the alternative is this decision spelled at each
    /// constructor and silently wrong for the next subject somebody adds.
    ///
    /// ⚠ **Deliberately NOT a field on `Share`.** It is derivable from the
    /// target and is not on the wire — a field would be a second copy of a fact
    /// the target already carries, and a decoded share from a counterpart would
    /// have to invent a value for it.
    pub fn content_namespace(&self, owner: &str) -> Option<String> {
        match &self.target {
            // An offer's bytes.
            ShareTarget::Blob(_) => Some(NAMESPACE.to_string()),
            ShareTarget::Prefix(p) => match person_folder_id(p, owner) {
                // ⭐ One of the person's folders: **none.** Its bytes are read
                // through the folder (`entity_sdk_files_handler`, `B-189`).
                Some(_) => None,
                // The offer LIST: its bytes are the offers'.
                None if p.as_str()
                    == entity_sdk_convention::app_paths::offers_prefix(
                        entity_sdk_convention::app_paths::CONVENTION_NS,
                        owner,
                    ) =>
                {
                    Some(NAMESPACE.to_string())
                }
                // ⛔ Every other prefix — a conversation, a site, the feed —
                // keeps no bytes a remote reader walks, so it names no
                // namespace and [`Share::grants`] grants it no bytes (`B-188`).
                // A subject that gains bytes reads them through its own path,
                // as a folder does, never through a namespace it borrows.
                None => None,
            },
        }
    }

    /// One handler, its own resources, the read pair — see [`Share::grants`]
    /// for why the split is not cosmetic.
    fn grant_entry(&self, handler: &str, resources: Vec<String>) -> GrantEntry {
        self.grant_entry_ops(handler, resources, &["get", "list"])
    }

    /// One handler, its own resources, **its own operations.**
    ///
    /// ⛔ **The operations are a parameter and every value must be a READ.**
    /// `subscribe` is a read (it returns notifications about paths the same
    /// entry already permits `get` on); `get` and `list` are reads. A share
    /// must never carry a mutating operation, because *share* means *you may
    /// read this* — the invariant
    /// `a_grant_is_read_only_and_the_set_names_both_handlers` holds over every
    /// entry this returns, so a new verb added here has to pass it.
    fn grant_entry_ops(&self, handler: &str, resources: Vec<String>, ops: &[&str]) -> GrantEntry {
        GrantEntry {
            readable: true,
            handlers: PathScope::new(vec![handler.to_string()]),
            resources: PathScope::new(resources),
            operations: IdScope::new(ops.iter().map(|o| o.to_string()).collect()),
            // **`peers` is NOT the audience — it is the network dimension.**
            // V7 §5.2 matches it against
            // `target_peer = extract_peer(execute.data.uri, local_peer_id)` —
            // the peer whose namespace the request *addresses*. For a grant
            // over our own resources that is always `owner`, so populating it
            // with the audience made every named-audience share DENY with a
            // `403` that names nothing (verified: `check_permission`,
            // core-rust `core/capability/src/lib.rs`, defaults this scope to
            // `[local_peer_id]`; the inbound dispatch in
            // `core/peer/src/connection.rs` passes `target_peer = local_pid`).
            //
            // **The audience is carried by the policy key** — see
            // [`policy_key`] — which becomes the `grantee` of the token the
            // capability handler mints (`handle_request` mints with
            // `grantee: author`, and the policy table is keyed on the caller).
            // That is arch's "one minted token per member", produced by the
            // mechanism rather than hand-rolled. Q6, ruled 2026-08-17.
            //
            // Omitted rather than set to `[owner]`: absent means "the local
            // peer", which is exactly right and cannot drift if `owner` is
            // ever threaded differently.
            peers: None,
            constraints: None,
            allowances: None,
        }
    }

    /// Express today's file offer as a share — the generalization, proven by
    /// construction rather than asserted.
    ///
    /// Offers are `Public` because that is what they have always been
    /// (`debug_open_grants`, buildout item 22), so under §2.5 they publish as
    /// **`app/share/publication`**: no audience, no per-member token, pull-only,
    /// which is precisely what an open offer already was.
    ///
    /// `created_at` is a parameter rather than a `Date::now()` inside the
    /// constructor so that the codec has no clock in it and every fixture is
    /// deterministic — the same discipline `published_at` taught us when it made
    /// two runs of one publisher produce different signed heads.
    pub fn from_file_offer(offer: &FileOffer, created_at: u64) -> Self {
        Share {
            title: offer.name.clone(),
            target: ShareTarget::Blob(offer.blob),
            audience: Audience::Public,
            note: None,
            created_at,
            size: Some(offer.size),
            from: offer.from.clone(),
            unsettled: false,
            settled_at: None,
        }
    }

    /// ⭐⭐ **The offer LIST, as the share it has always implicitly been**
    /// (`B-102`, decided 2026-11-10).
    ///
    /// # The defect this closes, and why it is not a typo
    ///
    /// A blob share's grants name [`entity_sdk_convention::app_paths::share_path`] and
    /// [`entity_sdk_convention::app_paths::shares_prefix`] — where the *share manifest* lives.
    /// An offer's manifest lives at [`entity_sdk_convention::app_paths::offers_prefix`], and
    /// [`crate::file_offer::list_offers`] lists **that**. Two prefixes, one
    /// share: so every per-file share authored by the offer path grants a
    /// counterpart read of a row it has no way to discover, and
    /// `list_offers` against us answered **403** under enforcement.
    ///
    /// ⇒ **this is the product saying the true thing in its own vocabulary:**
    /// *the list of files I am offering is public.* `Audience::Public` is not a
    /// widening — it is what an offer list has been since `debug_open_grants`
    /// (`from_file_offer`'s own note says so) — and it is now **a row a person
    /// can see and take back**, which the implicit version never was.
    ///
    /// One `Prefix` share covers both halves a puller needs: `{offers_prefix}*`
    /// authorizes the listing *and* every manifest under it, and the
    /// `system/content` entry covers the chunk walk (offers and shares already
    /// share one namespace — [`crate::file_offer::NAMESPACE`]).
    ///
    /// ⚠ **The narrowing this leaves on the table, named so it is not lost:**
    /// an offer has no audience, so there is no per-peer offer list to grant
    /// per peer. The day an offer gets one, this share stops being `Public` and
    /// becomes one share per audience — and *nothing else changes*, because the
    /// reconcile recomputes the union either way.
    pub fn offer_list(owner: &str, created_at: u64) -> Self {
        Share {
            // i18n-ignore — a wire value, not a label. It travels to a
            // counterpart whose locale is not ours, so translating it at
            // authoring time would bake this session's locale into a published
            // record. A surface that wants to translate it recognises the
            // TARGET (the offers prefix), which is the fact; the title is the
            // fallback a stranger's host shows.
            title: "Offered files".to_string(),
            target: ShareTarget::Prefix(entity_sdk_convention::app_paths::offers_prefix(
                entity_sdk_convention::app_paths::CONVENTION_NS,
                owner,
            )),
            audience: Audience::Public,
            note: None,
            created_at,
            // A prefix share's size is not known without walking it (§2.2).
            size: None,
            from: owner.to_string(),
            unsettled: false,
            settled_at: None,
        }
    }

    /// ⭐⭐ **One of the person's FOLDERS, shared with named people** —
    /// `APP-CONVENTION-FILES` F-7's *share* attachment, and the first real
    /// instance of `B-9`'s rule that **privacy is a grant, not a type, a
    /// namespace or a prefix.**
    ///
    /// # Named-audience, because that is what is BUILT — not because a folder may not be public
    ///
    /// ⛔ **The system has no notion that a kind of thing must be public or
    /// must be private.** What a person shares, with whom, and on what terms is
    /// the person's, and the capability system requires nothing of a feed, a
    /// site or a folder (the operator, 2026-11-10: *"it's up to the users what
    /// they wanna share, how they wanna share it, who they wanna share it with,
    /// what their permissions and the capabilities are"*). A default is a
    /// starting position a product applies once and the person can take back;
    /// it is never a statement about what the thing IS.
    ///
    /// So this constructor takes an audience — a list of people, each with
    /// their own policy entry and their own token (§3's per-member model) —
    /// because **that is the attachment that exists.** A folder offered beyond
    /// the people granted it is `APP-CONVENTION-FILES` F-7's **publication**
    /// attachment, which is *"an explicit act, never a side effect of a write"*
    /// (§4.2a), and **we have not built it.** `B-112` owns it. ⇒ the absence of
    /// a public form here is a gap in this product, and a reader of this
    /// function must not take it as a rule about a person's files.
    ///
    /// # Why the whole MEMBER LIST, rather than one share per person
    ///
    /// [`Share::id`] is derived from the target, so every share of one folder
    /// has **one id and one manifest row**. That is not a limitation to work
    /// around — it is §2.2's shape: *the members, in authored order*, and
    /// [`policy_entries`] already turns one record into one grant per member.
    /// ⇒ sharing a folder with a second person **appends**
    /// ([`with_member`]), and stopping with one **removes**
    /// ([`without_member`]), and the reconcile writes the key that lost its last
    /// share down to the standing floor (`policy::standing_grants`) — which is what
    /// revocation consists of here.
    ///
    /// ⚠ The caller must read the **existing** row first, with an awaited read
    /// (`get_entity_async`), not the synchronous one: on the Worker arm a sync
    /// read answers from a cache mirror that seeds asynchronously (AP41), and a
    /// read-modify-write over a mirror that has not seeded would **silently
    /// un-share the folder with everybody already on the list.**
    ///
    /// `label` is the folder's own label (F-1), which travels with the folder —
    /// so using it as the title is the one thing a counterpart's host can show
    /// that the person would recognise. It is **not** an identifier (§2.2); the
    /// id is the prefix's.
    pub fn folder(
        owner: &str,
        folder_id: &str,
        label: &str,
        members: Vec<AudienceMember>,
        created_at: u64,
    ) -> Self {
        Share {
            title: label.to_string(),
            target: ShareTarget::Prefix(crate::person_files::folder_prefix(owner, folder_id)),
            audience: Audience::Direct(members),
            note: None,
            created_at,
            // A prefix share's size is not known without walking it (§2.2).
            size: None,
            from: owner.to_string(),
            unsettled: false,
            settled_at: None,
        }
    }

    /// ⭐ **F-12's choice for EVERY current member at once** — *Can edit* when
    /// `true`, *Can view* when `false`. One person's role is
    /// [`Self::with_member_versions`]; this is for a share whose members are all
    /// the same person's own peers, and for fixtures. A member added later is
    /// added as *Can view* ([`Self::with_member`]).
    ///
    /// ⛔ **A builder rather than a constructor argument, deliberately.** Every
    /// existing caller keeps the fail-closed default, so adding the capability
    /// cannot silently widen a share somebody already wrote — and the calls to
    /// this one function are the complete list a reviewer has to read to find
    /// every surface that can disclose a person's deleted files.
    ///
    /// ⚠ **Between the person's own two devices F-12 makes this a MUST rather
    /// than a choice** — keeping a folder the same *is* following its versions
    /// (F-11). What decides *own device* is the peer the person authorized as
    /// theirs (`B-107`'s dialogue; our `A-133` position), never a string the
    /// sender chose. ⇒ **that caller is not written yet**, which is why this is
    /// a builder and not a policy, and why `B-103` still owns the row.
    pub fn with_versions(&self, versions: bool) -> Share {
        let audience = match &self.audience {
            Audience::Direct(members) => Audience::Direct(
                members
                    .iter()
                    .cloned()
                    .map(|m| m.with_versions(versions))
                    .collect(),
            ),
            // A publication follows no version DAG (§2.5: pull-only, nobody to name).
            Audience::Public => Audience::Public,
        };
        Share {
            audience,
            ..self.clone()
        }
    }

    /// ⭐⭐ **One person's role** — `true` is *Can edit* (F-12's versions grant),
    /// `false` *Can view*. Nobody else's role moves. A grantee not on the share
    /// is refused rather than added: who is on it is [`Self::with_member`]'s act.
    pub fn with_member_versions(&self, grantee: &str, versions: bool) -> Result<Share, String> {
        let Audience::Direct(members) = &self.audience else {
            return Err("a publication has no members to give a role (§2.5)".into());
        };
        if !members.iter().any(|m| m.grantee == grantee) {
            return Err(format!("{grantee} is not on this share")); // i18n-ignore — a diagnostic
        }
        let members = members
            .iter()
            .cloned()
            .map(|m| {
                if m.grantee == grantee {
                    m.with_versions(versions)
                } else {
                    m
                }
            })
            .collect();
        Ok(Share {
            audience: Audience::Direct(members),
            ..self.clone()
        })
    }

    /// Can `grantee` follow this folder's versions — are they *Can edit*?
    /// `false` for anyone not on it, and for every reader of a publication.
    pub fn versions_for(&self, grantee: &str) -> bool {
        match &self.audience {
            Audience::Direct(members) => members.iter().any(|m| m.grantee == grantee && m.versions),
            Audience::Public => false,
        }
    }

    /// The same share, saying whether the sharer has conflicts open on it
    /// ([`Self::unsettled`]).
    pub fn with_unsettled(&self, unsettled: bool) -> Share {
        Share {
            unsettled,
            ..self.clone()
        }
    }

    /// The same share, saying its conflicts are settled as of `head`
    /// ([`Self::settled_at`]); `None` while they are open.
    pub fn with_settled_at(&self, head: Option<entity_hash::Hash>) -> Share {
        Share {
            settled_at: head,
            ..self.clone()
        }
    }

    /// The id `owner`'s share of its folder `folder_id` is published under —
    /// derived as [`Self::folder`] derives it, so a follower can read the one
    /// record without listing.
    pub fn folder_share_id(owner: &str, folder_id: &str) -> String {
        Share::folder(owner, folder_id, "", Vec::new(), 0).id()
    }

    /// Add a grantee to this share's audience, **idempotently** — the same peer
    /// twice is one member, because `policy_entries` keys by grantee and a
    /// duplicate would author one key twice and say nothing new.
    ///
    /// ⛔ A **publication** has no audience to add to (§2.5: no members, nobody
    /// to enumerate), so this refuses rather than quietly converting one into a
    /// record — the conversion would change the entity *type* on the wire and
    /// narrow who may read it from *anyone* to *this one peer*.
    pub fn with_member(&self, grantee: &str, added_at: u64) -> Result<Share, String> {
        let Audience::Direct(members) = &self.audience else {
            return Err("a publication has no audience to add to (§2.5)".into());
        };
        let mut members = members.clone();
        if !members.iter().any(|m| m.grantee == grantee) {
            members.push(AudienceMember::direct(grantee, added_at));
        }
        Ok(Share {
            audience: Audience::Direct(members),
            ..self.clone()
        })
    }

    /// Remove a grantee. The result may have **no members**, which is
    /// `Audience::is_self_only` — *an authored share with nobody on it*, and
    /// **not** public (`SHARE-7`). A caller that means *stop sharing entirely*
    /// withdraws the row instead.
    pub fn without_member(&self, grantee: &str) -> Result<Share, String> {
        let Audience::Direct(members) = &self.audience else {
            return Err("a publication has no audience to remove from (§2.5)".into());
        };
        let members: Vec<AudienceMember> = members
            .iter()
            .filter(|m| m.grantee != grantee)
            .cloned()
            .collect();
        Ok(Share {
            audience: Audience::Direct(members),
            ..self.clone()
        })
    }

    /// Who this share names, in authored order. Empty for a publication **and**
    /// for a self-only record — the two are different facts and
    /// [`Audience::is_self_only`] is what tells them apart.
    pub fn grantees(&self) -> Vec<&str> {
        match &self.audience {
            Audience::Public => Vec::new(),
            Audience::Direct(members) => members.iter().map(|m| m.grantee.as_str()).collect(),
        }
    }

    /// ⭐⭐ **My feed, public** — the share that makes *follow somebody and read
    /// their posts* work under enforcement (`B-110`, the operator's call on
    /// 2026-11-10).
    ///
    /// # Why `Public`, stated because it is a disclosure default
    ///
    /// A live feed read requires the author to grant the reader the feed prefix;
    /// since `I-1` a peer following another peer's feed gets **403**, and no
    /// product act authored the grant — the only thing that ever did was a test
    /// helper, whose own note says a gate that authors its own grant proves
    /// nothing about the product.
    ///
    /// The three candidates were a per-peer *share my feed*, *implied by
    /// accepting a follow* (which we cannot see: a follow is one-sided and
    /// ungated by design, `B-17`), and this one. **The operator ruled:** a feed
    /// and a content site are *designed to be public browsable*, the capability
    /// system does not require that of them, and which of their things a person
    /// exposes is the person's to decide. ⇒ public is the honest default for a
    /// thing called a feed, and the decision is **a row a person can see and
    /// take back** in the Sharing window, which is what makes shipping a
    /// default safe at all.
    ///
    /// ⛔ **The default is applied ONCE**, and a person who turns it off is not
    /// overruled on the next post — `domain::feed::feed_disclosure` (the app) owns that, and
    /// *is my feed public* is derived from the share set rather than stored a
    /// second time.
    ///
    /// ⚠ `Audience::Public` files the grant under `default`, the fallback key —
    /// so `SHARE-10`'s hazard applies and is handled where it already is
    /// (`union_request_baseline`): we never write that key narrower than the
    /// deployment already intends.
    pub fn feed(owner: &str, created_at: u64) -> Self {
        Share {
            // i18n-ignore — a wire value, as in `offer_list`: it travels to a
            // counterpart whose locale is not ours. A surface that wants to
            // translate it recognises the TARGET, which is the fact.
            title: "My feed".to_string(),
            target: ShareTarget::Prefix(entity_sdk_convention::feed::feed_prefix(owner)),
            audience: Audience::Public,
            note: None,
            created_at,
            // A prefix share's size is not known without walking it (§2.2).
            size: None,
            from: owner.to_string(),
            unsettled: false,
            settled_at: None,
        }
    }

    /// ⭐⭐ **One side of a conversation** — the share that makes chat work
    /// between two peers under enforcement.
    ///
    /// A conversation is a set of per-author, append-only message logs
    /// (`views::chat::model`), and each participant reads *the others'* logs out
    /// of the others' trees. So **a conversation is two shares, one each way**,
    /// and this is one of them: *you may read, and watch, the messages I write
    /// in this room.*
    ///
    /// `Audience::peer(other)` rather than `Public` because that is what a 1:1
    /// is: the policy key is the other participant, and nobody else is granted
    /// anything. The watch half comes from [`Share::grants`]' `system/subscription`
    /// entry (`A-130`) — without it the delivery pipeline's `subscribe_at` is
    /// refused `403` and the only road left is the poll.
    ///
    /// ⚠ **There is no callback half, deliberately** (`B-191`). *You may ask
    /// me for notifications* is a read and a share expresses it; the delivery
    /// is authorized by the deliver token the subscriber mints (deliver-token
    /// DRAFT 2), so *you may dispatch `receive` at me* is granted to nobody.
    pub fn conversation(owner: &str, conversation_id: &str, other: &str, created_at: u64) -> Self {
        Share {
            // i18n-ignore — a wire value, as in `offer_list`. The room's id is
            // the fact a surface renders from.
            title: format!("conversation {conversation_id}"),
            target: ShareTarget::Prefix(
                entity_sdk_convention::app_paths::conversation_messages_prefix(
                    owner,
                    conversation_id,
                ),
            ),
            audience: Audience::peer(other.to_string(), created_at),
            note: None,
            created_at,
            size: None,
            from: owner.to_string(),
            unsettled: false,
            settled_at: None,
        }
    }
}

// The module, by concern (`AUDIT-2026-11-25-a` §1b item 10: 4,390 lines in one file). The types
// above are the share; each file below re-exports into this one, so every `crate::domain::share::X`
// path is unchanged.
pub mod codec;

pub mod conversation;

pub mod policy;

pub mod reconcile;

pub use codec::*;
pub use policy::*;
pub use reconcile::*;

/// The share at `path` under `publisher`'s shares prefix, decoded — `None` for a
/// non-share (debug) or an undecodable one (warn). A share that will not decode
/// is a share whose policy a reconcile is about to omit, so it is said, never
/// swallowed. One body for both readers of the share set.
pub fn share_at(path: &str, entity: &Entity, publisher: &str) -> Option<Share> {
    // The publisher is the namespace just read, which is what makes it a fact
    // rather than a claim (§4).
    match decode_share(entity, publisher) {
        Ok(share) => Some(share),
        Err(ShareDecodeError::NotAShare { entity_type }) => {
            tracing::debug!(path, entity_type = %entity_type, "shares: skipping a non-share entity under the shares prefix");
            None
        }
        Err(e) => {
            tracing::warn!(path, error = %e, "shares: undecodable");
            None
        }
    }
}

/// The share id a listing entry names: one level under `prefix`, never nested.
pub fn listed_share_id<'p>(prefix: &str, path: &'p str) -> Option<&'p str> {
    path.strip_prefix(prefix)
        .filter(|id| !id.is_empty() && !id.contains('/'))
}

/// Sorted by title, then id: tree order is by content hash, so a list in it
/// reshuffles under the cursor when one is added.
pub fn sort_shares(shares: &mut [Share]) {
    shares.sort_by(|a, b| a.title.cmp(&b.title).then(a.id().cmp(&b.id())));
}
