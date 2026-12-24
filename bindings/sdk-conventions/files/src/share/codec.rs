//! The share record on the wire: `app/share/record` and its audience entries, encoded and
//! decoded (the decoder is total — a counterpart lists this on our tree).

use super::*;

/// A tree prefix reduced to one safe path segment. Lowercase; every run of
/// non-alphanumerics collapses to a single hyphen. Same shape as
/// `entity-workbench-go`'s `sanitizeChainSlug`, deliberately — the two need to
/// agree if a share is ever to be named the same way on both sides.
pub(super) fn slug(prefix: &str) -> String {
    let mut out = String::new();
    let mut last_hyphen = true;
    for c in prefix.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            last_hyphen = false;
        } else if !last_hyphen {
            out.push('-');
            last_hyphen = true;
        }
    }
    out.trim_matches('-').to_string()
}

// ---------------------------------------------------------------------------
// Manifest codec
// ---------------------------------------------------------------------------
/// Why a share entity could not be read.
///
/// Three facts, kept apart on purpose (AP40). *"That is not a share"* is
/// ordinary — the shares prefix is ours, but a decoder is also the thing a
/// mirrored foreign subtree meets. *"That is a share and its body is broken"*
/// is a publisher bug worth a warning. *"That is a well-formed body its own type
/// forbids"* is the third, and it is the one SHARE-8 exists to make loud:
/// collapsing it into `Malformed` would report a deliberate schema violation as
/// a corrupt byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareDecodeError {
    /// Neither share type.
    NotAShare { entity_type: String },
    /// The right type, but the body is unreadable or a required field is
    /// missing or ill-typed.
    Malformed(&'static str),
    /// The right type, a readable body, and the body contradicts the schema
    /// that type stands for.
    InvalidForType(&'static str),
}

impl std::fmt::Display for ShareDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ShareDecodeError::NotAShare { entity_type } => {
                write!(f, "not a share entity: {entity_type}")
            }
            ShareDecodeError::Malformed(what) => write!(f, "malformed share: {what}"),
            ShareDecodeError::InvalidForType(what) => write!(f, "invalid for its type: {what}"),
        }
    }
}

/// §2.2's `share-target`, tagged.
pub(super) fn target_value(target: &ShareTarget) -> Value {
    match target {
        ShareTarget::Blob(h) => Value::Map(vec![
            (text("tag"), text("blob")),
            // `content-hash = bstr`, SELF-DESCRIBING: `Hash::to_bytes` emits
            // the format-code varint followed by the digest, and the digest
            // length follows the code. Never a fixed 32 bytes — SHARE-5 is the
            // vector, and baking a width re-locks the cage the hash-agility arc
            // removed.
            (text("hash"), ecf_bytes(h.to_bytes())),
        ]),
        ShareTarget::Prefix(p) => Value::Map(vec![
            (text("tag"), text("prefix")),
            (text("path"), text(p.clone())),
        ]),
    }
}

pub(super) fn decode_target(v: &Value) -> Result<ShareTarget, ShareDecodeError> {
    let map = v
        .as_map()
        .ok_or(ShareDecodeError::Malformed("target is not a map"))?;
    let field = |name: &str| {
        map.iter()
            .find(|(k, _)| k.as_text() == Some(name))
            .map(|(_, v)| v)
    };
    let tag = field("tag")
        .and_then(|v| v.as_text())
        .ok_or(ShareDecodeError::Malformed("target has no tag"))?;
    match tag {
        "blob" => {
            let bytes = field("hash")
                .and_then(|v| v.as_bytes())
                .ok_or(ShareDecodeError::Malformed("blob target has no hash"))?;
            let hash = Hash::from_bytes(bytes)
                .map_err(|_| ShareDecodeError::Malformed("blob target hash is not a hash"))?;
            Ok(ShareTarget::Blob(hash))
        }
        "prefix" => {
            let path = field("path")
                .and_then(|v| v.as_text())
                .ok_or(ShareDecodeError::Malformed("prefix target has no path"))?;
            Ok(ShareTarget::Prefix(path.to_string()))
        }
        // A tag we do not know is NOT survivable: the target is what the grant
        // is derived from, so rendering a share whose extent we cannot compute
        // would be showing a row we could not honour.
        _ => Err(ShareDecodeError::Malformed("unknown target tag")),
    }
}

/// §2.3's `app/share/audience-entry`, carried inline as an entity-shaped map.
pub fn audience_entry_value(member: &AudienceMember) -> Value {
    let mut data = vec![(text("grantee"), text(member.grantee.clone()))];
    if let Some(via) = member.via {
        data.push((text("via"), text(via.as_token())));
    }
    data.push((text("added_at"), uinteger(member.added_at)));
    // *Can edit* (11-29 (b)): emitted ONLY when true — absent is *Can view*,
    // and every fixture without it keeps its bytes.
    if member.versions {
        data.push((text("versions"), Value::Bool(true)));
    }
    Value::Map(vec![
        (text("type"), text(AUDIENCE_ENTRY_TYPE)),
        (text("data"), Value::Map(data)),
    ])
}

/// One malformed member fails the **whole** record rather than yielding a short
/// audience. A partial audience is not a smaller truth: it either under-reports
/// who was granted access or over-reports it, and both directions author the
/// wrong policy. Same rule the window index already runs on.
pub(super) fn decode_audience_entry(v: &Value) -> Result<AudienceMember, ShareDecodeError> {
    let outer = v
        .as_map()
        .ok_or(ShareDecodeError::Malformed("audience entry is not a map"))?;
    let field = |m: &[(Value, Value)], name: &str| {
        m.iter()
            .find(|(k, _)| k.as_text() == Some(name))
            .map(|(_, v)| v.clone())
    };
    let ty = field(outer, "type")
        .and_then(|v| v.as_text().map(str::to_string))
        .ok_or(ShareDecodeError::Malformed("audience entry has no type"))?;
    if ty != AUDIENCE_ENTRY_TYPE {
        return Err(ShareDecodeError::Malformed(
            "audience entry is not an app/share/audience-entry",
        ));
    }
    let data =
        field(outer, "data").ok_or(ShareDecodeError::Malformed("audience entry has no data"))?;
    let data = data.as_map().ok_or(ShareDecodeError::Malformed(
        "audience entry data is not a map",
    ))?;
    let grantee = field(data, "grantee")
        .and_then(|v| v.as_text().map(str::to_string))
        .ok_or(ShareDecodeError::Malformed("audience entry has no grantee"))?;
    if grantee.is_empty() {
        return Err(ShareDecodeError::Malformed(
            "audience entry grantee is empty",
        ));
    }
    let via = field(data, "via").and_then(|v| v.as_text().and_then(AudienceOrigin::from_token));
    let added_at = field(data, "added_at")
        .and_then(|v| v.as_integer())
        .and_then(|i| u64::try_from(i128::from(i)).ok())
        .unwrap_or(0);
    // Anything but the boolean `true` is *Can view*: the one direction a
    // malformed value must never take is *grant the versions*.
    let versions = field(data, "versions")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    Ok(AudienceMember {
        grantee,
        via,
        added_at,
        versions,
    })
}

/// Encode a share as its entity — **`app/share/record` or
/// `app/share/publication`, decided by the audience** (§2.5).
///
/// Emits the declared fields and nothing else. See the module doc on why an
/// extension field would be interoperable and still wrong: SHARE-1/SHARE-2
/// assert byte-stability across implementations, and an encoder that always
/// adds a key of its own can never reproduce a joint fixture's bytes.
///
/// `to_ecf` canonicalizes map key order (length, then lexical) and the encoder
/// gets no say, so the order the fields are pushed here is not the order on the
/// wire — and must not be relied on by any test that means to pin the schema.
pub fn share_entity(share: &Share) -> Result<Entity, String> {
    let mut fields = vec![
        (text("title"), text(share.title.clone())),
        (text("target"), target_value(&share.target)),
    ];
    if let Audience::Direct(members) = &share.audience {
        fields.push((
            text("audience"),
            Value::Array(members.iter().map(audience_entry_value).collect()),
        ));
    }
    if let Some(note) = &share.note {
        fields.push((text("note"), text(note.clone())));
    }
    fields.push((text("created_at"), uinteger(share.created_at)));
    // F-12's versions grant is each member's, on their `audience-entry`, and
    // the record carries no `versions` of its own: arch ruled the record-level
    // field dropped (`-12-03-b` A-29c-2), because a second spelling of one
    // grant at a wider scope is what widened every viewer.
    if share.unsettled {
        fields.push((text("unsettled"), Value::Bool(true)));
    } else if let Some(head) = &share.settled_at {
        fields.push((text("settled_at"), Value::Bytes(head.to_bytes().to_vec())));
    }

    Entity::new(share.audience.entity_type(), to_ecf(&Value::Map(fields)))
        .map_err(|e| format!("share entity: {e}"))
}

/// Decode a share entity. A stranger's tree is untrusted input, so this never
/// panics and never half-fills a share.
///
/// **`publisher` comes from the namespace, not the body** — see the module doc.
/// §4 requires a mirrored share to sit at `/{publisher}/…` verbatim, so the
/// caller always has it, and taking it as an argument removes a field a
/// stranger could have lied in.
///
/// Two refusals worth knowing:
///
/// - **A publication carrying an `audience` is refused** (§2.5, SHARE-8). §2.6
///   would otherwise have us skip it silently as an unknown field, which is
///   exactly how the one shape this type exists to exclude would get laundered
///   into an ordinary-looking row.
/// - **An empty `audience` on a record decodes to self-only, never public**
///   (§2.2, SHARE-7). It is the same value the type carries for *authored, no
///   members yet*, and it is the intuitive-and-wrong reading that vector names.
pub fn decode_share(entity: &Entity, publisher: &str) -> Result<Share, ShareDecodeError> {
    let is_publication = match entity.entity_type.as_str() {
        SHARE_RECORD_TYPE => false,
        SHARE_PUBLICATION_TYPE => true,
        other => {
            return Err(ShareDecodeError::NotAShare {
                entity_type: other.to_string(),
            })
        }
    };

    let value: Value = ciborium::from_reader(entity.data.as_slice())
        .map_err(|_| ShareDecodeError::Malformed("body is not CBOR"))?;
    let map = value
        .as_map()
        .ok_or(ShareDecodeError::Malformed("body is not a map"))?;
    let field = |name: &str| {
        map.iter()
            .find(|(k, _)| k.as_text() == Some(name))
            .map(|(_, v)| v)
    };

    let title = field("title")
        .and_then(|v| v.as_text().map(str::to_string))
        .ok_or(ShareDecodeError::Malformed("no title"))?;
    let target = decode_target(field("target").ok_or(ShareDecodeError::Malformed("no target"))?)?;
    let note = field("note").and_then(|v| v.as_text().map(str::to_string));
    let created_at = field("created_at")
        .and_then(|v| v.as_integer())
        .and_then(|i| u64::try_from(i128::from(i)).ok())
        .ok_or(ShareDecodeError::Malformed("no created_at"))?;

    let audience = match (is_publication, field("audience")) {
        (true, Some(_)) => {
            return Err(ShareDecodeError::InvalidForType(
                "an app/share/publication must not carry an audience",
            ))
        }
        (true, None) => Audience::Public,
        (false, Some(v)) => {
            let items = v
                .as_array()
                .ok_or(ShareDecodeError::Malformed("audience is not an array"))?;
            Audience::Direct(
                items
                    .iter()
                    .map(decode_audience_entry)
                    .collect::<Result<Vec<_>, _>>()?,
            )
        }
        // §2.2 lists `audience` as required. An absent one is read as the same
        // state an empty one names — self-only — rather than refused, because
        // the fail-closed direction here is the one that shows the row to
        // nobody, and refusing outright would drop a publisher's own share off
        // their own listing over a field that carries no members either way.
        (false, None) => Audience::self_only(),
    };

    // F-12. ⛔ A record-level `versions` is IGNORED (`-12-03-b` A-29c-2): the
    // grant is read off each member's entry and nowhere else, so a record-level
    // `true` widens nobody. Ignoring it is the fail-closed direction.
    let unsettled = field("unsettled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    // Anything but a hash is no stamp: the carry it gates then does not happen.
    let settled_at = field("settled_at")
        .and_then(|v| v.as_bytes())
        .and_then(|b| entity_hash::Hash::from_bytes(b).ok())
        .filter(|_| !unsettled);

    Ok(Share {
        title,
        target,
        audience,
        note,
        created_at,
        // Never on the wire. See the struct's field docs.
        size: None,
        from: publisher.to_string(),
        unsettled,
        settled_at,
    })
}
