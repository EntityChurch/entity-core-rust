//! ⭐ **`app/keep` `keep` / `drop`** (keeping §8.4): the one operation that writes and withdraws a keep
//! declaration, on the keeper.
//!
//! - **The resource is the declaration's own path**, `/{keeper}/keeps/{kind}/{subject}/{from}`, so
//!   the grant the kernel checked is the pairing asked for. Path and params must agree: `400`.
//! - **The kind must be one this keeper registers** ([`KindRule`]): `400 invalid_params` otherwise,
//!   and nothing is written.
//! - **A caller's capability must cover every operation the kind's pass performs here** (§8.5's
//!   column, the rule's [`Need`]s), judged by the core's own `check_caller_path`: `403
//!   capability_denied` otherwise, the same whether or not the subject is held, and nothing written.
//!   A kind that binds a copy needs `put` where its pass binds (§9.2): a grant to call `keep` admits
//!   the call and does not carry the pass.
//! - **The capability is the declaration's `authority`**, kept in the content store with the chain
//!   that came with it. **The keeper's own act** (a peer-root dispatch) names a root capability the
//!   keeper issues itself over the same needs (§9.3, core §5.5's root form), so every reader resolves
//!   `authority` one way. A second `keep` of the same path replaces `authority` and nothing else, and
//!   the keeper's own repeat names the root it already issued.
//! - ⭐ **Only what this operation wrote arms** (§8.4, §9.4, `KEEP-ONE-2`/`-7`): `keep` sets the
//!   declaration's mark ([`crate::marks`]), held outside the tree, and `drop` releases it before the
//!   record goes. A tree `put` can plant or re-bind a record; it cannot set a mark.
//!
//! ⚠ **Interim, as `app/builds` `build`'s is.** §7.1 runs every pass under the armed capability. The
//! kernel's in-process road does not yet carry an armed principal's entries (browser-rust BR-17e-2),
//! so a pass runs as the keeper's own act, and this door is where the caller's capability is judged.

use std::sync::{Arc, Weak};

use entity_capability::{
    check_caller_path, resolve_granter_peer_id, GrantEntry, IdScope, PathScope,
};
use entity_ecf::{text, to_ecf, Value};
use entity_entity::Entity;
use entity_handler::{
    error_entity, require_single_resource_path, ActAuthority, HandlerContext, HandlerResult,
    STATUS_BAD_REQUEST, STATUS_INTERNAL_ERROR,
};
use entity_hash::Hash;
use entity_sdk::register_handler::{HandlerBody, HandlerSpec, OperationSpec, RegisteredHandler};
use entity_sdk::PeerContext;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_dispatch::error::DispatchError;
use entity_sdk_dispatch::op_error::OpError;

use crate::marks::{self, MarkStore, Marks};
use crate::record::{valid_kind, valid_segment, Declaration};

/// Where the handler is bound: `/{keeper}/app/keep`.
pub const PATTERN: &str = "app/keep";
/// Write or re-arm a declaration.
pub const OP_KEEP: &str = "keep";
/// Withdraw one.
pub const OP_DROP: &str = "drop";

pub(crate) const KEEP_TYPE: &str = "app/keep/keep";
const KEPT_TYPE: &str = "app/keep/kept";
pub(crate) const DROP_TYPE: &str = "app/keep/drop";
const DROPPED_TYPE: &str = "app/keep/dropped";

const STATUS_FORBIDDEN: u32 = 403;

/// One operation a kind's pass performs at the keeper (§8.5), which `keep` checks the caller covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Need {
    pub handler: String,
    pub operation: String,
    /// An absolute path in the keeper's tree; a trailing `*` covers what is beneath.
    pub resource: String,
}

/// A kind this keeper keeps, and what its pass does here for `(keeper, subject, from)`.
#[derive(Clone, Copy)]
pub struct KindRule {
    pub kind: &'static str,
    /// What one subject's pass does here: every one is checked at `keep`.
    pub needs: fn(keeper: &str, subject: &str, from: &str) -> Vec<Need>,
    /// Every need of the kind, any subject: the ceiling the door judges a caller under (the
    /// handler's internal scope). Each need [`Self::needs`] answers falls within one of these.
    pub scope: fn(keeper: &str) -> Vec<Need>,
}

/// What a `keep` or `drop` names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Ask {
    pub kind: String,
    pub subject: String,
    pub from: String,
    pub via: Option<String>,
}

/// `keep`/`drop` params: `{kind, subject, from, ? via}`.
pub(crate) fn params(
    ty: &str,
    kind: &str,
    subject: &str,
    from: &str,
    via: Option<&str>,
) -> Result<Entity, String> {
    let mut m = Vec::with_capacity(4);
    if let Some(via) = via {
        m.push((text("via"), text(via.to_string())));
    }
    m.push((text("from"), text(from.to_string())));
    m.push((text("kind"), text(kind.to_string())));
    m.push((text("subject"), text(subject.to_string())));
    Entity::new(ty, to_ecf(&Value::Map(m))).map_err(|e| format!("{ty}: {e}"))
}

fn decode(e: &Entity, ty: &str) -> Result<Ask, String> {
    if e.entity_type != ty {
        return Err(format!("expected {ty}, got {}", e.entity_type));
    }
    let value: Value =
        ciborium::from_reader(e.data.as_slice()).map_err(|e| format!("cbor: {e}"))?;
    let Value::Map(map) = &value else {
        return Err(format!("{ty} is a map"));
    };
    let get = |k: &str| {
        map.iter()
            .find(|(key, _)| matches!(key, Value::Text(t) if t == k))
            .and_then(|(_, v)| match v {
                Value::Text(t) => Some(t.clone()),
                _ => None,
            })
    };
    let ask = Ask {
        kind: get("kind").ok_or_else(|| format!("{ty} has no `kind`"))?,
        subject: get("subject").ok_or_else(|| format!("{ty} has no `subject`"))?,
        from: get("from").ok_or_else(|| format!("{ty} has no `from`"))?,
        via: get("via"),
    };
    if !valid_kind(&ask.kind) || !valid_segment(&ask.subject) || !valid_segment(&ask.from) {
        return Err("kind, subject and from are each one path segment".into());
    }
    Ok(ask)
}

/// Who asked, read before the body's first await.
enum Asker {
    Keeper,
    Caller {
        token: Box<entity_capability::CapabilityToken>,
        granter: Option<String>,
        ceiling: Option<entity_capability::ServeBound>,
        hash: Option<Hash>,
        chain: Vec<Entity>,
    },
    Nobody,
}

impl Asker {
    fn of(ctx: &HandlerContext, me: &str) -> Asker {
        if !ctx.readable_is_judged() {
            return Asker::Keeper;
        }
        match ctx.act_authority() {
            ActAuthority::PeerOwnAct => Asker::Keeper,
            ActAuthority::Caller { capability, .. } => Asker::Caller {
                token: Box::new(capability.clone()),
                granter: resolve_granter_peer_id(&capability.granter, me, |h| ctx.included.get(h)),
                ceiling: ctx.serve_bound.clone(),
                hash: ctx.capability_hash,
                chain: ctx.included.values().cloned().collect(),
            },
            _ => Asker::Nobody,
        }
    }
}

/// Register `app/keep` on the keeper, keeping `kinds`. **Hold the handle for the peer's lifetime.**
/// `store`: where the marks survive a restart ([`MarkStore`]); `None` keeps them in memory, and after a
/// restart nothing arms until it is kept again (§9.4).
pub async fn install_on(
    ctx: &Arc<PeerContext>,
    kinds: Vec<KindRule>,
    store: Option<Arc<dyn MarkStore>>,
) -> Result<RegisteredHandler, OpError> {
    let marks = marks::of(ctx.peer_id());
    if let Some(store) = store {
        marks.attach(store).map_err(|e| {
            OpError::Dispatch(DispatchError::Peer {
                status: None,
                code: None,
                text: format!("app/keep marks: {e}"),
            })
        })?;
    }
    let spec = HandlerSpec::new(
        PATTERN,
        "keep",
        vec![
            OperationSpec::new(OP_KEEP)
                .with_input(KEEP_TYPE)
                .with_output(KEPT_TYPE),
            OperationSpec::new(OP_DROP)
                .with_input(DROP_TYPE)
                .with_output(DROPPED_TYPE),
        ],
    )
    .with_description(
        "keep a subject current from a source, or stop: the one keep declaration (keeping §8)",
    )
    // What the door may judge a caller against: every kind's needs, any subject.
    .with_internal_scope(
        kinds
            .iter()
            .flat_map(|k| (k.scope)(ctx.peer_id()))
            .map(|n| GrantEntry {
                readable: true,
                handlers: PathScope::new(vec![n.handler]),
                resources: PathScope::new(vec![n.resource]),
                operations: IdScope::new(vec![n.operation]),
                peers: None,
                constraints: None,
                allowances: None,
            })
            .collect(),
    );
    ctx.register_handler(spec, body(Arc::downgrade(ctx), Arc::new(kinds), marks))
        .await
        .map_err(|e| {
            OpError::Dispatch(DispatchError::Peer {
                status: None,
                code: None,
                text: format!("app/keep handler: {e}"),
            })
        })
}

fn body(peer: Weak<PeerContext>, kinds: Arc<Vec<KindRule>>, marks: Marks) -> HandlerBody {
    Arc::new(move |hctx: &HandlerContext| {
        let peer = peer.upgrade();
        let me = peer
            .as_ref()
            .map(|p| p.peer_id().to_string())
            .unwrap_or_default();
        let path = require_single_resource_path(
            hctx.resource_target.as_ref(),
            &me,
            "app/keep (the declaration's path)",
        );
        let op = hctx.operation.clone();
        let ask = match op.as_str() {
            OP_KEEP => decode(&hctx.params, KEEP_TYPE),
            OP_DROP => decode(&hctx.params, DROP_TYPE),
            other => Err(format!("app/keep has no operation `{other}`")),
        };
        let asker = Asker::of(hctx, &me);
        let (kinds, marks) = (kinds.clone(), marks.clone());
        Box::pin(async move {
            let Some(peer) = peer else {
                return Ok(refuse(
                    STATUS_INTERNAL_ERROR,
                    "internal_error",
                    "the peer is gone",
                ));
            };
            let path = match path {
                Ok(p) => p,
                Err(refused) => return Ok(refused),
            };
            let ask = match ask {
                Ok(a) => a,
                Err(why) => return Ok(refuse(STATUS_BAD_REQUEST, "invalid_params", &why)),
            };
            Ok(run(&peer, &kinds, &marks, &path, &op, ask, asker).await)
        })
    })
}

async fn run(
    peer: &Arc<PeerContext>,
    kinds: &[KindRule],
    marks: &Marks,
    path: &str,
    op: &str,
    ask: Ask,
    asker: Asker,
) -> HandlerResult {
    let me = peer.peer_id().to_string();
    if path != crate::record::declaration_path(&me, &ask.kind, &ask.subject, &ask.from) {
        return refuse(
            STATUS_BAD_REQUEST,
            "invalid_path",
            "the resource must be this keeper's declaration for the kind, subject and source asked for",
        );
    }
    let Some(rule) = kinds.iter().find(|k| k.kind == ask.kind) else {
        return refuse(
            STATUS_BAD_REQUEST,
            "invalid_params",
            &format!("this peer keeps no kind `{}`", ask.kind),
        );
    };
    // The door: the same answer whether or not the subject is held, before anything is read.
    let needs = (rule.needs)(&me, &ask.subject, &ask.from);
    if let Err(why) = door(&asker, &me, &needs) {
        return refuse(STATUS_FORBIDDEN, "capability_denied", &why);
    }
    let dispatch = DispatchHandle::Direct(peer.clone());
    let held = match dispatch.load_at(path).await {
        Ok(Some(e)) => Declaration::at(&me, path, &e)
            .ok()
            .map(|d| (d, e.content_hash)),
        _ => None,
    };
    match op {
        OP_KEEP => {
            let authority = match &asker {
                Asker::Caller { hash: Some(h), .. } => *h,
                _ => match own_root(peer, &dispatch, held.as_ref().map(|(d, _)| d), path, needs)
                    .await
                {
                    Ok(h) => h,
                    Err(why) => return refuse(STATUS_INTERNAL_ERROR, "internal_error", &why),
                },
            };
            keep(&dispatch, marks, path, ask, authority, &asker, held).await
        }
        _ => drop_it(&dispatch, marks, path, ask, held.map(|(_, h)| h)).await,
    }
}

/// ⛔ **The door**: a caller's capability must cover every need of the kind's pass. The keeper's own
/// act has nothing to check.
fn door(asker: &Asker, me: &str, needs: &[Need]) -> Result<(), String> {
    match asker {
        Asker::Keeper => Ok(()),
        Asker::Nobody => Err("app/keep: no authority asked".into()),
        Asker::Caller {
            token,
            granter,
            ceiling,
            hash,
            ..
        } => {
            if hash.is_none() {
                return Err("app/keep: the caller presented no capability to arm".into());
            }
            // A kind with no needs beyond `keep` itself: the grant the kernel checked is the authority.
            if needs.is_empty() {
                return Ok(());
            }
            let (Some(granter), Some(ceiling)) = (granter.as_deref(), ceiling.as_ref()) else {
                return Err("app/keep: the caller's capability cannot be judged here".into());
            };
            for n in needs {
                if !check_caller_path(
                    &n.operation,
                    &n.resource,
                    token,
                    ceiling,
                    &n.handler,
                    me,
                    granter,
                ) {
                    return Err(format!(
                        "you may not {} {} at {}",
                        n.operation, n.resource, n.handler
                    ));
                }
            }
            Ok(())
        }
    }
}

/// ⭐ **The keeper's own keep names a root capability it issues itself** (§9.3): granter and grantee
/// the keeper, no parent, over the pass's needs and this declaration. A repeat names the root it
/// already issued, so keeping twice binds one record.
async fn own_root(
    peer: &PeerContext,
    dispatch: &DispatchHandle,
    held: Option<&Declaration>,
    path: &str,
    needs: Vec<Need>,
) -> Result<Hash, String> {
    let me = identity(peer)?;
    if let Some(d) = held {
        let own = dispatch
            .content_get(&d.authority)
            .and_then(|e| entity_capability::CapabilityToken::from_entity(&e).ok())
            .is_some_and(|t| {
                t.parent.is_none()
                    && t.grantee == me
                    && matches!(t.granter, entity_capability::Granter::Single(g) if g == me)
            });
        if own {
            return Ok(d.authority);
        }
    }
    let mut grants: Vec<GrantEntry> = needs.into_iter().map(entry_of).collect();
    grants.push(entry_of(Need {
        handler: PATTERN.into(),
        operation: OP_KEEP.into(),
        resource: path.to_string(),
    }));
    peer.mint_chain_capability_async(grants)
        .await
        .map(|e| e.content_hash)
        .map_err(|e| format!("the keeper's own authority was not issued: {e}"))
}

fn entry_of(n: Need) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![n.handler]),
        resources: PathScope::new(vec![n.resource]),
        operations: IdScope::new(vec![n.operation]),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

/// The keeper's identity hash, from its own key.
fn identity(peer: &PeerContext) -> Result<Hash, String> {
    let key: [u8; 32] = peer
        .public_key_bytes()
        .try_into()
        .map_err(|_| "this peer's key is not an Ed25519 key".to_string())?;
    entity_crypto::peer_identity_hash(&key).map_err(|e| e.to_string())
}

async fn keep(
    dispatch: &DispatchHandle,
    marks: &Marks,
    path: &str,
    ask: Ask,
    authority: Hash,
    asker: &Asker,
    held: Option<(Declaration, Hash)>,
) -> HandlerResult {
    // The capability and its chain, kept for as long as the declaration names it.
    if let Asker::Caller { chain, .. } = asker {
        for e in chain {
            if let Err(why) = dispatch.content_put_kept(e.clone()).await {
                return refuse(STATUS_INTERNAL_ERROR, "storage_error", &why);
            }
        }
    }
    // A keep of the same path replaces `authority` and changes nothing else.
    let (declaration, old) = match held {
        Some((d, old)) => (Declaration { authority, ..d }, Some(old)),
        None => (
            Declaration {
                kind: ask.kind.clone(),
                subject: ask.subject.clone(),
                from: ask.from.clone(),
                authority,
                via: ask.via.clone(),
                since: now_ms(),
            },
            None,
        ),
    };
    let entity = match declaration.to_entity() {
        Ok(e) => e,
        Err(why) => return refuse(STATUS_INTERNAL_ERROR, "internal_error", &why),
    };
    let hash = entity.content_hash;
    // The record first: a mark for bytes not bound yet would arm nothing anyway, and a record not
    // marked arms nothing.
    if let Err(e) = dispatch.put(path.to_string(), entity).await {
        return refuse(
            STATUS_INTERNAL_ERROR,
            "storage_error",
            &format!("the keep was not recorded: {e}"),
        );
    }
    if let Err(why) = marks.set(hash, old.filter(|o| *o != hash)) {
        return refuse(
            STATUS_INTERNAL_ERROR,
            "storage_error",
            &format!("the keep was not marked: {why}"),
        );
    }
    answer(KEPT_TYPE, &ask)
}

async fn drop_it(
    dispatch: &DispatchHandle,
    marks: &Marks,
    path: &str,
    ask: Ask,
    held: Option<Hash>,
) -> HandlerResult {
    // The mark first: from here on the record arms nothing, even if its removal fails, and a `put`
    // that binds it again arms nothing either (§9.4).
    if let Some(h) = held {
        if let Err(why) = marks.release(&h) {
            return refuse(STATUS_INTERNAL_ERROR, "storage_error", &why);
        }
    }
    if let Err(e) = dispatch.remove(path.to_string()).await {
        return refuse(
            STATUS_INTERNAL_ERROR,
            "storage_error",
            &format!("{path}: {e}"),
        );
    }
    answer(DROPPED_TYPE, &ask)
}

fn answer(ty: &str, ask: &Ask) -> HandlerResult {
    let data = to_ecf(&Value::Map(vec![
        (text("from"), text(ask.from.clone())),
        (text("kind"), text(ask.kind.clone())),
        (text("subject"), text(ask.subject.clone())),
    ]));
    match Entity::new(ty, data) {
        Ok(e) => HandlerResult::ok(e),
        Err(e) => refuse(STATUS_INTERNAL_ERROR, "internal_error", &e.to_string()),
    }
}

fn refuse(status: u32, code: &str, message: &str) -> HandlerResult {
    HandlerResult::error(status, error_entity(code, message))
}

fn now_ms() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
