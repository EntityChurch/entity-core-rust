//! Typed wrapper for `system/network`'s kept links: `maintain-peer` and
//! `release-peer` (`EXTENSION-NETWORK` §4.1–§4.2). Reached via
//! [`PeerContext::network`].
//!
//! **A kept link is a declaration** (`APP-CONVENTION-FILES` A13-1): the peer
//! holds a connection to `peer_id` and re-establishes it under its own
//! back-off until `release-peer` withdraws it. That is the one road by which a
//! link is kept without a person acting, which is why it is a named verb here
//! and not a raw `execute` at each caller.
//!
//! ## Feature gating
//!
//! Available only when `entity-sdk` is built with the `network` feature.

use crate::sdk::{PeerContext, SdkError, SdkFuture};
use entity_entity::Entity;
use entity_handler::ExecuteOptions;

/// The `system/network` handler path.
const NETWORK: &str = "system/network";

/// `maintain-peer`'s parameters. Only `peer_id` is required.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaintainPeer {
    pub peer_id: String,
    /// Where to dial. `None`: the peer's recorded transport profile, or an
    /// inbound session it holds to us (the address is optional, §4.1).
    pub address: Option<String>,
    /// Re-establish after a drop. Default `true`.
    pub reconnect: bool,
    /// Re-issue this peer's subscriptions on a reconnect. Default `true`.
    pub resubscribe: bool,
    /// `None`: the handler's default back-off, which retries forever.
    pub backoff: Option<Backoff>,
}

impl MaintainPeer {
    pub fn new(peer_id: impl Into<String>) -> Self {
        MaintainPeer {
            peer_id: peer_id.into(),
            address: None,
            reconnect: true,
            resubscribe: true,
            backoff: None,
        }
    }

    pub fn address(mut self, address: impl Into<String>) -> Self {
        self.address = Some(address.into());
        self
    }

    pub fn backoff(mut self, backoff: Backoff) -> Self {
        self.backoff = Some(backoff);
        self
    }

    fn to_entity(&self) -> Result<Entity, SdkError> {
        let mut map = vec![
            (text("peer_id"), text(&self.peer_id)),
            (text("reconnect"), ciborium::Value::Bool(self.reconnect)),
            (text("resubscribe"), ciborium::Value::Bool(self.resubscribe)),
        ];
        if let Some(address) = &self.address {
            map.push((text("address"), text(address)));
        }
        if let Some(b) = &self.backoff {
            let mut bm = vec![
                (text("min_ms"), int(b.min_ms)),
                (text("max_ms"), int(b.max_ms)),
            ];
            if let Some(s) = &b.strategy {
                bm.push((text("strategy"), text(s)));
            }
            if let Some(n) = b.max_attempts {
                bm.push((text("max_attempts"), int(n)));
            }
            if let Some(n) = b.max_elapsed_ms {
                bm.push((text("max_elapsed_ms"), int(n)));
            }
            map.push((text("backoff"), ciborium::Value::Map(bm)));
        }
        entity(entity_network::TYPE_MAINTAIN_REQUEST, map)
    }
}

/// `maintain-peer`'s back-off (§2.2). Both give-up bounds unset is
/// retry-forever, the normative default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backoff {
    pub min_ms: u64,
    pub max_ms: u64,
    /// `None`: the handler's default strategy.
    pub strategy: Option<String>,
    pub max_attempts: Option<u64>,
    pub max_elapsed_ms: Option<u64>,
}

/// What `maintain-peer` answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Maintained {
    pub peer_id: String,
    pub session_id: String,
    /// The chain that re-establishes the link on a drop.
    pub chain_id: String,
}

/// What `release-peer` answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Released {
    pub peer_id: String,
    /// The lifecycle residents the release removed (the reconnect chain's
    /// inbox and back-off records). Empty for a peer that was not kept.
    pub cleaned_up: Vec<String>,
}

/// Typed `system/network` kept-link operations.
pub struct NetworkOps<'a> {
    ctx: &'a PeerContext,
}

impl<'a> NetworkOps<'a> {
    pub(crate) fn new(ctx: &'a PeerContext) -> Self {
        Self { ctx }
    }

    /// Keep a link to `req.peer_id` (§4.1). Idempotent for a peer already kept.
    pub fn maintain_peer(&self, req: &MaintainPeer) -> SdkFuture<Maintained> {
        let params = match req.to_entity() {
            Ok(p) => p,
            Err(e) => return Box::pin(async move { Err(e) }),
        };
        let fut = self
            .ctx
            .execute(NETWORK, "maintain-peer", params, ExecuteOptions::default());
        Box::pin(async move {
            let result = fut.await?;
            if let Some(err) =
                SdkError::from_handler_result(&result, "system/network:maintain-peer")
            {
                return Err(err);
            }
            let map = decode_map(&result.result.data, "maintain-peer")?;
            Ok(Maintained {
                peer_id: field(&map, "peer_id"),
                session_id: field(&map, "session_id"),
                chain_id: field(&map, "chain_id"),
            })
        })
    }

    /// Withdraw a kept link and close it (§4.2). `reason` defaults to
    /// `"shutdown"` at the handler.
    pub fn release_peer(&self, peer_id: &str, reason: Option<&str>) -> SdkFuture<Released> {
        let mut map = vec![(text("peer_id"), text(peer_id))];
        if let Some(r) = reason {
            map.push((text("reason"), text(r)));
        }
        let params = match entity(entity_network::TYPE_RELEASE_REQUEST, map) {
            Ok(p) => p,
            Err(e) => return Box::pin(async move { Err(e) }),
        };
        let fut = self
            .ctx
            .execute(NETWORK, "release-peer", params, ExecuteOptions::default());
        Box::pin(async move {
            let result = fut.await?;
            if let Some(err) = SdkError::from_handler_result(&result, "system/network:release-peer")
            {
                return Err(err);
            }
            let map = decode_map(&result.result.data, "release-peer")?;
            let cleaned_up = map
                .iter()
                .find(|(k, _)| k.as_text() == Some("cleaned_up"))
                .and_then(|(_, v)| v.as_array())
                .map(|paths| {
                    paths
                        .iter()
                        .filter_map(|p| p.as_text().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            Ok(Released {
                peer_id: field(&map, "peer_id"),
                cleaned_up,
            })
        })
    }
}

fn text(s: &str) -> ciborium::Value {
    ciborium::Value::Text(s.to_string())
}

fn int(n: u64) -> ciborium::Value {
    ciborium::Value::Integer(n.into())
}

fn entity(
    entity_type: &str,
    map: Vec<(ciborium::Value, ciborium::Value)>,
) -> Result<Entity, SdkError> {
    let data = entity_ecf::to_ecf(&ciborium::Value::Map(map));
    Entity::new(entity_type, data)
        .map_err(|e| SdkError::HandlerError(format!("{entity_type}: {e}")))
}

fn decode_map(data: &[u8], op: &str) -> Result<Vec<(ciborium::Value, ciborium::Value)>, SdkError> {
    match ciborium::from_reader::<ciborium::Value, _>(data) {
        Ok(ciborium::Value::Map(m)) => Ok(m),
        Ok(_) => Err(SdkError::HandlerError(format!(
            "system/network:{op}: result is not a map"
        ))),
        Err(e) => Err(SdkError::HandlerError(format!(
            "system/network:{op}: decode result: {e}"
        ))),
    }
}

fn field(map: &[(ciborium::Value, ciborium::Value)], key: &str) -> String {
    map.iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .and_then(|(_, v)| v.as_text())
        .unwrap_or_default()
        .to_string()
}
