//! The wire rig every `host/process` row drives: a server peer with the bridge installed, any number
//! of clients dialled to it, and a call that sends one operation under a capability the server signs
//! and records as issued (-K). Rows go through the handshake, the envelope and §5.2's dispatch, because
//! the bridge's own checks sit behind dispatch and a handler-direct row cannot see which site answered.

#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use ciborium::Value;
use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_peer::remote::RemoteEndpoint as _;
use entity_peer::transport::{Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::{remote, PeerConfig};
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_append_log::HeadView;
use entity_sdk_process::{
    install_on, Bridge, BridgeConfig, ProcessRecord, TYPE_OUTPUT_HEAD, TYPE_OUTPUT_PAGE,
};

pub const SH: &str = "/bin/sh";

pub fn now_ms() -> u64 {
    entity_capability::wall_clock_ms()
}

fn sign(signer: &entity_crypto::IdentityKeypair, target: &Hash) -> Entity {
    entity_types::SignatureData {
        target: *target,
        signer: signer.peer_entity().unwrap().content_hash,
        signature: signer.sign(&target.to_bytes()),
    }
    .to_entity()
    .unwrap()
}

fn root(granter: Hash, grantee: Hash, grants: Vec<GrantEntry>) -> Entity {
    CapabilityToken {
        minted_under: None,
        grants,
        granter: Granter::Single(granter),
        grantee,
        parent: None,
        created_at: now_ms().saturating_sub(1_000),
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
    .to_entity()
    .unwrap()
}

/// A grant entry over one handler, one resource and `operations`, with 13.3's allowances.
pub fn grant(
    handler: &str,
    resource: &str,
    operations: &[&str],
    programs: &[&str],
    terminal: bool,
) -> GrantEntry {
    let mut allowances = BTreeMap::new();
    if !programs.is_empty() {
        allowances.insert(
            "programs".to_string(),
            Value::Array(
                programs
                    .iter()
                    .map(|p| Value::Text(p.to_string()))
                    .collect(),
            ),
        );
    }
    if terminal {
        allowances.insert("terminal".to_string(), Value::Bool(true));
    }
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![handler.into()]),
        resources: PathScope::new(vec![resource.into()]),
        operations: IdScope::new(operations.iter().map(|o| o.to_string()).collect()),
        peers: None,
        constraints: None,
        allowances: if allowances.is_empty() {
            None
        } else {
            Some(allowances)
        },
    }
}

/// One operation's grant entry, as the PROC rows have always written it.
pub fn entry(handler: &str, resource: &str, operation: &str, programs: &[&str]) -> GrantEntry {
    grant(handler, resource, &[operation], programs, false)
}

pub fn code_of(e: &Entity) -> Option<String> {
    entity_handler::decode_error_entity(e).and_then(|(c, _)| c)
}

/// A decoded answer: the status, the code, and the result entity.
pub struct Reply {
    pub status: u32,
    pub code: Option<String>,
    pub result: Entity,
}

impl Reply {
    pub fn pair(&self) -> (u32, Option<&str>) {
        (self.status, self.code.as_deref())
    }

    pub fn field(&self, k: &str) -> Option<Value> {
        let v: Value = ciborium::from_reader(self.result.data.as_slice()).ok()?;
        v.as_map()?
            .iter()
            .find(|(key, _)| key.as_text() == Some(k))
            .map(|(_, v)| v.clone())
    }

    /// The process record this answer carries: `record` in a result, or the answer itself.
    pub fn record(&self) -> ProcessRecord {
        match self.field("record") {
            Some(r) => ProcessRecord::from_value(&r).expect("a record"),
            None => ProcessRecord::from_entity(&self.result).expect("the answer is a record"),
        }
    }

    pub fn log(&self) -> String {
        self.field("log")
            .and_then(|l| l.as_text().map(str::to_string))
            .expect("the answer names its log")
    }

    #[track_caller]
    pub fn ok(&self, why: &str) -> &Self {
        assert_eq!(
            self.pair(),
            (200, None),
            "{why}: {}",
            String::from_utf8_lossy(&self.result.data)
        );
        self
    }
}

pub struct Client {
    pub kp: entity_crypto::IdentityKeypair,
    pub link: remote::RemoteConnection,
}

impl Client {
    pub fn peer_id(&self) -> String {
        self.kp.peer_id().as_str().to_string()
    }
}

pub struct Server {
    pub pid: String,
    pub kp: entity_crypto::IdentityKeypair,
    pub ctx: Arc<PeerContext>,
    pub bridge: Arc<Bridge>,
    registry: Arc<MemoryTransportRegistry>,
    _installed: entity_sdk::register_handler::RegisteredHandler,
    _serving: tokio::task::JoinHandle<()>,
    seq: AtomicU64,
}

pub async fn server(seed: u8, config: BridgeConfig) -> Server {
    server_with(seed, |ctx| Bridge::new(ctx, config)).await
}

/// [`server`] around the bridge `make` builds (a row that sets how ids are minted).
pub async fn server_with(seed: u8, make: impl FnOnce(&Arc<PeerContext>) -> Bridge) -> Server {
    let registry = MemoryTransportRegistry::new();
    let kp = entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([seed; 32]));
    let ctx = Arc::new(
        PeerContextBuilder::new()
            .keypair(entity_crypto::Keypair::from_seed([seed; 32]))
            .config(PeerConfig {
                debug_open_grants: false,
                ..PeerConfig::default()
            })
            .build()
            .expect("the server builds"),
    );
    ctx.start_engines();
    let pid = ctx.peer_id().to_string();
    let bridge = Arc::new(make(&ctx));
    let installed = install_on(&ctx, bridge.clone())
        .await
        .expect("host/process installs");
    let listener = MemoryListener::bind(pid.clone(), registry.clone()).expect("bind");
    let serving = ctx.serve(listener);
    let serving = tokio::spawn(async move {
        let _ = serving.await;
    });
    tokio::task::yield_now().await;
    Server {
        pid,
        kp,
        ctx,
        bridge,
        registry,
        _installed: installed,
        _serving: serving,
        seq: AtomicU64::new(0),
    }
}

impl Server {
    /// The namespace, `/{peer}/host/process`.
    pub fn ns(&self) -> String {
        format!("/{}/host/process", self.pid)
    }

    /// `/{peer}/host/process/`: the resource `run` and `spawn` name (Am. 5 16.2).
    pub fn start(&self) -> String {
        format!("{}/", self.ns())
    }

    /// `/{peer}/host/process/*`: a grant over every process.
    pub fn mine(&self) -> String {
        format!("{}/*", self.ns())
    }

    /// The record of the process at `rel` (`{prefix}{id}`).
    pub fn path(&self, rel: &str) -> String {
        format!("{}/{rel}", self.ns())
    }

    /// Its output log's head (Am. 8 19.1): `/{peer}/host/process-output/{rel}/output`.
    pub fn output(&self, rel: &str) -> String {
        format!("/{}/host/process-output/{rel}/output", self.pid)
    }

    pub async fn client(&self, seed: u8) -> Client {
        let kp =
            entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([seed; 32]));
        let conn = MemoryConnector::new(self.registry.clone())
            .connect(&format!("memory://{}", self.pid))
            .await
            .expect("dial");
        let link = remote::perform_connect(conn, &kp, entity_hash::HASH_ALGORITHM_SHA256)
            .await
            .expect("connect");
        Client { kp, link }
    }

    /// Send `operation` to the handler from `client`, naming `resource` as its resource target when
    /// given, under a capability holding `grants` that this server signs and records as issued (-K).
    pub async fn call(
        &self,
        client: &Client,
        grants: Vec<GrantEntry>,
        operation: &str,
        resource: Option<&str>,
        params: &Entity,
    ) -> Reply {
        self.call_on(client, grants, &self.ns(), operation, resource, params)
            .await
    }

    /// `system/tree` `get` of `path` from `client`, under a capability holding `grants`: how a record
    /// and its output are read (15.7), through §5.2's dispatch.
    pub async fn tree_get(&self, client: &Client, grants: Vec<GrantEntry>, path: &str) -> Reply {
        let none = Entity::new("primitive/any", entity_ecf::to_ecf(&Value::Null)).unwrap();
        let tree = format!("/{}/system/tree", self.pid);
        self.call_on(client, grants, &tree, "get", Some(path), &none)
            .await
    }

    /// As [`Self::call`], to the handler at `handler` (`/{peer}/…`).
    pub async fn call_on(
        &self,
        client: &Client,
        grants: Vec<GrantEntry>,
        handler: &str,
        operation: &str,
        resource: Option<&str>,
        params: &Entity,
    ) -> Reply {
        let server_identity = self.kp.peer_entity().unwrap();
        let client_identity = client.kp.peer_entity().unwrap();
        let cap = root(
            server_identity.content_hash,
            client_identity.content_hash,
            grants,
        );
        let shared = self.ctx.peer().shared();
        entity_handler::record_issuance_async(
            &self.pid,
            &cap,
            shared.content_store.as_ref(),
            shared.pipeline.as_ref(),
        )
        .await
        .unwrap();
        let mut included = client.link.auth_included.clone();
        for e in [
            sign(&self.kp, &cap.content_hash),
            server_identity,
            client_identity,
        ] {
            included.insert(e.content_hash, e);
        }
        self.send(
            client, &cap, &included, handler, operation, resource, params,
        )
        .await
    }

    /// As [`Self::call`], under a CHAIN: a root this server signs and records holding `root_grants`,
    /// and beneath it a leaf the client delegates to itself holding `leaf_grants`, presented as the
    /// leaf. What a holder can manufacture from what it was given (G-13f-1).
    pub async fn call_delegated(
        &self,
        client: &Client,
        root_grants: Vec<GrantEntry>,
        leaf_grants: Vec<GrantEntry>,
        operation: &str,
        resource: Option<&str>,
        params: &Entity,
    ) -> Reply {
        let server_identity = self.kp.peer_entity().unwrap();
        let client_identity = client.kp.peer_entity().unwrap();
        let parent = root(
            server_identity.content_hash,
            client_identity.content_hash,
            root_grants,
        );
        let shared = self.ctx.peer().shared();
        entity_handler::record_issuance_async(
            &self.pid,
            &parent,
            shared.content_store.as_ref(),
            shared.pipeline.as_ref(),
        )
        .await
        .unwrap();
        let parent_token = CapabilityToken::from_entity(&parent).unwrap();
        let leaf = CapabilityToken {
            minted_under: None,
            grants: leaf_grants,
            granter: Granter::Single(client_identity.content_hash),
            grantee: client_identity.content_hash,
            parent: Some(parent.content_hash),
            created_at: parent_token.created_at + 1,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: Some(entity_capability::Nonce::fresh()),
        }
        .to_entity()
        .unwrap();
        let mut included = client.link.auth_included.clone();
        for e in [
            sign(&self.kp, &parent.content_hash),
            sign(&client.kp, &leaf.content_hash),
            parent,
            server_identity,
            client_identity,
        ] {
            included.insert(e.content_hash, e);
        }
        self.send(
            client,
            &leaf,
            &included,
            &self.ns(),
            operation,
            resource,
            params,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send(
        &self,
        client: &Client,
        cap: &Entity,
        included: &HashMap<Hash, Entity>,
        handler: &str,
        operation: &str,
        resource: Option<&str>,
        params: &Entity,
    ) -> Reply {
        let rid = format!("r{}", self.seq.fetch_add(1, Ordering::SeqCst));
        let target = resource.map(|r| entity_capability::ResourceTarget {
            targets: vec![r.to_string()],
            exclude: Vec::new(),
        });
        let envelope = remote::build_authenticated_execute(
            &client.kp,
            cap,
            included,
            &HashMap::new(),
            &rid,
            handler,
            &self.pid,
            operation,
            params,
            target.as_ref(),
            None,
            None,
            entity_hash::default_hash_format(),
        )
        .unwrap();
        let resp = client
            .link
            .dispatch_raw(rid, entity_wire::encode_envelope(&envelope))
            .await
            .unwrap();
        Reply {
            status: resp.status,
            code: code_of(&resp.result),
            result: resp.result,
        }
    }

    pub fn record(&self, rel: &str) -> ProcessRecord {
        ProcessRecord::from_entity(
            &self
                .ctx
                .store()
                .get(&self.path(rel))
                .expect("the record is bound"),
        )
        .unwrap()
    }

    /// Every item of the log at `prefix`, in order, read back from the tree by its head (rule 9).
    pub fn log(&self, prefix: &str) -> (HeadView, Vec<(String, Vec<u8>)>) {
        let head = HeadView::decode(
            &self.ctx.store().get(prefix).expect("the head is bound"),
            TYPE_OUTPUT_HEAD,
        )
        .unwrap();
        let mut out = Vec::new();
        for n in head.held() {
            let page: Entity = self
                .ctx
                .store()
                .get(&format!("{prefix}/{n}"))
                .unwrap_or_else(|| panic!("page {n} is bound"));
            assert_eq!(page.entity_type, TYPE_OUTPUT_PAGE);
            let v: Value = ciborium::from_reader(page.data.as_slice()).unwrap();
            let m = v.as_map().unwrap();
            let get = |k: &str| {
                m.iter()
                    .find(|(key, _)| key.as_text() == Some(k))
                    .unwrap()
                    .1
                    .clone()
            };
            assert_eq!(
                get("page"),
                Value::from(n),
                "rule 3: a page names its own key"
            );
            out.extend(items(&get("items")));
        }
        (head, out)
    }
}

pub fn items(v: &Value) -> Vec<(String, Vec<u8>)> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|i| {
            let m = i.as_map().unwrap();
            let f = |k: &str| {
                m.iter()
                    .find(|(key, _)| key.as_text() == Some(k))
                    .unwrap()
                    .1
                    .clone()
            };
            let channel = f("channel").as_text().unwrap().to_string();
            // Am. 11 22.2: a `resize` item carries a size, no bytes; it is named by its channel.
            if channel == entity_sdk_process::CHANNEL_RESIZE {
                return (channel, Vec::new());
            }
            (channel, f("bytes").as_bytes().unwrap().clone())
        })
        .collect()
}

/// Every byte on `ch`, in order.
pub fn channel(items: &[(String, Vec<u8>)], ch: &str) -> Vec<u8> {
    items
        .iter()
        .filter(|(c, _)| c == ch)
        .flat_map(|(_, b)| b.clone())
        .collect()
}
