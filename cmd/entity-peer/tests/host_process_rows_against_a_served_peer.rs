//! **Our `host/process` rows on the wire, against any served peer** (Am. 4 15.8; arch `-13-f` G-13f'-3,
//! go `-13-g` G-13g-1: the other half of the cross-peer run).
//!
//! Every row dials over TCP and presents **a leaf this client delegates itself under the connection
//! grant the peer signed at the handshake**, holding that grant's own `host/process` entries. It never
//! uses a capability the test mints with the server's key, so the same rows run against a peer whose key
//! we never hold. ⛔ **Not the connection grant itself** (go `-13-l` A-13l-1): under `--debug-grants` it
//! is the floor `{*, /*/*, *}` with no `allowances` FIRST, then the policy entry, and core §5.2 applies
//! the first covering entry (Am. 5 16.2), so it starts nothing — at go and here alike. Records and output are
//! read through `system/tree` `get` (15.7: `get` and `list` are not operations).
//!
//! - **Default:** each row starts our `entity` binary in go's PASS 10 posture (`--debug-grants
//!   --host-process`, one `--host-process-grant` per client below), so `make test` keeps the rows honest
//!   against our own peer.
//! - **`HOST_PROCESS_PEER=<host:port>`:** the rows dial that peer instead, e.g. go's, started by
//!   peer-manager with the two grants (peer ids from `the_two_clients_peer_ids`, run with
//!   `--nocapture`):
//!
//!   ```text
//!   peer-manager start --name hp-x1 --type go --addr 127.0.0.1:19783 --host-process \
//!     --host-process-grant '<A>=/bin/sh,/bin/cat,/nonexistent/host-process-program:terminal' \
//!     --host-process-grant '<W>=/bin/cat'
//!   HOST_PROCESS_PEER=127.0.0.1:19783 cargo test -p entity-cli \
//!     --test host_process_rows_against_a_served_peer
//!   ```
//!
//! Keys are stamped per run, so a long-lived peer never answers one run's key with another's record.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use entity_core::capability::{CapabilityToken, GrantEntry, Granter, IdScope, Nonce, PathScope};
use entity_core::ecf::Value;
use entity_core::entity::Entity;
use entity_core::hash::Hash;
use entity_core::peer::remote::{self, RemoteEndpoint as _};
use entity_core::peer::transport::{Connector, TcpConnector};
use entity_sdk_process::{
    resize_params, signal_params, InputRequest, ProcessRecord, RunRequest, SpawnRequest, Terminal,
    CHANNEL_TERMINAL,
};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

const BIN: &str = env!("CARGO_BIN_EXE_entity");
/// The first caller: the programs below, and a terminal.
const A: u8 = 0xa1;
/// A second caller, granted `/bin/cat` over the namespace — which reaches every process there (16.3).
const W: u8 = 0xa2;
const A_PROGRAMS: &str = "/bin/sh,/bin/cat,/nonexistent/host-process-program:terminal";
const W_PROGRAMS: &str = "/bin/cat";
const MISSING: &str = "/nonexistent/host-process-program";

fn kp(seed: u8) -> entity_core::crypto::IdentityKeypair {
    entity_core::crypto::IdentityKeypair::Ed25519(entity_core::crypto::Keypair::from_seed(
        [seed; 32],
    ))
}

fn peer_id(seed: u8) -> String {
    kp(seed).peer_id().as_str().to_string()
}

fn stamp() -> String {
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{n:x}")
}

/// Our peer, killed when dropped: a row stops what it starts.
struct Served {
    child: Child,
    home: PathBuf,
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

/// The peer the rows drive: `HOST_PROCESS_PEER`'s, or ours started for this row.
struct Target {
    addr: String,
    pid: String,
    _served: Option<Served>,
}

/// How our peer is started for a row.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Posture {
    /// go's PASS 10: `--debug-grants`, whose floor `{*, /*/*, *}` covers every read.
    Gate,
    /// No `--debug-grants`: a caller holds only what the flags seeded for it.
    Seeded,
}

async fn target(name: &str) -> Target {
    target_in(name, Posture::Gate).await
}

async fn target_in(name: &str, posture: Posture) -> Target {
    if let Ok(addr) = std::env::var("HOST_PROCESS_PEER") {
        let pid = connect(&addr, A).await.remote_peer_id.clone();
        return Target {
            addr,
            pid,
            _served: None,
        };
    }
    let home = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("hp-rows-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let init = std::process::Command::new(BIN)
        .env("ENTITY_HOME", &home)
        .args(["peer", "init", "srv"])
        .output()
        .unwrap();
    assert!(init.status.success(), "init: {init:?}");
    let mut child = Command::new(BIN)
        .env("ENTITY_HOME", &home)
        .args(["peer", "start", "srv", "--listen", "127.0.0.1:0"])
        .args(["--host-process"])
        .args((posture == Posture::Gate).then_some("--debug-grants"))
        .args([
            "--host-process-grant",
            &format!("{}={A_PROGRAMS}", peer_id(A)),
        ])
        .args([
            "--host-process-grant",
            &format!("{}={W_PROGRAMS}", peer_id(W)),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let (mut addr, mut pid) = (None, None);
    let found = tokio::time::timeout(Duration::from_secs(60), async {
        while let Some(line) = lines.next_line().await.unwrap() {
            let line = line.trim();
            if let Some(a) = line.strip_prefix("tcp:") {
                addr = Some(a.trim().to_string());
            } else if let Some(p) = line.strip_prefix("peer_id:") {
                pid = Some(p.trim().to_string());
            }
            if addr.is_some() && pid.is_some() {
                break;
            }
        }
    })
    .await;
    assert!(found.is_ok(), "the peer printed its address");
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
    Target {
        addr: addr.expect("tcp address"),
        pid: pid.expect("peer id"),
        _served: Some(Served { child, home }),
    }
}

async fn connect(addr: &str, seed: u8) -> remote::RemoteConnection {
    let conn = TcpConnector.connect(addr).await.expect("dial");
    remote::perform_connect(conn, &kp(seed), entity_core::hash::HASH_ALGORITHM_SHA256)
        .await
        .expect("connect")
}

/// One client: its key and its connection, under the grant the peer handed it.
struct Caller {
    seed: u8,
    link: remote::RemoteConnection,
}

struct Reply {
    status: u32,
    code: Option<String>,
    result: Entity,
}

impl Reply {
    fn pair(&self) -> (u32, Option<&str>) {
        (self.status, self.code.as_deref())
    }

    #[track_caller]
    fn ok(&self, why: &str) -> &Self {
        assert_eq!(
            self.pair(),
            (200, None),
            "{why}: {}",
            String::from_utf8_lossy(&self.result.data)
        );
        self
    }

    fn field(&self, k: &str) -> Option<Value> {
        field(&self.result.data, k)
    }

    fn uint(&self, k: &str) -> u64 {
        uint(self.field(k).unwrap_or_else(|| panic!("`{k}` is present")))
    }

    fn record(&self) -> ProcessRecord {
        match self.field("record") {
            Some(r) => ProcessRecord::from_value(&r).expect("a record"),
            None => ProcessRecord::from_entity(&self.result).expect("the answer is a record"),
        }
    }

    fn log(&self) -> String {
        self.field("log")
            .and_then(|l| l.as_text().map(str::to_string))
            .expect("15.7: `log` is always present")
    }
}

fn field(data: &[u8], k: &str) -> Option<Value> {
    let v: Value = ciborium::from_reader(data).ok()?;
    v.as_map()?
        .iter()
        .find(|(key, _)| key.as_text() == Some(k))
        .map(|(_, v)| v.clone())
}

fn uint(v: Value) -> u64 {
    v.as_integer()
        .and_then(|i| u64::try_from(i).ok())
        .expect("a uint")
}

fn sign(seed: u8, target: &Hash) -> Entity {
    let k = kp(seed);
    entity_core::types::SignatureData {
        target: *target,
        signer: k.peer_entity().unwrap().content_hash,
        signature: k.sign(&target.to_bytes()),
    }
    .to_entity()
    .unwrap()
}

impl Target {
    fn ns(&self) -> String {
        format!("/{}/host/process", self.pid)
    }

    /// The record of the process at `rel` (`{prefix}{id}`).
    fn path(&self, rel: &str) -> String {
        format!("{}/{rel}", self.ns())
    }

    /// Its output log (Am. 8 19.1): `/{peer}/host/process-output/{rel}/output`.
    fn output(&self, rel: &str) -> String {
        format!("/{}/host/process-output/{rel}/output", self.pid)
    }

    /// `/{peer}/host/process/`: what `run` and `spawn` name (Am. 5 16.2).
    fn start(&self) -> String {
        format!("{}/", self.ns())
    }

    async fn caller(&self, seed: u8) -> Caller {
        Caller {
            seed,
            link: connect(&self.addr, seed).await,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn send(
        &self,
        c: &Caller,
        cap: &Entity,
        included: &HashMap<Hash, Entity>,
        handler: &str,
        operation: &str,
        resource: Option<&str>,
        params: &Entity,
    ) -> Reply {
        static RID: AtomicU64 = AtomicU64::new(0);
        let rid = format!("r{}", RID.fetch_add(1, Ordering::SeqCst));
        let target = resource.map(|r| entity_core::capability::ResourceTarget {
            targets: vec![r.to_string()],
            exclude: Vec::new(),
        });
        let envelope = remote::build_authenticated_execute(
            &kp(c.seed),
            cap,
            included,
            &HashMap::new(),
            &rid,
            &format!("/{}/{handler}", self.pid),
            &self.pid,
            operation,
            params,
            target.as_ref(),
            None,
            None,
            entity_core::hash::default_hash_format(),
        )
        .unwrap();
        let resp = c
            .link
            .dispatch_raw(rid, entity_core::wire::encode_envelope(&envelope))
            .await
            .unwrap();
        Reply {
            status: resp.status,
            code: entity_core::handler::decode_error_entity(&resp.result).and_then(|(c, _)| c),
            result: resp.result,
        }
    }

    /// `operation` on `host/process` under a leaf holding the connection grant's own `host/process`
    /// entries (a subset of the parent's entries narrows; core §5.6 keeps `allowances`).
    ///
    /// ⛔ **Their `resources` canonicalized against the PARENT's granter first** (PR-8: each capability's
    /// patterns are read against its own granter's namespace). The leaf's granter is this client, so a
    /// peer-relative `host/process/*` copied verbatim would mean the CLIENT's namespace and fail
    /// attenuation. Invisible against our own peer, whose entry is written absolute; go writes it
    /// peer-relative and refused the copy, correctly.
    async fn call(
        &self,
        c: &Caller,
        operation: &str,
        resource: Option<&str>,
        params: &Entity,
    ) -> Reply {
        let held: Vec<GrantEntry> = CapabilityToken::from_entity(&c.link.capability)
            .unwrap()
            .grants
            .into_iter()
            .filter(|g| g.handlers.include.iter().any(|h| h == "host/process"))
            .map(|mut g| {
                let pid = self.pid.as_str();
                for r in g
                    .resources
                    .include
                    .iter_mut()
                    .chain(g.resources.exclude.iter_mut())
                {
                    *r = entity_core::capability::canonicalize(r, pid);
                }
                g
            })
            .collect();
        assert!(
            !held.is_empty(),
            "the connection grant holds no `host/process` entry: was the peer started with a \
             `--host-process-grant` for this caller?"
        );
        self.call_delegated(c, held, operation, resource, params)
            .await
    }

    /// `operation` under a leaf `c` delegates itself, holding `grants`, below its connection grant.
    async fn call_delegated(
        &self,
        c: &Caller,
        grants: Vec<GrantEntry>,
        operation: &str,
        resource: Option<&str>,
        params: &Entity,
    ) -> Reply {
        let parent = &c.link.capability;
        let parent_token = CapabilityToken::from_entity(parent).unwrap();
        let me = kp(c.seed).peer_entity().unwrap();
        let leaf = CapabilityToken {
            minted_under: None,
            grants,
            granter: Granter::Single(me.content_hash),
            grantee: me.content_hash,
            parent: Some(parent.content_hash),
            created_at: parent_token.created_at + 1,
            expires_at: parent_token.expires_at,
            not_before: None,
            delegation_caveats: None,
            nonce: Some(Nonce::fresh()),
        }
        .to_entity()
        .unwrap();
        let mut included = c.link.auth_included.clone();
        for e in [sign(c.seed, &leaf.content_hash), parent.clone(), me] {
            included.insert(e.content_hash, e);
        }
        self.send(
            c,
            &leaf,
            &included,
            "host/process",
            operation,
            resource,
            params,
        )
        .await
    }

    /// `spawn` `/bin/cat` as `c`; its id.
    async fn cat(&self, c: &Caller, key: &str) -> String {
        let req = spawn_req("/bin/cat", key).to_entity().unwrap();
        let r = self.call(c, "spawn", Some(&self.start()), &req).await;
        r.ok("spawn");
        r.record().id
    }

    /// `system/tree` `get` of `path` under `c`'s connection grant, answered as it came.
    async fn read(&self, c: &Caller, path: &str) -> Reply {
        let none = Entity::new("primitive/any", entity_core::ecf::to_ecf(&Value::Null)).unwrap();
        self.send(
            c,
            &c.link.capability,
            &c.link.auth_included,
            "system/tree",
            "get",
            Some(path),
            &none,
        )
        .await
    }

    /// The entity bound at `path`, through `system/tree` `get`; `None` when nothing is.
    async fn get(&self, c: &Caller, path: &str) -> Option<Entity> {
        let r = self.read(c, path).await;
        match r.status {
            200 => Some(r.result),
            404 => None,
            _ => panic!(
                "tree get {path}: {:?} {}",
                r.pair(),
                String::from_utf8_lossy(&r.result.data)
            ),
        }
    }

    async fn record(&self, c: &Caller, id: &str) -> ProcessRecord {
        let e = self.get(c, &self.path(id)).await.expect("the record");
        ProcessRecord::from_entity(&e).unwrap()
    }

    /// The record once it has ended, bounded.
    async fn ended(&self, c: &Caller, id: &str) -> ProcessRecord {
        let until = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let r = self.record(c, id).await;
            if r.ended_at.is_some() {
                return r;
            }
            assert!(
                tokio::time::Instant::now() < until,
                "{id} ended: {}",
                r.state
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// The log's head: `(state, current, oldest)`; an absent `oldest` is 0.
    async fn head(&self, c: &Caller, log: &str) -> Option<(String, u64, u64)> {
        let e = self.get(c, log).await?;
        let state = field(&e.data, "state")
            .and_then(|s| s.as_text().map(str::to_string))
            .expect("state");
        let current = uint(field(&e.data, "current").expect("current"));
        let oldest = field(&e.data, "oldest").map(uint).unwrap_or(0);
        Some((state, current, oldest))
    }

    /// Wait, bounded, until the log's terminal output shows `needle`.
    async fn until_logged(&self, c: &Caller, log: &str, needle: &str) {
        let until = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let shown = self.logged(c, log, CHANNEL_TERMINAL).await;
            if String::from_utf8_lossy(&shown).contains(needle) {
                return;
            }
            assert!(
                tokio::time::Instant::now() < until,
                "{needle:?} in {:?}",
                String::from_utf8_lossy(&shown)
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Every byte the log holds on `channel`, pages `oldest..=current` in order.
    async fn logged(&self, c: &Caller, log: &str, channel: &str) -> Vec<u8> {
        let (_, current, oldest) = self.head(c, log).await.expect("a head");
        let mut out = Vec::new();
        for n in oldest..=current {
            let page = self
                .get(c, &format!("{log}/{n}"))
                .await
                .unwrap_or_else(|| panic!("page {n} is held"));
            let items = field(&page.data, "items").expect("items");
            for item in items.as_array().unwrap() {
                let data = entity_core::ecf::to_ecf(item);
                if field(&data, "channel").and_then(|v| v.as_text().map(str::to_string))
                    == Some(channel.into())
                {
                    out.extend(field(&data, "bytes").unwrap().as_bytes().unwrap().clone());
                }
            }
        }
        out
    }
}

fn run_req(program: &str, args: &[&str], key: &str) -> Entity {
    RunRequest {
        program: program.into(),
        args: args.iter().map(|a| a.to_string()).collect(),
        cwd: None,
        env: BTreeMap::new(),
        timeout_ms: 20_000,
        // 15.7: a row reading inline output states its own bound.
        max_output_bytes: Some(65_536),
        idempotency_key: key.into(),
    }
    .to_entity()
    .unwrap()
}

fn spawn_req(program: &str, key: &str) -> SpawnRequest {
    SpawnRequest {
        program: program.into(),
        args: Vec::new(),
        cwd: None,
        env: BTreeMap::new(),
        terminal: None,
        idle_hangup_ms: Some(60_000),
        cut: None,
        retain: None,
        idempotency_key: key.into(),
    }
}

fn input(seq: u64, bytes: Option<&[u8]>, close: bool) -> Entity {
    InputRequest {
        seq,
        bytes: bytes.map(<[u8]>::to_vec),
        close,
    }
    .to_entity()
    .unwrap()
}

fn path_entry(resource: &str, operation: &str) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["host/process".into()]),
        resources: PathScope::new(vec![resource.into()]),
        operations: IdScope::new(vec![operation.into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

/// Not a row: the two clients' peer ids, for the grants a peer under test is started with.
#[test]
fn the_two_clients_peer_ids() {
    println!("A={}={A_PROGRAMS}", peer_id(A));
    println!("W={}={W_PROGRAMS}", peer_id(W));
}

/// `PROC-4`, `PROC-10`, 15.7: `run` answers `{record, log, output}`; the exit code is the program's;
/// the record and the ended log are in the tree.
#[tokio::test(flavor = "multi_thread")]
async fn a_run_answers_its_record_its_log_and_its_output() {
    let t = target("run").await;
    let a = t.caller(A).await;
    let r = t
        .call(
            &a,
            "run",
            Some(&t.start()),
            &run_req(
                "/bin/sh",
                &["-c", "printf out; exit 3"],
                &format!("run-{}", stamp()),
            ),
        )
        .await;
    r.ok("the granted program runs");
    let record = r.record();
    assert_eq!(
        (
            record.state.as_str(),
            record.exit_code,
            record.ended_by.as_deref()
        ),
        ("exited", Some(3), Some("process")),
        "PROC-10"
    );
    assert_eq!(record.author, peer_id(A), "16.3: the request's author");
    let log = r.log();
    assert_eq!(log, t.output(&record.id), "Am. 8 19.1: its own subtree");
    assert_eq!(t.record(&a, &record.id).await, record, "PROC-4");
    assert_eq!(
        t.head(&a, &log).await.map(|h| h.0),
        Some("ended".into()),
        "rule 6"
    );
    assert_eq!(t.logged(&a, &log, "stdout").await, b"out");
}

/// `PROC-6`, 15.6, append-log rule 10: a program the OS refuses is `403 os_refused`; a repeat of its
/// key answers the record — `starting`, ended by the bridge, no exit — and its log, ended with no page.
#[tokio::test(flavor = "multi_thread")]
async fn an_os_refusal_is_recorded_and_its_log_ends_empty() {
    let t = target("refused").await;
    let a = t.caller(A).await;
    let req = run_req(MISSING, &[], &format!("missing-{}", stamp()));
    let r = t.call(&a, "run", Some(&t.start()), &req).await;
    assert_eq!(r.pair(), (403, Some("os_refused")), "PROC-6");
    let again = t.call(&a, "run", Some(&t.start()), &req).await;
    again.ok("13.1: a repeated key answers the record it caused");
    let record = again.record();
    assert_eq!(
        (
            record.state.as_str(),
            record.ended_by.as_deref(),
            record.exit_code,
            record.signal.is_some()
        ),
        ("starting", Some("bridge"), None, false),
        "15.6: it never ran"
    );
    assert_eq!(
        t.head(&a, &again.log()).await,
        Some(("ended".into(), 0, 1)),
        "rule 10: a log that ends with no page"
    );
}

/// 13.3: a program the grant does not name is refused as the caller's authority.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_the_grant_does_not_name_is_refused() {
    let t = target("unnamed").await;
    let w = t.caller(W).await;
    let r = t
        .call(
            &w,
            "run",
            Some(&t.start()),
            &run_req("/bin/sh", &["-c", "true"], &format!("u-{}", stamp())),
        )
        .await;
    assert_eq!(r.pair(), (403, Some("capability_denied")), "PROC-18");
}

/// Rule 10, `PROC-15`, `PROC-20`, 15.4: the `log` a spawn answers holds an open head before any
/// output; input is applied in the caller's `seq` order, once; an input with only `seq` takes its
/// place; an ended process answers `accepted: false`, the caller's own `next_seq`, and its state.
#[tokio::test(flavor = "multi_thread")]
async fn a_spawned_process_takes_its_callers_input_in_order_and_answers_after_its_end() {
    let t = target("input").await;
    let a = t.caller(A).await;
    let r = t
        .call(
            &a,
            "spawn",
            Some(&t.start()),
            &spawn_req("/bin/cat", &format!("cat-{}", stamp()))
                .to_entity()
                .unwrap(),
        )
        .await;
    r.ok("spawn");
    let (id, log) = (r.record().id, r.log());
    assert_eq!(
        t.head(&a, &log).await,
        Some(("open".into(), 0, 1)),
        "rule 10: a head from the moment the log opens"
    );
    let at = t.path(&id);
    let step = |seq, bytes: Option<&'static [u8]>, close| {
        let (t, a, at) = (&t, &a, at.clone());
        async move {
            t.call(a, "input", Some(&at), &input(seq, bytes, close))
                .await
        }
    };
    let r = step(0, Some(b"a"), false).await;
    r.ok("seq 0");
    assert_eq!(r.uint("next_seq"), 1);
    let r = step(0, Some(b"a"), false).await;
    r.ok("a repeat is accepted");
    assert_eq!(r.uint("next_seq"), 1, "and not applied again");
    let r = step(1, None, false).await;
    r.ok("PROC-20: only its seq");
    assert_eq!(r.uint("next_seq"), 2, "it takes its place");
    step(2, Some(b"b"), false).await.ok("seq 2");
    step(3, None, true).await.ok("close");
    let ended = t.ended(&a, &id).await;
    assert_eq!(ended.state, "exited");
    assert_eq!(t.logged(&a, &log, "stdout").await, b"ab", "PROC-15");
    let late = step(9, Some(b"x"), false).await;
    late.ok("15.4: answered, not refused");
    assert_eq!(
        (
            late.field("accepted"),
            late.uint("next_seq"),
            late.field("state")
                .and_then(|s| s.as_text().map(str::to_string))
        ),
        (Some(Value::Bool(false)), 4, Some("exited".into())),
        "15.4: the caller's own next_seq and the state"
    );
}

/// `PROC-16` (15.5): `pause` is refused `400 invalid_params` before any record — the same key then
/// starts a process rather than answering a record.
#[tokio::test(flavor = "multi_thread")]
async fn pause_is_refused_before_any_record() {
    let t = target("pause").await;
    let a = t.caller(A).await;
    let key = format!("pause-{}", stamp());
    let mut paused = spawn_req("/bin/cat", &key);
    paused.retain = Some((65_536, "pause".into()));
    let r = t
        .call(&a, "spawn", Some(&t.start()), &paused.to_entity().unwrap())
        .await;
    assert_eq!(r.pair(), (400, Some("invalid_params")), "PROC-16");
    let r = t
        .call(
            &a,
            "spawn",
            Some(&t.start()),
            &spawn_req("/bin/cat", &key).to_entity().unwrap(),
        )
        .await;
    r.ok("no record was written under the key");
    let id = r.record().id;
    t.call(&a, "input", Some(&t.path(&id)), &input(0, None, true))
        .await
        .ok("close");
    t.ended(&a, &id).await;
}

/// 15.7: a terminal has the size `spawn` named and `TERM` = `term`; `resize` changes it and answers the
/// record. The size is read where the program sees it (`stty size`), as go's row does: the record's
/// `terminal` is what `spawn` asked for, and neither build rewrites it on a resize.
#[tokio::test(flavor = "multi_thread")]
async fn a_terminal_has_its_size_and_a_resize_answers_the_record() {
    let t = target("terminal").await;
    let a = t.caller(A).await;
    let mut req = spawn_req("/bin/sh", &format!("tty-{}", stamp()));
    req.terminal = Some(Terminal {
        cols: 80,
        rows: 24,
        term: "dumb".into(),
    });
    let r = t
        .call(&a, "spawn", Some(&t.start()), &req.to_entity().unwrap())
        .await;
    r.ok("a terminal");
    let (id, log) = (r.record().id, r.log());
    let at = t.path(&id);
    t.call(
        &a,
        "input",
        Some(&at),
        &input(0, Some(b"stty size\n"), false),
    )
    .await
    .ok("seq 0");
    t.until_logged(&a, &log, "24 80").await;
    let r = t
        .call(&a, "resize", Some(&at), &resize_params(100, 30).unwrap())
        .await;
    r.ok("resize");
    assert_eq!(r.record().id, id, "15.7: resize answers the record");
    t.call(
        &a,
        "input",
        Some(&at),
        &input(1, Some(b"stty size; echo TERM=$TERM; exit 4\n"), false),
    )
    .await
    .ok("seq 1");
    let ended = t.ended(&a, &id).await;
    assert_eq!(ended.exit_code, Some(4));
    let shown = String::from_utf8_lossy(&t.logged(&a, &log, CHANNEL_TERMINAL).await).into_owned();
    assert!(
        shown.contains("30 100") && shown.contains("TERM=dumb"),
        "{shown:?}"
    );
}

/// 15.6, 15.7: `signal` reaches the process group and answers the record; a `terminate` ends it and
/// the record says the caller.
#[tokio::test(flavor = "multi_thread")]
async fn a_signal_answers_the_record_and_ends_the_process_as_the_callers() {
    let t = target("signal").await;
    let a = t.caller(A).await;
    let id = t.cat(&a, &format!("sig-{}", stamp())).await;
    let r = t
        .call(
            &a,
            "signal",
            Some(&t.path(&id)),
            &signal_params("terminate").unwrap(),
        )
        .await;
    r.ok("signal");
    assert_eq!(r.record().id, id, "15.7: signal answers the record");
    let ended = t.ended(&a, &id).await;
    assert_eq!(ended.ended_by.as_deref(), Some("caller"));
}

/// `PROC-14`, `PROC-2b` (Am. 5 16.3, 16.7): a grant over the namespace reaches every process there,
/// whoever started it — directly, and through a leaf its holder delegates itself naming one process's
/// path. Each caller numbers its own input (R-13i-1).
#[tokio::test(flavor = "multi_thread")]
async fn a_grant_covering_the_path_reaches_the_process_whoever_started_it() {
    let t = target("covering").await;
    let (a, w) = (t.caller(A).await, t.caller(W).await);
    let theirs = t.cat(&a, &format!("a-{}", stamp())).await;

    t.call(
        &w,
        "input",
        Some(&t.path(&theirs)),
        &input(0, Some(b"w"), false),
    )
    .await
    .ok("PROC-14: a grant over host/process/* reaches a process its holder did not start");
    let r = t
        .call_delegated(
            &w,
            vec![path_entry(&t.path(&theirs), "input")],
            "input",
            Some(&t.path(&theirs)),
            &input(1, Some(b"x"), false),
        )
        .await;
    r.ok("PROC-2b: a leaf its holder delegated, naming the path");
    assert_eq!(r.uint("next_seq"), 2, "R-13i-1: w's own sequence");

    t.call(&a, "input", Some(&t.path(&theirs)), &input(0, None, true))
        .await
        .ok("close");
    t.ended(&a, &theirs).await;
    assert_eq!(t.logged(&a, &t.output(&theirs), "stdout").await, b"wx");
}

/// ⛔ **`--host-process-grant …:terminal` reads the grantee's OWN terminals, and no one else's**
/// (process Am. 8 19.4's first worked grant; arch `-14-j`). Our flag's reach, so our peer only, and
/// WITHOUT `--debug-grants`, whose floor would cover every read: A, granted `:terminal`, reads the
/// record and output of a process under `host/process/{A}/` and is refused one under `host/process/{W}/`
/// that it started itself; W, granted without `:terminal`, is refused even its own prefix's.
#[tokio::test(flavor = "multi_thread")]
async fn a_terminal_grant_reads_its_own_terminals_and_no_one_elses() {
    if std::env::var("HOST_PROCESS_PEER").is_ok() {
        eprintln!("not run against HOST_PROCESS_PEER: this row is the reach of OUR flag");
        return;
    }
    let t = target_in("seeded", Posture::Seeded).await;
    let (a, w) = (t.caller(A).await, t.caller(W).await);
    let spawn_under = |prefix: String, key: &'static str| {
        let t = &t;
        let a = &a;
        async move {
            let req = spawn_req("/bin/cat", &format!("{key}-{}", stamp()))
                .to_entity()
                .unwrap();
            let r = t
                .call(a, "spawn", Some(&format!("{}{prefix}/", t.start())), &req)
                .await;
            r.ok("A's grant starts and drives every process");
            format!("{prefix}/{}", r.record().id)
        }
    };
    // Both reads reach A through the handshake: an entry the mint dropped would be invisible here.
    let held = CapabilityToken::from_entity(&a.link.capability)
        .unwrap()
        .grants;
    for (handler, operation) in [("system/tree", "get"), ("system/subscription", "subscribe")] {
        assert!(
            held.iter().any(|g| g.handlers.include == [handler]
                && g.operations.include == [operation]
                && g.resources.include
                    == [
                        format!("{}/{}/*", t.ns(), peer_id(A)),
                        format!("/{}/host/process-output/{}/*", t.pid, peer_id(A)),
                    ]),
            "A's connection grant carries {handler} {operation} over its own two subtrees: {held:#?}"
        );
    }
    let own = spawn_under(peer_id(A), "own").await;
    let other = spawn_under(peer_id(W), "other").await;
    t.read(&a, &t.path(&own))
        .await
        .ok("`:terminal` reads its own record");
    t.read(&a, &t.output(&own))
        .await
        .ok("`:terminal` reads its own terminal's output");
    for (what, path) in [("record", t.path(&other)), ("output", t.output(&other))] {
        assert_eq!(
            t.read(&a, &path).await.pair(),
            (403, Some("capability_denied")),
            "`:terminal` reads no {what} under another grantee's prefix"
        );
    }
    assert_eq!(
        t.read(&w, &t.output(&other)).await.pair(),
        (403, Some("capability_denied")),
        "a grant without `:terminal` mints no read"
    );
    for rel in [&own, &other] {
        t.call(
            &a,
            "signal",
            Some(&t.path(rel)),
            &signal_params("kill").unwrap(),
        )
        .await
        .ok("kill");
    }
}
