//! ⭐ `-09-h` step 4 C2: **one row per A10 symptom**, each driven through the shell's own entry
//! point (`entity_shell::dispatcher::dispatch`, as a host calls it) over [`ShellBinding`] on a real
//! peer, never through the binding's methods: what a row builds, production may not.
//!
//! Godot's binding wrote through L0 and reported nothing, refused a JSON body, said *not found*
//! for a cold body, resolved no `inspect dump`, and had no `exec`, `query` or `count`. Each row is
//! red against that binding: a host now writes only its session (and its ports), and these rows
//! hold for every host that does.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use entity_hash::Hash;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_port::port::{DirectPeer, HostPeer};
use entity_shell::runtime::BoxFuture;
use entity_shell::{
    Attempts, BoxAttempts, DispatchChunk, Outcome, PeerSession, Retry, Shell, StreamChunk, Target,
    VerbOutput,
};
use entity_shell_port::{HostPeers, ShellBinding};
use entity_store::{ContentStore, Header, MemoryContentStore, StoreError};

/// Holds every body; once `slow`, a load answers only after yielding, so the synchronous read of a
/// body answers *loading* while an awaited one reads it, as a body on disk does after a restart.
struct Disk {
    inner: MemoryContentStore,
    slow: AtomicBool,
}

impl ContentStore for Disk {
    fn put(&self, e: entity_entity::Entity) -> Result<Hash, StoreError> {
        self.inner.put(e)
    }
    fn has(&self, h: &Hash) -> bool {
        self.inner.has(h)
    }
    fn header(&self, h: &Hash) -> Option<Header> {
        self.inner.header(h)
    }
    fn load<'a>(&'a self, h: &'a Hash) -> entity_store::LoadFuture<'a> {
        if self.slow.load(Ordering::SeqCst) {
            Box::pin(async move {
                tokio::task::yield_now().await;
                self.inner.load(h).await
            })
        } else {
            self.inner.load(h)
        }
    }
    fn remove(&self, h: &Hash) -> bool {
        self.inner.remove(h)
    }
    fn len(&self) -> usize {
        self.inner.len()
    }
}

/// What the ladder was told, attempt by attempt, and how often it was asked to retry.
#[derive(Default)]
struct Ladder {
    observed: Vec<(u32, Outcome)>,
    asked: Vec<Outcome>,
    targets: Vec<Target>,
}

/// A host: one peer, its session, and a ladder that retries a failure once when `retry` is set.
struct Host {
    me: String,
    ctx: Arc<PeerContext>,
    ladder: Arc<Mutex<Ladder>>,
    retry: bool,
}

struct Recording {
    ladder: Arc<Mutex<Ladder>>,
    retry: bool,
}

impl Attempts for Recording {
    fn retry(&mut self, outcome: &Outcome) -> BoxFuture<'static, Retry> {
        self.ladder.lock().unwrap().asked.push(outcome.clone());
        let answer = if self.retry { Retry::Once } else { Retry::No };
        Box::pin(async move { answer })
    }
    fn observe(&mut self, attempt: u32, outcome: &Outcome) {
        self.ladder
            .lock()
            .unwrap()
            .observed
            .push((attempt, outcome.clone()));
    }
}

impl PeerSession for Host {
    fn peer_id(&self) -> &str {
        &self.me
    }
    fn primary_peer_id(&self) -> String {
        self.me.clone()
    }
    fn peer_ids(&self) -> Vec<String> {
        vec![self.me.clone()]
    }
    fn connected_peers(&self) -> Vec<String> {
        Vec::new()
    }
    fn peer_label(&self, _peer_id: &str) -> Option<String> {
        None
    }
    fn attempts(&self, target: &Target) -> BoxAttempts {
        self.ladder.lock().unwrap().targets.push(target.clone());
        Box::new(Recording {
            ladder: self.ladder.clone(),
            retry: self.retry,
        })
    }
}

impl HostPeers for Host {
    fn host_peer(&self, peer_id: &str) -> Option<Box<dyn HostPeer + '_>> {
        (peer_id == self.me)
            .then(|| Box::new(DirectPeer::new(self.ctx.clone())) as Box<dyn HostPeer>)
    }
}

fn host(store: Arc<Disk>) -> Host {
    let ctx = Arc::new(
        PeerContextBuilder::new()
            .generate_keypair()
            .content_store(store)
            .build()
            .expect("peer"),
    );
    Host {
        me: ctx.peer_id().to_string(),
        ctx,
        ladder: Arc::default(),
        retry: false,
    }
}

fn disk() -> Arc<Disk> {
    Arc::new(Disk {
        inner: MemoryContentStore::new(),
        slow: AtomicBool::new(false),
    })
}

/// One line through the shell, as a host runs it: async verbs on a spawned task, every chunk read
/// to the end. Each chunk is rendered as text; a failure as `FAILED <message>`.
async fn run(binding: &ShellBinding<Host>, line: &str) -> Vec<String> {
    let me = binding.session().me.clone();
    let mut shell = Shell::with_wd(me.clone(), format!("/{me}/"));
    let out = entity_shell::dispatcher::dispatch(line, &mut shell, binding, None, &(), |fut| {
        tokio::spawn(fut);
    })
    .expect("a known verb");
    match out {
        Ok(VerbOutput::Lines(mut rx)) => {
            let mut lines = Vec::new();
            while let Some(chunk) = rx.recv().await {
                lines.push(match chunk {
                    StreamChunk::Dispatched(t)
                    | StreamChunk::Line(t)
                    | StreamChunk::Complete(t) => t,
                    StreamChunk::Failed(e) => format!("FAILED {}", e.message),
                });
            }
            lines
        }
        Ok(VerbOutput::Dispatch(mut rx)) => {
            let mut lines = Vec::new();
            while let Some(chunk) = rx.recv().await {
                lines.push(match chunk {
                    DispatchChunk::Dispatched(t)
                    | DispatchChunk::Progress(t)
                    | DispatchChunk::Complete(t) => t,
                    DispatchChunk::Failed(e) => format!("FAILED {}", e.message),
                });
            }
            lines
        }
        Ok(VerbOutput::Listing { sections }) => sections
            .into_iter()
            .flat_map(|s| s.header.into_iter().chain(s.entries))
            .collect(),
        Ok(VerbOutput::Message(m)) => vec![m],
        Ok(other) => vec![format!("{other:?}")],
        Err(e) => vec![format!("FAILED {}", e.message)],
    }
}

fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

/// `put` **reports the write kept**, through the dispatched road, and a JSON body lands as
/// canonical ECF. Godot's put wrote through L0 and printed `put: <path>` whatever happened; its
/// JSON body was refused.
#[tokio::test(flavor = "current_thread")]
async fn put_reports_kept_and_a_json_body_lands_as_canonical_ecf() {
    let h = host(disk());
    let (me, ctx) = (h.me.clone(), h.ctx.clone());
    let binding = ShellBinding::new(h);
    let path = format!("/{me}/app/test/a");

    let out = run(
        &binding,
        &format!(r#"put {path} app/test/record {{"b": 1, "a": [true, "x"]}}"#),
    )
    .await;
    assert!(has(&out, &format!("put: kept {path}")), "{out:?}");

    let kept = ctx
        .store()
        .load(&path)
        .await
        .expect("readable")
        .expect("kept");
    assert_eq!(kept.entity_type, "app/test/record");
    let canonical = entity_ecf::to_ecf(&ciborium::Value::Map(vec![
        (
            ciborium::Value::Text("a".into()),
            ciborium::Value::Array(vec![
                ciborium::Value::Bool(true),
                ciborium::Value::Text("x".into()),
            ]),
        ),
        (
            ciborium::Value::Text("b".into()),
            ciborium::Value::Integer(1.into()),
        ),
    ]));
    assert_eq!(
        kept.data, canonical,
        "the body is the JSON, as canonical ECF"
    );

    let out = run(&binding, &format!("put {path} app/test/record {{not json")).await;
    assert!(has(&out, "FAILED put: invalid JSON body"), "{out:?}");
}

/// `rm` reports *removed*, then *nothing there* as a failure.
#[tokio::test(flavor = "current_thread")]
async fn rm_reports_removed_and_then_nothing_there() {
    let h = host(disk());
    let me = h.me.clone();
    let binding = ShellBinding::new(h);
    let path = format!("/{me}/app/test/gone");
    run(&binding, &format!("put {path} app/test/record")).await;

    let out = run(&binding, &format!("rm {path}")).await;
    assert!(has(&out, &format!("rm: removed {path}")), "{out:?}");
    let out = run(&binding, &format!("rm {path}")).await;
    assert!(
        has(&out, &format!("FAILED rm: nothing there: {path}")),
        "{out:?}"
    );
}

/// A cold `cat` **reads** the body. Godot's said *not found* for every body on disk after a boot.
#[tokio::test(flavor = "current_thread")]
async fn a_cold_cat_reads_the_body() {
    let store = disk();
    let h = host(store.clone());
    let (me, ctx) = (h.me.clone(), h.ctx.clone());
    let binding = ShellBinding::new(h);
    let path = format!("/{me}/app/test/cold");
    run(
        &binding,
        &format!(r#"put {path} app/test/record "a body on disk""#),
    )
    .await;
    store.slow.store(true, Ordering::SeqCst);
    assert!(
        matches!(
            DirectPeer::new(ctx).read(&path),
            entity_sdk::body_copy::HeldRead::Loading
        ),
        "the rig: a synchronous read of the body answers loading"
    );

    let out = run(&binding, &format!("cat {path}")).await;
    assert!(has(&out, "a body on disk"), "{out:?}");
    assert!(!has(&out, "not found"), "{out:?}");
}

/// `inspect dump` resolves a hash, in the spelling `inspect entity` prints and as bare hex, and
/// `--paths` finds where it is bound. Godot and the browser resolved none.
#[tokio::test(flavor = "current_thread")]
async fn inspect_dump_resolves_a_hash_in_either_spelling_and_finds_its_paths() {
    let h = host(disk());
    let (me, ctx) = (h.me.clone(), h.ctx.clone());
    let binding = ShellBinding::new(h);
    let path = format!("/{me}/app/test/dumped");
    run(
        &binding,
        &format!(r#"put {path} app/test/record "dump me""#),
    )
    .await;
    let hash = ctx.store().hash_at(&path).expect("bound");

    let out = run(&binding, &format!("inspect entity {path}")).await;
    assert!(has(&out, &format!("hash:  {hash}")), "{out:?}");

    for spelled in [hash.to_string(), hash.to_hex()] {
        let out = run(&binding, &format!("inspect dump {spelled} --paths")).await;
        assert!(has(&out, "type:  app/test/record"), "{spelled}: {out:?}");
        assert!(out.iter().any(|l| l == &path), "{spelled}: {out:?}");
    }
}

/// `query` and `count` answer, through the handle. Godot had neither.
#[tokio::test(flavor = "current_thread")]
async fn query_and_count_answer() {
    let h = host(disk());
    let me = h.me.clone();
    let binding = ShellBinding::new(h);
    for (name, ty) in [
        ("one", "app/test/record"),
        ("two", "app/test/record"),
        ("other", "app/test/else"),
    ] {
        run(
            &binding,
            &format!(r#"put /{me}/app/test/{name} {ty} "{name}""#),
        )
        .await;
    }

    let out = run(&binding, "count app/test/record").await;
    assert!(out.iter().any(|l| l.contains('2')), "{out:?}");
    let out = run(&binding, "query app/test/record").await;
    assert!(has(&out, &format!("/{me}/app/test/one")), "{out:?}");
    assert!(has(&out, &format!("/{me}/app/test/two")), "{out:?}");
    assert!(!has(&out, &format!("/{me}/app/test/other")), "{out:?}");
}

/// `exec` answers, and drives the session's ladder: built for the dispatch's target, observed once
/// for an answer, and **not asked to retry one that is not a refusal**.
#[tokio::test(flavor = "current_thread")]
async fn exec_answers_and_the_ladder_observes_without_retrying_an_answer() {
    let h = host(disk());
    let (me, ladder) = (h.me.clone(), h.ladder.clone());
    let binding = ShellBinding::new(h);
    run(
        &binding,
        &format!(r#"put /{me}/app/test/e app/test/record "e""#),
    )
    .await;

    let out = run(&binding, "exec system/tree get").await;
    assert!(has(&out, "status=200"), "{out:?}");

    let ladder = ladder.lock().unwrap();
    assert_eq!(ladder.targets.len(), 1);
    assert_eq!(
        (
            ladder.targets[0].handler_uri.as_str(),
            ladder.targets[0].operation.as_str()
        ),
        ("system/tree", "get")
    );
    assert_eq!(ladder.targets[0].peer_id, me);
    assert!(matches!(
        ladder.observed.as_slice(),
        [(1, Outcome::Answered { status: 200, .. })]
    ));
    assert!(
        ladder.asked.is_empty(),
        "an answer that is not a 403 asks nothing"
    );
}

/// A dispatch that **fails** asks the ladder, and a `Retry::Once` sends it once more: two
/// attempts, both observed, never a third.
#[tokio::test(flavor = "current_thread")]
async fn a_failed_exec_asks_the_ladder_and_retries_once() {
    let mut h = host(disk());
    h.retry = true;
    let ladder = h.ladder.clone();
    // A peer nobody here has an address for: the dispatch fails without leaving the process.
    let stranger = PeerContextBuilder::new()
        .generate_keypair()
        .build()
        .expect("peer")
        .peer_id()
        .to_string();
    let binding = ShellBinding::new(h);

    let out = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        run(
            &binding,
            &format!("exec entity://{stranger}/system/tree get"),
        ),
    )
    .await
    .expect("a dispatch to an unreachable peer ends");

    let ladder = ladder.lock().unwrap();
    let attempts: Vec<u32> = ladder.observed.iter().map(|(n, _)| *n).collect();
    assert_eq!(attempts, [1, 2], "{out:?} / {:?}", ladder.observed);
    assert!(
        ladder.observed.iter().all(|(_, o)| o.wants_retry()),
        "{:?}",
        ladder.observed
    );
    assert_eq!(ladder.asked.len(), 1, "asked once, never a third attempt");
}

/// A cold `inspect dump` **reads** the body (`-09-h` step 4 C5): a synchronous read of it answers
/// nothing, and `dump` awaits it as `cat` does. It said *no entity with hash …* for every body on
/// disk after a boot.
#[tokio::test(flavor = "current_thread")]
async fn a_cold_inspect_dump_reads_the_body() {
    let store = disk();
    let h = host(store.clone());
    let (me, ctx) = (h.me.clone(), h.ctx.clone());
    let binding = ShellBinding::new(h);
    let path = format!("/{me}/app/test/cold-dump");
    run(
        &binding,
        &format!(r#"put {path} app/test/record "dumped from disk""#),
    )
    .await;
    let hash = ctx.store().hash_at(&path).expect("bound");
    store.slow.store(true, Ordering::SeqCst);
    assert!(
        entity_sdk_dispatch::dispatch_handle::DispatchHandle::Direct(ctx.clone())
            .content_get(&hash)
            .is_none(),
        "the rig: a synchronous read by hash answers nothing"
    );

    for spelled in [hash.to_string(), hash.to_hex()] {
        let out = run(&binding, &format!("inspect dump {spelled}")).await;
        assert!(has(&out, "type:  app/test/record"), "{spelled}: {out:?}");
        assert!(has(&out, "dumped from disk"), "{spelled}: {out:?}");
        assert!(!has(&out, "no entity with hash"), "{spelled}: {out:?}");
    }
}

/// `execute_with` sends the **caller's** `ExecuteOptions` (entity-browser-rust `BR-10q-1`): a host
/// whose dispatch names a resource runs it through the same ladder as `exec`, with no driver of
/// its own. `system/tree:get` answers the entity at the request's resource, so the options are
/// seen in the answer; the same call with default options answers something else.
#[tokio::test(flavor = "current_thread")]
async fn execute_with_sends_the_callers_options() {
    let h = host(disk());
    let (me, ctx) = (h.me.clone(), h.ctx.clone());
    let binding = ShellBinding::new(h);
    let path = format!("/{me}/app/test/by-resource");
    run(
        &binding,
        &format!(r#"put {path} app/test/record "named by the resource""#),
    )
    .await;
    let want = ctx.store().hash_at(&path).expect("bound");

    let send = |opts: entity_handler::ExecuteOptions| {
        let target = Target {
            peer_id: me.clone(),
            handler_uri: "system/tree".into(),
            operation: "get".into(),
            resource: Some(path.clone()),
        };
        entity_shell_port::execute_with(
            entity_sdk_dispatch::dispatch_handle::DispatchHandle::Direct(ctx.clone()),
            target,
            entity_shell_port::json::empty_params(),
            opts,
            Box::new(entity_shell::NoRetry),
        )
    };
    let named = send(entity_handler::ExecuteOptions {
        resource: Some(entity_capability::ResourceTarget {
            targets: vec![path.clone()],
            exclude: Vec::new(),
        }),
        ..Default::default()
    })
    .await
    .expect("answered");
    assert_eq!(named.status, 200);
    assert_eq!(
        named.result.content_hash, want,
        "the answer is the entity the caller's resource names"
    );

    let unnamed = send(entity_handler::ExecuteOptions::default())
        .await
        .expect("answered");
    assert_ne!(
        unnamed.result.content_hash, want,
        "control: without the options the same call answers something else"
    );
}
