//! REQ: CLU-004, CLU-002, API-002 (upstream #7) — a federated read never stops a runtime
//! worker. A replica whose primary never answers serves concurrent requests on a two-worker
//! runtime; each one must finish within the bound instead of wedging the runtime.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use tower::ServiceExt;
use wrendns_cluster::net::{Cluster, dial, join, serve_on};
use wrendns_cluster::node::{Identity, JoinRequest, TokenGrants};

use crate::credential_tests::{Harness, harness_in};
use wrendns_api::{Backend, Shared};

/// How long any one request may take. Far above the federated read deadlines (2 s and 1 s),
/// so only a wedged runtime can miss it.
const BOUND: Duration = Duration::from_secs(10);

/// A two-node cluster: a primary whose RPC handler never answers (a wedged peer), and a
/// replica joined to it and connected. The returned primary keeps its stream alive.
async fn replica_of_a_silent_primary() -> (
    Arc<Cluster>,
    Arc<Cluster>,
    tokio::sync::watch::Sender<bool>,
    (tempfile::TempDir, tempfile::TempDir),
) {
    // Every read is accepted and never answered: the handler's future doesn't complete.
    replica_of(Arc::new(move |_peer, _kind, _body| {
        Box::pin(std::future::pending::<Result<Vec<u8>, String>>())
    }))
    .await
}

/// A two-node cluster whose primary answers peers' reads with `handler`, and a replica joined
/// to it and connected.
async fn replica_of(
    handler: wrendns_cluster::net::RpcHandler,
) -> (
    Arc<Cluster>,
    Arc<Cluster>,
    tokio::sync::watch::Sender<bool>,
    (tempfile::TempDir, tempfile::TempDir),
) {
    replica_of_announcing(handler, None).await
}

/// [`replica_of`] with a primary that announces `features` in its Hello instead of this build's
/// (`Some(vec![])`: a build from before the gated features).
async fn replica_of_announcing(
    handler: wrendns_cluster::net::RpcHandler,
    features: Option<Vec<String>>,
) -> (
    Arc<Cluster>,
    Arc<Cluster>,
    tokio::sync::watch::Sender<bool>,
    (tempfile::TempDir, tempfile::TempDir),
) {
    replica_inner(handler, features, true, "").await
}

/// [`replica_of_announcing`] with a primary that announces `api_url` as its web UI and API address
/// from its first Hello (REQ: API-902, T27.14g0).
async fn replica_of_announcing_url(
    handler: wrendns_cluster::net::RpcHandler,
    features: Option<Vec<String>>,
    api_url: &str,
) -> (
    Arc<Cluster>,
    Arc<Cluster>,
    tokio::sync::watch::Sender<bool>,
    (tempfile::TempDir, tempfile::TempDir),
) {
    replica_inner(handler, features, true, api_url).await
}

/// A replica that joined but never connected: it can't reach its primary.
async fn replica_never_connected(
    handler: wrendns_cluster::net::RpcHandler,
) -> (
    Arc<Cluster>,
    Arc<Cluster>,
    tokio::sync::watch::Sender<bool>,
    (tempfile::TempDir, tempfile::TempDir),
) {
    replica_inner(handler, None, false, "").await
}

async fn replica_inner(
    handler: wrendns_cluster::net::RpcHandler,
    features: Option<Vec<String>>,
    connect: bool,
    api_url: &str,
) -> (
    Arc<Cluster>,
    Arc<Cluster>,
    tokio::sync::watch::Sender<bool>,
    (tempfile::TempDir, tempfile::TempDir),
) {
    let (pdir, rdir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    // Kept until it is served: a port that is let go in between can be somebody else's.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("https://{addr}");
    let pid = Identity::init(pdir.path(), "home", vec![url.clone()], "k8s").unwrap();
    let token = pid
        .create_token_for(
            600,
            Some(vec![url.clone()]),
            TokenGrants {
                eligible: true,
                witness: false,
            },
        )
        .unwrap();
    let primary = Cluster::new(pid, crate::build_info::VERSION);
    if let Some(f) = features {
        primary.set_features(f);
    }
    primary.set_api_url(api_url);
    primary.set_rpc_handler(handler);
    let (stop_tx, stop) = tokio::sync::watch::channel(false);
    tokio::spawn(serve_on(Arc::clone(&primary), listener, stop.clone()));
    // Wait until the listener accepts (a fixed sleep races the tests running in parallel).
    for _ in 0..200 {
        if std::net::TcpStream::connect(addr).is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let key = wrendns_cluster::pki::new_node_key().unwrap();
    let req = JoinRequest {
        witness: false,
        ephemeral: false,
        secret: token.secret.clone(),
        csr_pem: key.csr_pem.clone(),
        advertise: vec![],
        site: "pi".into(),
        eligible: true,
        version: crate::build_info::VERSION.into(),
        assertion_key: String::new(),
    };
    let resp = join(&token, &req).await.unwrap();
    let rid = Identity::save_joined(rdir.path(), &key.key_pem, &resp, "pi", true, vec![]).unwrap();
    let replica = Cluster::new(rid, crate::build_info::VERSION);
    if !connect {
        return (replica, primary, stop_tx, (pdir, rdir));
    }
    tokio::spawn(dial(Arc::clone(&replica), stop));
    for _ in 0..400 {
        if replica.reachable_primary().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        replica.reachable_primary().is_some(),
        "the replica connects"
    );
    (replica, primary, stop_tx, (pdir, rdir))
}

/// The routes each replica request asks, once each: a peer read from `clients`, the `ETag` reads
/// (`config_version`) and `config_entries`.
const PATHS: [&str; 5] = [
    "/api/v1/clients",
    "/api/v1/records",
    "/api/v1/forwards",
    "/api/v1/rules",
    "/api/v1/config/entries",
];

/// How long a whole test body may take, setup included. The setup polls for the join (up to
/// about 15 s) and each request has `BOUND`, so only a wedged runtime can reach this.
const LIMIT: Duration = Duration::from_secs(60);

/// Runs `body` on its own thread and returns its value, panicking if it doesn't finish within
/// `LIMIT`. The wait is a plain channel, not a runtime task, so it still fires when a handler
/// has wedged the runtime's workers. A body that hangs is left behind on its thread.
fn finish_within<T: Send + 'static>(body: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(body());
    });
    match rx.recv_timeout(LIMIT) {
        Ok(value) => value,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!("the test hung: a federated read blocked the runtime")
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => panic!("the test body panicked"),
    }
}

/// A multi-thread runtime with `workers` workers.
fn multi_thread_runtime(workers: usize) -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .unwrap()
}

/// A silent primary's replica with an API on it: the harness, the replica and the primary.
async fn api_on_a_silent_primary() -> (
    Harness,
    Arc<Cluster>,
    Arc<Cluster>,
    tokio::sync::watch::Sender<bool>,
    (tempfile::TempDir, tempfile::TempDir),
) {
    let (replica, primary, stop, dirs) = replica_of_a_silent_primary().await;
    let h = harness_in("", Some(Arc::clone(&replica)));
    (h, replica, primary, stop, dirs)
}

/// Each of [`PATHS`] asked once, concurrently, against a replica of a silent primary on `rt`.
/// The answers are in the order the requests finish; `None` is one that didn't finish within
/// `BOUND`.
fn wedged_reads(rt: &tokio::runtime::Runtime) -> Vec<Option<StatusCode>> {
    let (h, replica, primary, stop, dirs) = rt.block_on(api_on_a_silent_primary());
    let answers = rt.block_on(async {
        let mut set = tokio::task::JoinSet::new();
        for path in PATHS {
            let req = h.request("GET", path, None);
            let app = h.app.clone();
            set.spawn(async move { app.oneshot(req).await.map(|r| r.status()).ok() });
        }
        let mut out = Vec::new();
        let _ = tokio::time::timeout(BOUND, async {
            while let Some(joined) = set.join_next().await {
                out.push(joined.ok().flatten());
            }
        })
        .await;
        out
    });
    let _ = stop.send(true);
    drop((h, replica, primary, dirs));
    answers
}

/// [`wedged_reads`] on `rt`, then the runtime is shut down without waiting: dropping a runtime
/// waits for its workers, which a wedged read holds.
fn answers_on(rt: tokio::runtime::Runtime) -> Vec<Option<StatusCode>> {
    let answers = wedged_reads(&rt);
    rt.shutdown_background();
    answers
}

/// Every request finished, and each one was 200.
fn assert_all_ok(answers: &[Option<StatusCode>]) {
    assert!(
        answers.len() == PATHS.len() && answers.iter().all(Option::is_some),
        "a request hung: a federated read blocked the runtime ({answers:?})"
    );
    for status in answers.iter().flatten() {
        assert_eq!(*status, StatusCode::OK);
    }
}

/// REQ: CLU-004 (upstream #7) — `clients` and the `ETag` reads call the federated backend, which
/// waits on the cluster stream. Concurrent requests on two workers all finish within the bound:
/// none of them holds a runtime worker while it waits for the wedged peer.
#[test]
fn clu_004_concurrent_reads_on_a_wedged_peer_all_finish() {
    let answers = finish_within(|| answers_on(multi_thread_runtime(2)));
    assert_all_ok(&answers);
}

/// REQ: CLU-004 — a current-thread runtime (the tests' and `ctl`'s) still answers the same reads.
#[test]
fn clu_004_a_current_thread_runtime_still_answers() {
    let answers = finish_within(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        answers_on(rt)
    });
    assert_all_ok(&answers);
}

/// REQ: CLU-004 — a federated read a handler didn't move to `blocking()` (a direct call on a
/// runtime worker, as `config_version` is here) doesn't hold that worker. Three such calls on
/// two workers run together and finish in about one `VERSION_DEADLINE`; held workers would
/// run them two at a time, in about twice that.
#[test]
fn clu_004_a_direct_federated_read_leaves_the_worker_free() {
    let elapsed = finish_within(|| {
        let rt = multi_thread_runtime(2);
        let (h, replica, primary, stop, dirs) = rt.block_on(api_on_a_silent_primary());
        let local: Shared = Arc::new(crate::api_backend::ApiBackend {
            src: Arc::clone(&h.src),
        });
        let fed = Arc::new(crate::federated::Federated::new(
            local,
            Arc::clone(&replica),
            Arc::clone(&h.src.cmdb),
        ));
        let started = std::time::Instant::now();
        rt.block_on(async {
            let tasks: Vec<_> = (0..3)
                .map(|_| {
                    let fed = Arc::clone(&fed);
                    tokio::spawn(async move { fed.config_version() })
                })
                .collect();
            for t in tasks {
                let _ = t.await;
            }
        });
        let elapsed = started.elapsed();
        let _ = stop.send(true);
        rt.shutdown_background();
        drop((h, replica, primary, dirs));
        elapsed
    });
    assert!(
        elapsed >= Duration::from_millis(900) && elapsed < Duration::from_millis(1900),
        "three direct federated reads took {elapsed:?}, not about one deadline: a worker was held, or a read panicked"
    );
}

/// REQ: CLU-003, FLT-004 (T24.11) — concurrent requests on one shared backend each name only the
/// nodes their own reads missed. The replica's `GET /lists` read misses its silent primary; a
/// second request on the same backend answers from this node alone, and its `missingNodes` must
/// stay empty even after the first request has recorded its miss.
#[test]
fn clu_003_concurrent_requests_name_only_their_own_missing_nodes() {
    let (own, other) = finish_within(|| {
        let rt = multi_thread_runtime(2);
        let (h, replica, primary, stop, dirs) = rt.block_on(api_on_a_silent_primary());
        let local: Shared = Arc::new(crate::api_backend::ApiBackend {
            src: Arc::clone(&h.src),
        });
        let shared: Shared = Arc::new(crate::federated::Federated::new(
            local,
            Arc::clone(&replica),
            Arc::clone(&h.src.cmdb),
        ));
        let out = rt.block_on(async {
            let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
            let first = wrendns_api::request_backend(&shared);
            let second = wrendns_api::request_backend(&shared);
            let a = tokio::spawn(async move {
                let answer = first.lists_and_hits();
                let own = first.missing_nodes();
                let _ = done_tx.send(());
                (answer.missing, own)
            });
            let b = tokio::spawn(async move {
                // A read that answers from this node alone, while the first request is in flight.
                let _ = second.system_info();
                let _ = done_rx.await;
                second.missing_nodes()
            });
            let a = a.await.unwrap_or_default();
            let b = b.await.unwrap_or_default();
            (a, b)
        });
        let _ = stop.send(true);
        rt.shutdown_background();
        drop((h, replica, primary, dirs));
        out
    });
    assert_eq!(
        own.0, own.1,
        "the request's answer and its missingNodes differ"
    );
    assert_eq!(
        own.0.len(),
        1,
        "the first request names its silent primary: {own:?}"
    );
    assert!(
        other.is_empty(),
        "a request that missed nothing names {other:?}, another request's missing node"
    );
}

/// The router read a primary answers, as JSON: the UniFi router's networks and clients, and its
/// state. An older primary answers every read it doesn't know with an error.
fn router_view_handler(old: bool) -> wrendns_cluster::net::RpcHandler {
    Arc::new(move |_peer, _kind, body| {
        let known = !old && String::from_utf8_lossy(&body).contains("router_view");
        Box::pin(async move {
            if !known {
                return Err("unknown read".to_owned());
            }
            let net = |name: &str, subnet: &str, vlan: Option<u16>| {
                serde_json::json!({"name": name, "subnet": subnet, "vlan": vlan,
                    "gateway": "192.168.1.1", "source": "router", "router": "udm",
                    "addresses": 254, "devices": 2, "usedPercent": 0.8, "outsidePool": 0})
            };
            let view = serde_json::json!({
                "networks": [net("LAN", "192.168.1.0/24", None),
                    net("vlan-30", "192.168.30.0/24", Some(30)),
                    net("vlan-40", "192.168.40.0/24", Some(40))],
                "leases": [{"mac": "aa:bb:cc:00:00:01", "ip": "192.168.30.7",
                    "hostname": "kids-tablet", "expiresUnixSeconds": 0, "source": "router",
                    "router": "udm", "offline": false}],
                "statuses": [["udm", {"polledBy": "this node", "state": "ok", "lastPoll": 1234,
                    "devices": 12, "networks": 3, "intervalSecs": 300}]],
            });
            serde_json::to_vec(&view).map_err(|e| e.to_string())
        })
    })
}

/// A router with a stored credential, which a replica doesn't read.
const STORED_ROUTER: &str = "[[router]]\nname = \"udm\"\ntype = \"home_assistant\"\nurl = \"http://127.0.0.1:9\"\napi_key_ref = \"ha\"\n";

/// The replica's own status of it (what its poll loop writes).
fn replica_status() -> wrendns_api::model::RouterStatus {
    wrendns_api::model::RouterStatus {
        polled_by: "the primary".into(),
        state: "skipped".into(),
        last_poll: None,
        error: None,
        devices: 0,
        networks: 0,
        interval_secs: 300,
        read_by: None,
    }
}

/// What a replica's Networks, DHCP and Routers reads answer: each the JSON body.
fn router_reads(handler: wrendns_cluster::net::RpcHandler) -> [serde_json::Value; 4] {
    finish_within(move || {
        let rt = multi_thread_runtime(2);
        let (replica, primary, stop, dirs) = rt.block_on(replica_of(handler));
        let h = rt.block_on(async { harness_in(STORED_ROUTER, Some(Arc::clone(&replica))) });
        h.src.routers.put("udm", replica_status());
        let out = rt.block_on(async {
            let mut out = Vec::new();
            for path in [
                "/api/v1/networks",
                "/api/v1/dhcp/leases",
                "/api/v1/routers",
                "/api/v1/profiles/devices",
            ] {
                let (status, _, text) = h.send(h.request("GET", path, None)).await;
                assert_eq!(status, StatusCode::OK, "{path}: {text}");
                out.push(serde_json::from_str::<serde_json::Value>(&text).unwrap());
            }
            out
        });
        let _ = stop.send(true);
        rt.shutdown_background();
        drop((h, replica, primary, dirs));
        [
            out[0].clone(),
            out[1].clone(),
            out[2].clone(),
            out[3].clone(),
        ]
    })
}

fn names(v: &serde_json::Value) -> Vec<&str> {
    v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["name"].as_str().unwrap_or_default())
        .collect()
}

/// REQ: API-013, API-010, API-016 (T24.41) - a replica's Networks, DHCP clients and Routers reads
/// come from the primary that reads the router: the router's networks (with VLANs), its clients,
/// and its state, labelled as read by the primary. Nothing is missing.
#[test]
fn api_013_a_replica_shows_the_primarys_router_data() {
    let [nets, leases, routers, picker] = router_reads(router_view_handler(false));
    // The category picker lists the primary's router networks and clients too.
    let p = picker.to_string();
    assert!(p.contains("vlan-30") && p.contains("vlan-40"), "{p}");
    assert!(p.contains("kids-tablet"), "{p}");
    let n = names(&nets);
    for want in ["LAN", "vlan-30", "vlan-40"] {
        assert!(n.contains(&want), "{want} missing from {n:?}");
    }
    let kids = nets["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["name"] == "vlan-30")
        .unwrap();
    assert_eq!(kids["vlan"], 30);
    assert_eq!(kids["gateway"], "192.168.1.1");
    assert!(nets.get("missingNodes").is_none(), "{nets}");
    assert!(
        leases["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["hostname"] == "kids-tablet" && l["router"] == "udm"),
        "{leases}"
    );
    let r = &routers["items"][0];
    assert_eq!(r["status"]["state"], "ok");
    assert_eq!(r["status"]["devices"], 12);
    assert_eq!(r["status"]["networks"], 3);
    assert_eq!(r["status"]["lastPoll"], 1234);
    assert_eq!(r["status"]["polledBy"], "the primary");
    assert!(r["status"]["readBy"].is_string(), "{r}");
    assert!(routers.get("missingNodes").is_none(), "{routers}");
}

/// REQ: API-013, API-016 (T24.41, N-1) - a primary that is away (silent) or too old to know the
/// read leaves the replica's own answer, with the primary named in `missingNodes`: no error, and
/// the router shows as not read here.
#[test]
fn api_013_a_replica_answers_without_the_primarys_router_data() {
    let silent: wrendns_cluster::net::RpcHandler =
        Arc::new(|_p, _k, _b| Box::pin(std::future::pending::<Result<Vec<u8>, String>>()));
    for (label, handler) in [
        ("older primary", router_view_handler(true)),
        ("silent primary", silent),
    ] {
        let [nets, leases, routers, _] = router_reads(handler);
        assert!(!names(&nets).contains(&"LAN"), "{label}: {nets}");
        for v in [&nets, &leases, &routers] {
            assert_eq!(
                v["missingNodes"].as_array().map(Vec::len),
                Some(1),
                "{label}: {v}"
            );
        }
        let r = &routers["items"][0];
        assert_eq!(r["status"]["state"], "skipped", "{label}");
        assert!(r["status"].get("readBy").is_none(), "{label}: {r}");
    }
}

/// REQ: API-013, API-016 (T24.41 recheck, T24.42) - with no primary known (an election: no member
/// reports itself primary) the routers read still names "the primary" as missing, and answers
/// 200 from the replica's own data.
#[test]
fn api_013_no_known_primary_still_names_the_primary() {
    let silent: wrendns_cluster::net::RpcHandler =
        Arc::new(|_p, _k, _b| Box::pin(std::future::pending::<Result<Vec<u8>, String>>()));
    let body = finish_within(move || {
        let rt = multi_thread_runtime(2);
        let (replica, primary, stop, dirs) = rt.block_on(replica_of(silent));
        let h = rt.block_on(async { harness_in(STORED_ROUTER, Some(Arc::clone(&replica))) });
        h.src.routers.put("udm", replica_status());
        // The old primary steps down: no member says it is the primary any more.
        primary
            .set_role(wrendns_cluster::node::Role::Replica, 99)
            .unwrap();
        let known = rt.block_on(async {
            for _ in 0..600 {
                if replica.members().iter().all(|m| !m.primary) {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            true
        });
        let out = rt.block_on(async {
            let (status, _, text) = h.send(h.request("GET", "/api/v1/routers", None)).await;
            assert_eq!(status, StatusCode::OK, "{text}");
            serde_json::from_str::<serde_json::Value>(&text).unwrap()
        });
        let _ = stop.send(true);
        rt.shutdown_background();
        drop((h, replica, primary, dirs));
        (known, out)
    });
    let (still_known, routers) = body;
    // The role change reaches the replica with a heartbeat; when it has not within the wait the
    // primary is still "known" and the label names it instead.
    let missing = routers["missingNodes"].as_array().expect("missingNodes");
    assert_eq!(missing.len(), 1, "{routers}");
    if !still_known {
        assert_eq!(missing[0], "the primary", "{routers}");
    }
}

/// How many requests reached the primary's handler for `read` (a substring of the read's JSON).
fn counting_handler(
    read: &'static str,
    count: Arc<std::sync::atomic::AtomicUsize>,
    answer: bool,
) -> wrendns_cluster::net::RpcHandler {
    Arc::new(move |_peer, _kind, body| {
        let hit = String::from_utf8_lossy(&body).contains(read);
        if hit {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Box::pin(async move {
            if hit && !answer {
                // A primary that is away: the call waits out its deadline.
                std::future::pending::<()>().await;
            }
            Err("unknown read".to_owned())
        })
    })
}

/// REQ: API-013 (T24.42, T24.41 recheck L1) - a failed read of the primary's routers is
/// remembered for a few seconds: a page that makes several reads (Networks, leases, the profile
/// picker) asks the away primary once, not once per read.
#[test]
fn api_013_a_failed_primary_router_read_is_cached() {
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let handler = counting_handler("router_view", Arc::clone(&count), false);
    let reads = router_reads(handler);
    for v in &reads[..3] {
        assert_eq!(v["missingNodes"].as_array().map(Vec::len), Some(1), "{v}");
    }
    assert_eq!(
        count.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "three reads, one call to the away primary"
    );
}

/// REQ: API-013, CLU-004 (T24.42) - the groups the category and list pages and the support
/// package use come from this node alone: with the primary away they ask it nothing.
#[test]
fn api_013_internal_group_reads_never_wait_on_the_primary() {
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let handler = counting_handler("router_view", Arc::clone(&count), false);
    let (took, n) = finish_within(move || {
        let rt = multi_thread_runtime(2);
        let (replica, primary, stop, dirs) = rt.block_on(replica_of(handler));
        let h = rt.block_on(async { harness_in(STORED_ROUTER, Some(Arc::clone(&replica))) });
        h.src.routers.put("udm", replica_status());
        let local: Shared = Arc::new(crate::api_backend::ApiBackend {
            src: Arc::clone(&h.src),
        });
        let fed = Arc::new(crate::federated::Federated::new(
            local,
            Arc::clone(&replica),
            Arc::clone(&h.src.cmdb),
        ));
        let started = std::time::Instant::now();
        let f2 = Arc::clone(&fed);
        let n = rt.block_on(async move {
            tokio::task::spawn_blocking(move || f2.groups_local().len())
                .await
                .unwrap()
        });
        let took = started.elapsed();
        // The user-facing list does ask the primary (the contrast that gives the test its point).
        rt.block_on(async move {
            tokio::task::spawn_blocking(move || fed.groups().len())
                .await
                .unwrap()
        });
        let _ = stop.send(true);
        rt.shutdown_background();
        drop((h, replica, primary, dirs));
        (took, n)
    });
    assert!(n >= 1, "the default group is listed");
    assert!(took < Duration::from_millis(1500), "waited {took:?}");
    // Only the user-facing `groups()` asked: one call, after the local read had finished.
    assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
}

use wrendns_api::secrets_api::{SecretMeta, SecretNode, SecretStamp, SecretsStatus};

fn meta(name: &str, seq: u64, health: &str) -> SecretMeta {
    SecretMeta {
        name: name.into(),
        kind: "text".into(),
        set: true,
        stamp: SecretStamp { epoch: 1, seq },
        updated: None,
        updated_by: None,
        origin: Some("cluster".into()),
        health: Some(health.into()),
        used_by: Vec::new(),
        nodes: vec![SecretNode {
            node: "x".into(),
            applied: true,
            unreadable: health != "readable",
            state: String::new(),
            stamp: None,
        }],
    }
}

fn roster(
    label: &str,
    kind: crate::secrets_api::MemberKind,
    items: Option<Vec<SecretMeta>>,
) -> crate::secrets_api::RosterNode {
    crate::secrets_api::RosterNode {
        label: label.into(),
        kind,
        items,
    }
}

/// REQ: API-015, CLU-002 (T24.42) - every full member is listed for each secret with the stamp it
/// holds and a state (applied, missing, behind, unreadable, unknown); a resolver pod and a witness
/// are listed as not holding any, by design; warnings name each full member that lacks one; the
/// answer carries stamps and health only.
#[test]
fn api_015_t24_42_every_member_is_listed_with_what_it_holds() {
    use crate::secrets_api::MemberKind::{Full, Resolver, Witness};
    let canonical = SecretsStatus {
        items: vec![
            meta("router-key", 3, "readable"),
            meta("hook", 2, "readable"),
        ],
        ..SecretsStatus::default()
    };
    let members = [
        roster(
            "node-b",
            Full,
            Some(vec![
                meta("router-key", 3, "readable"),
                meta("hook", 2, "readable"),
            ]),
        ),
        roster(
            "node-a",
            Full,
            Some(vec![meta("router-key", 3, "readable")]),
        ),
        roster(
            "node-c",
            Full,
            Some(vec![
                meta("router-key", 2, "readable"),
                meta("hook", 2, "unreadable"),
            ]),
        ),
        roster("node-d", Full, None),
        roster("pod-a", Resolver, None),
        roster("w", Witness, None),
    ];
    let out = crate::secrets_api::with_members(canonical, &members);
    let state = |item: usize, node: &str| {
        out.items[item]
            .nodes
            .iter()
            .find(|n| n.node == node)
            .map(|n| (n.state.clone(), n.stamp.map(|s| s.seq)))
            .unwrap()
    };
    assert_eq!(state(0, "node-b"), ("applied".into(), Some(3)));
    assert_eq!(state(0, "node-a"), ("applied".into(), Some(3)));
    assert_eq!(state(0, "node-c"), ("behind".into(), Some(2)));
    assert_eq!(state(0, "node-d"), ("unknown".into(), None));
    assert_eq!(state(1, "node-a"), ("missing".into(), None));
    assert_eq!(state(1, "node-c"), ("unreadable".into(), Some(2)));
    // Only full members are per-secret rows.
    assert_eq!(out.items[0].nodes.len(), 4);
    let kinds: Vec<(&str, &str, u32)> = out
        .members
        .iter()
        .map(|m| (m.kind.as_str(), m.state.as_str(), m.held))
        .collect();
    assert_eq!(
        kinds,
        [
            ("full", "answered", 2),
            ("full", "answered", 1),
            ("full", "answered", 2),
            ("full", "unknown", 0),
            ("resolver", "not_held", 0),
            ("witness", "not_held", 0),
        ]
    );
    assert_eq!(out.missing_nodes, ["node-d"]);
    let w = out.warnings.join("\n");
    assert!(w.contains("`hook` is missing on node-a"), "{w}");
    assert!(
        w.contains("node-c holds an older version of `router-key`"),
        "{w}"
    );
    assert!(w.contains("node-c holds `hook` but can't read it"), "{w}");
    assert!(!w.contains("pod-a") && !w.contains("node-d"), "{w}");
    // No value, ciphertext or hash can be in it: the type has no such field.
    let json = serde_json::to_string(&out).unwrap();
    assert!(
        !json.contains("value") && !json.contains("cipher"),
        "{json}"
    );
}

/// REQ: API-015 (T24.42) - the same list whichever node is asked: the order of the roster does
/// not change what each secret shows per member.
#[test]
fn api_015_t24_42_the_list_is_the_same_on_every_node() {
    use crate::secrets_api::MemberKind::Full;
    let canon = || SecretsStatus {
        items: vec![meta("router-key", 3, "readable")],
        ..SecretsStatus::default()
    };
    let forward = [
        roster(
            "node-a",
            Full,
            Some(vec![meta("router-key", 3, "readable")]),
        ),
        roster(
            "node-b",
            Full,
            Some(vec![meta("router-key", 3, "readable")]),
        ),
    ];
    let reversed = [forward[1].clone(), forward[0].clone()];
    let (from_one, from_two) = (
        crate::secrets_api::with_members(canon(), &forward),
        crate::secrets_api::with_members(canon(), &reversed),
    );
    let sorted = |s: &SecretsStatus| {
        let mut rows: Vec<(String, String)> = s.items[0]
            .nodes
            .iter()
            .map(|n| (n.node.clone(), n.state.clone()))
            .collect();
        rows.sort();
        rows
    };
    assert_eq!(sorted(&from_one), sorted(&from_two));
    let members = |s: &SecretsStatus| {
        let mut rows: Vec<(String, String, String, u32)> = s
            .members
            .iter()
            .map(|m| (m.node.clone(), m.kind.clone(), m.state.clone(), m.held))
            .collect();
        rows.sort();
        rows
    };
    assert_eq!(members(&from_one), members(&from_two));
    assert_eq!(from_one.warnings.len(), from_two.warnings.len());
    assert!(from_one.warnings.is_empty() && from_one.missing_nodes.is_empty());
}

/// What a primary answers to a secrets read: one stored secret, stamp 1.3, readable.
fn secrets_handler(answer: bool) -> wrendns_cluster::net::RpcHandler {
    Arc::new(move |_peer, _kind, body| {
        let hit = answer && String::from_utf8_lossy(&body).contains("secrets_status");
        Box::pin(async move {
            if !hit {
                return Err("unknown read".to_owned());
            }
            let st = SecretsStatus {
                items: vec![meta("router-key", 3, "readable")],
                ..SecretsStatus::default()
            };
            serde_json::to_vec(&st).map_err(|e| e.to_string())
        })
    })
}

fn secrets_list(handler: wrendns_cluster::net::RpcHandler) -> serde_json::Value {
    finish_within(move || {
        let rt = multi_thread_runtime(2);
        let (replica, primary, stop, dirs) = rt.block_on(replica_of(handler));
        let h = rt.block_on(async { harness_in("", Some(Arc::clone(&replica))) });
        let out = rt.block_on(async {
            let (status, _, text) = h.send(h.request("GET", "/api/v1/secrets", None)).await;
            assert_eq!(status, StatusCode::OK, "{text}");
            serde_json::from_str::<serde_json::Value>(&text).unwrap()
        });
        let _ = stop.send(true);
        rt.shutdown_background();
        drop((h, replica, primary, dirs));
        out
    })
}

/// REQ: API-015, CLU-002 (T24.42) - on a replica of a real two-node cluster the list shows both
/// full members for the primary's secret: the primary applied, this replica (which has none)
/// missing, with a warning.
#[test]
fn api_015_t24_42_a_replica_lists_every_full_member() {
    let v = secrets_list(secrets_handler(true));
    let item = &v["items"][0];
    assert_eq!(item["name"], "router-key", "{v}");
    let nodes = item["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 2, "{v}");
    let by = |n: &str| nodes.iter().find(|x| x["node"] == n).unwrap();
    assert_eq!(by("k8s")["state"], "applied", "{v}");
    assert_eq!(by("pi")["state"], "missing", "{v}");
    assert_eq!(v["members"].as_array().unwrap().len(), 2, "{v}");
    assert!(
        v["warnings"][0].as_str().unwrap().contains("missing on pi"),
        "{v}"
    );
    assert!(v.get("missingNodes").is_none(), "{v}");
}

/// REQ: API-015, CLU-002 (T24.42, N-1) - a primary that does not answer (or is too old to know
/// the read) is shown as unknown and named in `missingNodes`; the list is this node's own, marked
/// stale, and the answer is still a 200.
#[test]
fn api_015_t24_42_a_member_that_does_not_answer_is_unknown() {
    let v = secrets_list(secrets_handler(false));
    assert_eq!(v["stale"], true, "{v}");
    assert_eq!(v["missingNodes"], serde_json::json!(["k8s"]), "{v}");
    let primary = v["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["node"] == "k8s")
        .unwrap();
    assert_eq!(primary["state"], "unknown", "{v}");
}

/// REQ: API-015 (T24.42) - an `ahead` member warns that the list is stale, and a member still
/// holding a name the list no longer has set is named.
#[test]
fn api_015_t24_42_ahead_and_deleted_secrets_warn() {
    use crate::secrets_api::MemberKind::Full;
    let canon = SecretsStatus {
        items: vec![meta("router-key", 3, "readable")],
        ..SecretsStatus::default()
    };
    let out = crate::secrets_api::with_members(
        canon,
        &[
            roster(
                "node-a",
                Full,
                Some(vec![meta("router-key", 3, "readable")]),
            ),
            roster(
                "node-b",
                Full,
                Some(vec![
                    meta("router-key", 4, "readable"),
                    meta("gone", 1, "readable"),
                ]),
            ),
        ],
    );
    let w = out.warnings.join(
        "
",
    );
    assert!(
        w.contains("node-b holds a newer version of `router-key`"),
        "{w}"
    );
    assert!(w.contains("node-b still holds `gone`"), "{w}");
}

/// A primary that answers the trust anchor read with one following node holding a key in its
/// hold-down; every other read it refuses.
fn anchors_handler() -> wrendns_cluster::net::RpcHandler {
    Arc::new(|_peer, _kind, body| {
        let known = String::from_utf8_lossy(&body).contains("trust_anchors");
        Box::pin(async move {
            if !known {
                return Err("unknown read".to_owned());
            }
            let rows = vec![wrendns_api::model::TrustAnchorStatus {
                node: None,
                mode: "following".into(),
                keys: vec![
                    wrendns_api::model::TrustAnchorKey {
                        key_tag: 20326,
                        algorithm: 8,
                        flags: 257,
                        state: "valid".into(),
                        since_s: None,
                        trusted_at_s: None,
                    },
                    wrendns_api::model::TrustAnchorKey {
                        key_tag: 11111,
                        algorithm: 8,
                        flags: 257,
                        state: "add_pend".into(),
                        since_s: Some(1_000),
                        trusted_at_s: Some(1_000 + 2_592_000),
                    },
                ],
                last_reading_s: Some(2_000),
                next_reading_s: None,
                last_error: None,
            }];
            serde_json::to_vec(&rows).map_err(|e| e.to_string())
        })
    })
}

/// `GET /api/v1/dnssec/anchors` on a replica whose primary runs `features`.
fn anchors_read(features: Option<Vec<String>>) -> serde_json::Value {
    finish_within(move || {
        let rt = multi_thread_runtime(2);
        let (replica, primary, stop, dirs) =
            rt.block_on(replica_of_announcing(anchors_handler(), features));
        let h = rt.block_on(async { harness_in("", Some(Arc::clone(&replica))) });
        let v = rt.block_on(async {
            let (status, _, text) = h
                .send(h.request("GET", "/api/v1/dnssec/anchors", None))
                .await;
            assert_eq!(status, StatusCode::OK, "{text}");
            serde_json::from_str::<serde_json::Value>(&text).unwrap()
        });
        let _ = stop.send(true);
        rt.shutdown_background();
        drop((h, replica, primary, dirs));
        v
    })
}

/// REQ: DNS-906 (T40.5 AC4) - each node keeps its own trust anchors, and the API shows every
/// node's: this node's own entry and the primary's, each labelled with its node and its own
/// keys (one has a key in hold-down; the other's list is this node's, with no peer's keys mixed in).
#[test]
fn dns_906_the_api_shows_every_nodes_anchors() {
    let v = anchors_read(None);
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "this node and the primary: {v}");
    assert!(items.iter().all(|i| i["node"].is_string()), "{v}");
    let theirs = items
        .iter()
        .find(|i| i["keys"].as_array().is_some_and(|k| k.len() == 2))
        .unwrap_or_else(|| panic!("the primary's keys are listed: {v}"));
    assert_eq!(theirs["mode"], "following");
    assert!(
        theirs["keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k["state"] == "add_pend" && k["keyTag"] == 11111),
        "{v}"
    );
    let mine = items.iter().find(|i| !std::ptr::eq(*i, theirs)).unwrap();
    assert_ne!(mine["node"], theirs["node"], "{v}");
    assert!(v.get("missingNodes").is_none(), "{v}");
}

/// REQ: DNS-906 (T40.5), DSC-908 (the gate) - a mixed cluster: a member whose build does not
/// announce the `rfc5011` feature is not asked (it would refuse the read), and is listed as
/// `unsupported` instead of failing the whole read or being counted as missing.
#[test]
fn dns_906_an_older_member_is_listed_as_not_supported() {
    let v = anchors_read(Some(Vec::new()));
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{v}");
    let old = items.iter().find(|i| i["mode"] == "unsupported").unwrap();
    assert_eq!(old["keys"].as_array().unwrap().len(), 0);
    assert!(old["node"].is_string());
    assert!(
        items.iter().any(|i| i["mode"] != "unsupported"),
        "this node still answers: {v}"
    );
    assert!(
        v.get("missingNodes").is_none(),
        "not missing, not failed: {v}"
    );
}

/// REQ: API-902 (T27.14g0, ADR-1113), CLU-010 - a member announces its API URL in its Hello, the
/// member list carries it, and a change of the address reaches the others in a heartbeat, without
/// a reconnect. A member announcing no URL is listed with none; the gate feature is announced.
#[test]
fn api_902_a_members_api_url_is_announced_in_the_hello_and_refreshed_in_heartbeats() {
    finish_within(|| {
        let rt = multi_thread_runtime(2);
        let (replica, primary, stop, dirs) = rt.block_on(replica_of_announcing_url(
            anchors_handler(),
            None,
            "https://192.0.2.10:8443",
        ));
        let theirs = |c: &Arc<Cluster>| {
            c.members()
                .into_iter()
                .find(|m| m.primary)
                .map(|m| (m.api_url, m.features))
        };
        // The Hello carried it, and the gate feature with it.
        let (url, features) = theirs(&replica).expect("the primary is a member");
        assert_eq!(url, "https://192.0.2.10:8443");
        assert!(wrendns_cluster::gate::knows(
            &features,
            wrendns_cluster::gate::Feature::MemberApiAddress
        ));
        // The cluster view lists it (this node's own, and the member's).
        let view = crate::cluster::view(&replica, &crate::host::HostMonitor::default());
        let primary_row = view.nodes.iter().find(|n| !n.this_node).unwrap();
        assert_eq!(
            primary_row.api_url.as_deref(),
            Some("https://192.0.2.10:8443")
        );
        // A moved address (a confirmed change) is announced by the next heartbeat.
        primary.set_api_url("https://192.0.2.10:9443");
        let mut seen = String::new();
        for _ in 0..400 {
            seen = theirs(&replica).map(|t| t.0).unwrap_or_default();
            if seen == "https://192.0.2.10:9443" {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(seen, "https://192.0.2.10:9443", "a heartbeat refreshes it");
        // No URL: announced as empty, listed as none.
        primary.set_api_url("");
        for _ in 0..400 {
            seen = theirs(&replica).map(|t| t.0).unwrap_or_default();
            if seen.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(seen.is_empty(), "an emptied URL is emptied: {seen}");
        let _ = stop.send(true);
        rt.shutdown_background();
        drop((replica, primary, dirs));
    });
}

/// REQ: API-902 (T27.14g0, AC 2), CLU-010 - a mixed cluster: a member whose feature list lacks
/// `member_api_address` (an older build) announces no URL even when one is set, is listed with
/// none, does not satisfy the gate, and so is not asked for its settings.
#[test]
fn api_902_a_member_without_the_feature_announces_no_url_and_is_not_asked() {
    finish_within(|| {
        let rt = multi_thread_runtime(2);
        let old: Vec<String> = wrendns_cluster::gate::own_features()
            .into_iter()
            .filter(|f| f != wrendns_cluster::gate::Feature::MemberApiAddress.name())
            .collect();
        let (replica, primary, stop, dirs) = rt.block_on(replica_of_announcing_url(
            anchors_handler(),
            Some(old),
            "https://192.0.2.10:8443",
        ));
        let (url, features) = replica
            .members()
            .into_iter()
            .find(|m| m.primary)
            .map(|m| (m.api_url, m.features))
            .expect("the primary is a member");
        assert_eq!(url, "", "an older build announces none");
        assert!(!wrendns_cluster::gate::knows(
            &features,
            wrendns_cluster::gate::Feature::MemberApiAddress
        ));
        let view = crate::cluster::view(&replica, &crate::host::HostMonitor::default());
        let row = view.nodes.iter().find(|n| !n.this_node).unwrap();
        assert_eq!(row.api_url, None, "listed with no address");
        let _ = stop.send(true);
        rt.shutdown_background();
        drop((replica, primary, dirs));
    });
}

/// REQ: API-904 (T27.14g), CLU-010 - a mixed cluster over the real channel: a member announces the
/// `guarded_confirm_relay` feature in its Hello, and a member of an older build (one that lacks it
/// in its feature list) is seen as not knowing it, so the primary refuses to send it a relayed
/// confirm. The URL it announces (`api_url`) is a plain string in the same Hello: an older member's
/// reading of the new feature changes nothing about it.
#[test]
fn api_904_a_member_announces_the_relay_feature_and_an_older_one_does_not() {
    use wrendns_cluster::gate::{Feature, knows};
    finish_within(|| {
        let rt = multi_thread_runtime(2);
        // This build: announced, and the member list the guarded engine reads says so.
        let (replica, primary, stop, dirs) = rt.block_on(replica_of_announcing_url(
            anchors_handler(),
            None,
            "https://192.0.2.10:8443",
        ));
        let features = replica
            .members()
            .into_iter()
            .find(|m| m.primary)
            .map(|m| m.features)
            .expect("the primary is a member");
        assert!(knows(&features, Feature::GuardedConfirmRelay));
        assert!(knows(&features, Feature::MemberApiAddress));
        let _ = stop.send(true);
        drop((replica, primary, dirs));
        // An older build: no `guarded_confirm_relay` in its list (it may still know the address).
        let old: Vec<String> = wrendns_cluster::gate::own_features()
            .into_iter()
            .filter(|f| f != Feature::GuardedConfirmRelay.name())
            .collect();
        let (replica, primary, stop, dirs) = rt.block_on(replica_of_announcing_url(
            anchors_handler(),
            Some(old),
            "https://192.0.2.10:8443",
        ));
        let (url, features) = replica
            .members()
            .into_iter()
            .find(|m| m.primary)
            .map(|m| (m.api_url, m.features))
            .expect("the primary is a member");
        assert!(!knows(&features, Feature::GuardedConfirmRelay));
        assert!(knows(&features, Feature::MemberApiAddress));
        assert_eq!(url, "https://192.0.2.10:8443");
        let _ = stop.send(true);
        rt.shutdown_background();
        drop((replica, primary, dirs));
    });
}

/// REQ: CLD-904, CLD-919, CLU-002 (T36.10b b3) - a replica that can't reach its primary refuses a
/// DNS provider action with 503 instead of running it: nothing is written to its own ledger.
#[test]
fn cld_919_a_replica_without_its_primary_refuses_an_adopt() {
    let (status, rows) = finish_within(|| {
        let rt = multi_thread_runtime(2);
        let handler = counting_handler(
            "none",
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            false,
        );
        let (replica, primary, _stop, dirs) = rt.block_on(replica_never_connected(handler));
        let h = rt.block_on(async { harness_in("", Some(Arc::clone(&replica))) });
        let local: Shared = Arc::new(crate::api_backend::ApiBackend {
            src: Arc::clone(&h.src),
        });
        let fed = Arc::new(crate::federated::Federated::new(
            local,
            Arc::clone(&replica),
            Arc::clone(&h.src.cmdb),
        ));
        assert!(replica.reachable_primary().is_none(), "never connected");
        let r = rt.block_on(fed.dns_provider_op(wrendns_api::DnsProviderOp {
            name: "fake".into(),
            action: wrendns_api::DnsProviderAction::Adopt {
                record: "a.example.net".into(),
                record_type: "TXT".into(),
            },
            by: "admin".into(),
            remote: None,
            reason: None,
        }));
        let status = r.map_or_else(|p| p.status, |_| 0);
        let rows = h.src.auth.get().map_or(0, |a| {
            crate::dns_provider::ledger::Ledger(a.state())
                .list("fake")
                .len()
        });
        rt.shutdown_background();
        drop((h, replica, primary, dirs));
        (status, rows)
    });
    assert_eq!(status, 503);
    assert_eq!(rows, 0, "no ledger row on the replica");
}

/// REQ: OBS-003, OBS-902, CLU-002 (T26.7, ADR-1122 section 6) - a cluster-wide search with `answer`
/// goes only to the peers that announce the query-log answers feature: an older peer drops the
/// unknown key and would answer its newest rows unfiltered, which would show as matches. Such a peer
/// is asked nothing, is named in `missingNodes` and gives no rows; a peer that announces the feature
/// is asked, and a search without `answer` asks every peer as before.
#[test]
fn obs_003_answer_search_skips_peers_that_do_not_announce_the_feature() {
    let asked_by = |features: Option<Vec<String>>, answer: Option<&str>| {
        let answer = answer.map(str::to_owned);
        finish_within(move || {
            let rt = multi_thread_runtime(2);
            let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let (replica, primary, stop, dirs) = rt.block_on(replica_of_announcing(
                counting_handler("queries", Arc::clone(&count), true),
                features,
            ));
            let h = rt.block_on(async { harness_in("", Some(Arc::clone(&replica))) });
            let local: Shared = Arc::new(crate::api_backend::ApiBackend {
                src: Arc::clone(&h.src),
            });
            let shared: Shared = Arc::new(crate::federated::Federated::new(
                local,
                Arc::clone(&replica),
                Arc::clone(&h.src.cmdb),
            ));
            let (rows, missing) = rt.block_on(async {
                let b = wrendns_api::request_backend(&shared);
                tokio::spawn(async move {
                    let p = wrendns_api::model::QueryParams {
                        answer,
                        ..Default::default()
                    };
                    let page = b.queries(&p, 0, 0, 100);
                    let rows = page.map_or(0, |p| p.items.len());
                    (rows, b.missing_nodes())
                })
                .await
                .unwrap()
            });
            let _ = stop.send(true);
            rt.shutdown_background();
            drop((h, replica, primary, dirs));
            (
                count.load(std::sync::atomic::Ordering::SeqCst),
                rows,
                missing,
            )
        })
    };
    // An older peer (no features announced): not asked, named, no rows.
    let (asked, rows, missing) = asked_by(Some(Vec::new()), Some("192.0.2.7"));
    assert_eq!(asked, 0, "an older peer is not sent the answer filter");
    assert_eq!(rows, 0);
    assert_eq!(missing.len(), 1, "the older peer is named: {missing:?}");
    // The same peer, asked with no answer filter: asked as before.
    let (asked, _, _) = asked_by(Some(Vec::new()), None);
    assert_eq!(asked, 1);
    // A peer of this build announces the feature: asked.
    let (asked, _, _) = asked_by(None, Some("192.0.2.7"));
    assert_eq!(asked, 1);
}

// REQ: CLU-010, OBS-003 (#202) — forward (`order=asc`) queries skip peers that do not announce
// `qlog_forward`, naming them in `missingNodes`; peers announcing current features are asked.
#[test]
fn clu_010_obs_003_forward_queries_skips_n_minus_1_peer() {
    let asked_by = |features: Option<Vec<String>>| {
        finish_within(move || {
            let rt = multi_thread_runtime(2);
            let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let (replica, primary, stop, dirs) = rt.block_on(replica_of_announcing(
                counting_handler("queries_forward", Arc::clone(&count), true),
                features,
            ));
            let h = rt.block_on(async { harness_in("", Some(Arc::clone(&replica))) });
            let local: Shared = Arc::new(crate::api_backend::ApiBackend {
                src: Arc::clone(&h.src),
            });
            let shared: Shared = Arc::new(crate::federated::Federated::new(
                local,
                Arc::clone(&replica),
                Arc::clone(&h.src.cmdb),
            ));
            let (rows, missing) = rt.block_on(async {
                let b = wrendns_api::request_backend(&shared);
                tokio::spawn(async move {
                    let p = wrendns_api::model::QueryParams {
                        order: Some(wrendns_api::model::QueryOrder::Asc),
                        ..Default::default()
                    };
                    let page = b.queries(&p, 0, 0, 100);
                    let rows = page.map_or(0, |p| p.items.len());
                    (rows, b.missing_nodes())
                })
                .await
                .unwrap()
            });
            let _ = stop.send(true);
            rt.shutdown_background();
            drop((h, replica, primary, dirs));
            (
                count.load(std::sync::atomic::Ordering::SeqCst),
                rows,
                missing,
            )
        })
    };
    let (asked, rows, missing) = asked_by(Some(Vec::new()));
    assert_eq!(asked, 0, "an older peer is not sent queries_forward");
    assert_eq!(rows, 0);
    assert_eq!(missing.len(), 1, "the older peer is named: {missing:?}");
    let (asked, _, _) = asked_by(None);
    assert_eq!(asked, 1, "a current peer is asked queries_forward");
}

// REQ: CLU-002, OBS-003 (#202) — a peer returning a garbage or oversized `nextCursor` on a
// forward query is marked missing and ignored so it cannot wedge polling with HTTP 400.
#[test]
fn clu_002_obs_003_forward_queries_ignores_peer_with_invalid_cursor() {
    for bad_tip in ["not-a-valid-cursor".to_owned(), "9.".repeat(3000)] {
        let bad_tip_for_handler = bad_tip.clone();
        let (next_cursor, missing) = finish_within(move || {
            let rt = multi_thread_runtime(2);
            let handler: wrendns_cluster::net::RpcHandler = Arc::new(move |_peer, _kind, body| {
                let is_fwd = String::from_utf8_lossy(&body).contains("queries_forward");
                let tip = bad_tip_for_handler.clone();
                Box::pin(async move {
                    if !is_fwd {
                        return Err("unknown read".to_owned());
                    }
                    let page = wrendns_api::model::QueryPage {
                        items: Vec::new(),
                        next_cursor: Some(tip),
                        has_more: Some(false),
                        scanned: wrendns_api::model::ScanStats::default(),
                        missing_nodes: Vec::new(),
                        client_truncated: false,
                        location_unavailable: None,
                    };
                    serde_json::to_vec(&page).map_err(|e| e.to_string())
                })
            });
            let (replica, primary, stop, dirs) = rt.block_on(replica_of_announcing(handler, None));
            let qlog_dir = tempfile::tempdir().unwrap();
            let mut cfg = wrendns_config::Config::default();
            cfg.node.data_dir =
                wrendns_config::SafeString::new(qlog_dir.path().to_str().unwrap()).unwrap();
            cfg.telemetry.qlog.enabled = true;
            let mut src = crate::http::tests::sources();
            src.config.store(Arc::new(cfg.clone()));
            let (qlog_sink, qlog_stats) = crate::server::query_log(&cfg, None);
            src.qlog = qlog_stats;
            src.cluster = Some(Arc::clone(&replica));
            let src = Arc::new(src);
            let local: Shared = Arc::new(crate::api_backend::ApiBackend {
                src: Arc::clone(&src),
            });
            let shared: Shared = Arc::new(crate::federated::Federated::new(
                local,
                Arc::clone(&replica),
                Arc::clone(&src.cmdb),
            ));
            let res = rt.block_on(async {
                let b = wrendns_api::request_backend(&shared);
                tokio::spawn(async move {
                    let p = wrendns_api::model::QueryParams {
                        order: Some(wrendns_api::model::QueryOrder::Asc),
                        ..Default::default()
                    };
                    let page = b.queries(&p, 0, 0, 100).expect("must not fail");
                    (page.next_cursor, b.missing_nodes())
                })
                .await
                .unwrap()
            });
            let _ = stop.send(true);
            rt.shutdown_background();
            drop((src, qlog_sink, replica, primary, dirs, qlog_dir));
            res
        });
        assert_eq!(
            missing.len(),
            1,
            "bad peer is named in missingNodes: {missing:?}"
        );
        let encoded = next_cursor.expect("returns decodable forward cursor");
        let decoded = wrendns_api::federation::decode_forward_cursor(&encoded)
            .expect("returned cursor must stay decodable");
        assert!(
            decoded.nodes.values().all(|v| v != &bad_tip),
            "bad tip leaked into cursor: {decoded:?}"
        );
    }
}

/// REQ: DSC-918 (T31.9b) - what the producer (here the primary) answers the feed's reads: a page
/// and a status from this build, or, from an older build, the error its handler gives a read it
/// can't decode.
fn feed_handler(old: bool) -> wrendns_cluster::net::RpcHandler {
    feed_handler_at(old, 1)
}

/// [`feed_handler`] with a producer at privacy level `level`.
fn feed_handler_at(old: bool, level: u8) -> wrendns_cluster::net::RpcHandler {
    feed_handler_split(old, level, level)
}

/// [`feed_handler`] whose status says `status_level` while its ring was written at `data_level`
/// (a producer that restarted at another level between two calls). Its data reads refuse a
/// forwarded read whose `min_level` is above `data_level`, as `Feed::check_level` does.
fn feed_handler_split(
    old: bool,
    status_level: u8,
    data_level: u8,
) -> wrendns_cluster::net::RpcHandler {
    use wrendns_api::observations_api::{FeedReply, ObservationPage, ObservationStatus};
    let level = status_level;
    Arc::new(move |_peer, _kind, body| {
        let text = String::from_utf8_lossy(&body).into_owned();
        let min_level = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v["req"]["min_level"].as_u64())
            .unwrap_or(0);
        Box::pin(async move {
            if old {
                return Err(
                    "bad read: unknown variant `observations`, expected one of `timeseries`, `top`"
                        .to_owned(),
                );
            }
            let reply = if text.contains("\"observations_status\"") {
                FeedReply::Status(Box::new(ObservationStatus {
                    enabled: true,
                    running: true,
                    producer: Some("the-primary".into()),
                    privacy_level: level,
                    ..ObservationStatus::default()
                }))
            } else if min_level > u64::from(data_level) {
                FeedReply::refused(&wrendns_api::observations_api::privacy_below(
                    u8::try_from(min_level).unwrap_or(u8::MAX),
                    data_level,
                ))
            } else if text.contains("\"observations\"") && text.contains("\"after\":null") {
                FeedReply::Refused {
                    code: wrendns_api::problem::Code::SnapshotRequired,
                    detail: "this cursor can't continue".into(),
                    hint: Some("Page the snapshot".into()),
                }
            } else if text.contains("\"observations\"") {
                FeedReply::Page(Box::new(ObservationPage {
                    producer: "the-primary".into(),
                    epoch: "00000000000000aa".into(),
                    floor: 1,
                    next: "00000000000000aa.3".into(),
                    more: false,
                    items: vec![serde_json::json!({"kind": "full", "source_record_id": "x"})],
                }))
            } else {
                FeedReply::NotProducer
            };
            serde_json::to_vec(&reply).map_err(|e| e.to_string())
        })
    })
}

/// REQ: DSC-918 (design section 3.3) - a token of the harness's admin: a user token of `scope`, or
/// an agent token with `agent` scopes; its bearer.
fn feed_token(h: &Harness, scope: &str, agent: Option<&str>) -> String {
    let (id, secret) = (
        wrendns_api::auth::crypto::random_id(),
        wrendns_api::auth::crypto::random_secret(),
    );
    let state = h.auth.state();
    state
        .create_token(
            &id,
            h.admin_id,
            "companion",
            &wrendns_api::auth::crypto::secret_hash(&secret),
            scope,
            None,
            crate::pipeline::unix_now(),
        )
        .unwrap();
    if let Some(a) = agent {
        state.set_token_agent(&id, a, None, None).unwrap();
    }
    format!("tt_{id}_{secret}")
}

/// `GET path` with `bearer`: its status and body.
async fn feed_get(h: &Harness, bearer: &str, path: &str) -> (StatusCode, serde_json::Value) {
    let mut req = h.request("GET", path, None);
    req.headers_mut()
        .insert("authorization", format!("Bearer {bearer}").parse().unwrap());
    let (status, _, text) = h.send(req).await;
    (
        status,
        serde_json::from_str::<serde_json::Value>(&text).unwrap_or_default(),
    )
}

/// A replica with the feed on (it is not the producer) asks the paths with a `cmdb:observe`
/// token; each status and body.
fn feed_reads(handler: wrendns_cluster::net::RpcHandler) -> Vec<(StatusCode, serde_json::Value)> {
    feed_reads_at(handler, None)
}

/// [`feed_reads`] on a replica at privacy level `level` (its `telemetry` is its own; set past the
/// validation, as a member's own file can differ from the producer's).
fn feed_reads_at(
    handler: wrendns_cluster::net::RpcHandler,
    level: Option<u8>,
) -> Vec<(StatusCode, serde_json::Value)> {
    finish_within(move || {
        let rt = multi_thread_runtime(2);
        let (replica, primary, stop, dirs) = rt.block_on(replica_of(handler));
        let h = rt.block_on(async {
            harness_in("[cmdb_feed]\nenabled = true\n", Some(Arc::clone(&replica)))
        });
        let mut cfg = (*h.src.config.load_full()).clone();
        if let Some(l) = level {
            cfg.telemetry.qlog.privacy_level = l;
        }
        let own = crate::discovery::runtime::own_of(Some(&replica), &cfg);
        let data = tempfile::tempdir().unwrap();
        let g = h.src.cmdb.next_generation();
        h.src.cmdb.reconcile(
            g,
            &cfg,
            data.path(),
            &own,
            crate::cmdb::thread::Feeds::default(),
        );
        assert!(!h.src.cmdb.feed().running(), "a replica does not produce");
        let bearer = feed_token(&h, "admin", Some("cmdb:observe"));
        let out = rt.block_on(async {
            let mut out = Vec::new();
            for path in [
                "/api/v1/observations?after=00000000000000aa.0",
                "/api/v1/observations",
                "/api/v1/observations/status",
                "/api/v1/observations/snapshot",
            ] {
                out.push(feed_get(&h, &bearer, path).await);
            }
            out
        });
        let _ = stop.send(true);
        rt.shutdown_background();
        drop((h, replica, primary, dirs, data));
        out
    })
}

/// REQ: DSC-918, CLU-002 (T31.9b AC 3; `dsc_918_non_producer_forwards_and_n1_is_unknown_call`) - a
/// node that is not the producer forwards the read: the producer's page, its 410 and its status
/// (with its privacy level) come back as they were; a producer of an older build that does not
/// know the read is a 503 that says "unknown call", never a page.
#[test]
fn dsc_918_non_producer_forwards_and_n1_is_unknown_call() {
    let r = feed_reads(feed_handler(false));
    assert_eq!(r[0].0, StatusCode::OK, "{:?}", r[0].1);
    assert_eq!(r[0].1["producer"], "the-primary");
    assert_eq!(r[0].1["items"][0]["source_record_id"], "x");
    assert_eq!(r[1].0, StatusCode::GONE, "{:?}", r[1].1);
    assert_eq!(r[1].1["code"], "snapshot_required");
    assert_eq!(r[2].0, StatusCode::OK, "{:?}", r[2].1);
    assert_eq!(r[2].1["privacy_level"], 1);
    assert_eq!(r[2].1["producer"], "the-primary");
    let old = feed_reads(feed_handler(true));
    for (status, body) in &old[..3] {
        assert_eq!(*status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(
            body["detail"]
                .as_str()
                .unwrap_or_default()
                .contains("unknown call"),
            "{body}"
        );
    }
}

/// REQ: DSC-918, DSC-922 (T31.9b review; ADR-1005 section 12) - a member at privacy level 2 does
/// not forward the observations or the snapshot to a producer at a lower level: it refuses itself,
/// so the producer's lower-level names never pass through it.
#[test]
fn dsc_918_level_2_member_does_not_forward() {
    let r = feed_reads_at(feed_handler(false), Some(2));
    for i in [0, 1, 3] {
        let (status, body) = &r[i];
        assert_eq!(body["code"], "privacy_level", "{i}: {body}");
        assert_ne!(*status, StatusCode::OK, "{i}: {body}");
        assert!(body.get("items").is_none(), "{i}: {body}");
    }
}

/// REQ: DSC-918, DSC-922 (T31.9b second review; ADR-1005 section 12, ADR-1118 note (m)) - a member
/// at privacy level 1 does not pass on a level-0 producer's records: the observations and the
/// snapshot are refused (422 `privacy_level`) and its status says it refuses them; at the
/// producer's level it forwards. A level-2 member's status says it refuses too.
#[test]
fn dsc_918_member_above_the_producers_level_does_not_forward() {
    let r = feed_reads_at(feed_handler_at(false, 0), Some(1));
    for i in [0, 1, 3] {
        let (status, body) = &r[i];
        assert_eq!(*status, StatusCode::UNPROCESSABLE_ENTITY, "{i}: {body}");
        assert_eq!(body["code"], "privacy_level", "{i}: {body}");
        assert!(body.get("items").is_none(), "{i}: {body}");
    }
    assert_eq!(r[2].0, StatusCode::OK, "{:?}", r[2].1);
    assert_eq!(r[2].1["privacy_level"], 0);
    assert_eq!(r[2].1["refused_here"], true, "{:?}", r[2].1);
    let same = feed_reads_at(feed_handler_at(false, 1), Some(1));
    assert_eq!(same[0].0, StatusCode::OK, "{:?}", same[0].1);
    assert_eq!(same[2].1["refused_here"], false, "{:?}", same[2].1);
    let two = feed_reads_at(feed_handler_at(false, 1), Some(2));
    assert_eq!(two[2].1["refused_here"], true, "{:?}", two[2].1);
}

/// REQ: DSC-918, DSC-922 (T31.9b third review; ADR-1005 section 12, ADR-1118 note (m)) - the level
/// travels with the forwarded read: a producer whose status says level 1 but whose ring was
/// written at level 0 (it restarted between two calls) refuses a level-1 member's read itself, so
/// no clear name passes through the member whatever the status said.
#[test]
fn dsc_918_the_members_level_travels_with_the_forwarded_read() {
    let r = feed_reads_at(feed_handler_split(false, 1, 0), Some(1));
    for i in [0, 1, 3] {
        let (status, body) = &r[i];
        assert_eq!(*status, StatusCode::UNPROCESSABLE_ENTITY, "{i}: {body}");
        assert_eq!(body["code"], "privacy_level", "{i}: {body}");
        assert!(body.get("items").is_none(), "{i}: {body}");
    }
}

/// REQ: DSC-918 (T31.9b review; design section 3.3; ADR-1118 note (m)) - the observations and the
/// snapshot are read only with an API token holding `cmdb:observe`: the admin's user token, a
/// `write` user token made before the feed and an agent token without the scope get 403; the
/// status stays readable by an operator's credential.
#[test]
fn dsc_918_feed_data_needs_a_cmdb_observe_token() {
    finish_within(move || {
        let rt = multi_thread_runtime(2);
        let h = rt
            .block_on(async { crate::credential_tests::harness("[cmdb_feed]\nenabled = true\n") });
        let cfg = h.src.config.load_full();
        let own = crate::discovery::runtime::own_of(None, &cfg);
        let data = tempfile::tempdir().unwrap();
        let g = h.src.cmdb.next_generation();
        h.src.cmdb.reconcile(
            g,
            &cfg,
            data.path(),
            &own,
            crate::cmdb::thread::Feeds::default(),
        );
        assert!(h.src.cmdb.feed().running(), "the standalone node produces");
        let write = feed_token(&h, "write", None);
        let observe = feed_token(&h, "admin", Some("cmdb:observe"));
        let other = feed_token(&h, "admin", Some("config:read analytics:read"));
        rt.block_on(async {
            for bearer in [h.bearer.as_str(), write.as_str(), other.as_str()] {
                for path in [
                    "/api/v1/observations/snapshot",
                    "/api/v1/observations?after=x",
                ] {
                    let (status, body) = feed_get(&h, bearer, path).await;
                    assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {body}");
                    assert!(body.get("items").is_none(), "{body}");
                }
            }
            let (status, _) = feed_get(&h, &h.bearer, "/api/v1/observations/status").await;
            assert_eq!(status, StatusCode::OK, "an operator reads the status");
            let (status, body) = feed_get(&h, &observe, "/api/v1/observations/snapshot").await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let (status, body) = feed_get(&h, &observe, "/api/v1/observations").await;
            assert_eq!(status, StatusCode::GONE, "{body}");
        });
        h.src.cmdb.feed().stop();
        rt.shutdown_background();
        drop((h, data));
    });
}

/// A primary that answers the rules read with one rule of its own.
fn rules_handler() -> wrendns_cluster::net::RpcHandler {
    Arc::new(move |_peer, _kind, body| {
        let asked = String::from_utf8_lossy(&body).contains("\"rules\"");
        Box::pin(async move {
            if !asked {
                return Err("unknown read".to_owned());
            }
            let rule = serde_json::json!([{
                "id": "r_primary", "action": "block", "domain": "primary-only.example",
                "match": "exact", "devices": [], "groups": [], "expires": null,
                "expiresInSeconds": null, "note": null, "createdBy": null, "created": null,
                "source": "api"
            }]);
            serde_json::to_vec(&rule).map_err(|e| e.to_string())
        })
    })
}

/// What `GET /api/v1/rules` answers on a replica joined to a primary with `handler`, as the
/// domains it lists.
fn replica_rule_domains(connect: bool) -> Vec<String> {
    finish_within(move || {
        let rt = multi_thread_runtime(2);
        let (replica, primary, stop, dirs) = rt.block_on(async {
            if connect {
                replica_of(rules_handler()).await
            } else {
                replica_never_connected(rules_handler()).await
            }
        });
        let h = rt.block_on(async { harness_in("", Some(Arc::clone(&replica))) });
        let (status, _, text) = rt.block_on(h.send(h.request("GET", "/api/v1/rules", None)));
        assert_eq!(status, StatusCode::OK, "{text}");
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let out = v["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["domain"].as_str().unwrap_or_default().to_owned())
            .collect();
        let _ = stop.send(true);
        rt.shutdown_background();
        drop((h, replica, primary, dirs));
        out
    })
}

/// REQ: CLU-002, API-002 (#349) - a replica's `GET /rules` answers the primary's rules, the
/// configuration its `ETag` comes from; with no primary reachable it answers its own (none here).
#[test]
fn clu_002_replica_rules_are_the_primarys() {
    assert_eq!(replica_rule_domains(true), ["primary-only.example"]);
    assert!(
        replica_rule_domains(false).is_empty(),
        "a replica without its primary answers its own rules"
    );
}

/// REQ: DSC-919 (T31.10b, ADR-1118 point 2) — AC 3: a device seen only on a cluster member
/// reaches the primary (and `GET /api/v1/clients` `lastSeenAt`) within a single merge round.
#[test]
fn dsc_919_device_seen_on_member_reaches_primary_in_one_merge() {
    finish_within(|| {
        let rt = multi_thread_runtime(2);
        let cfg = "[[client]]\nname = \"tablet\"\nid = \"dev_00000000000000000000000000000042\"\nmatch = [\"10.0.0.42\"]\n";
        let member_local = Arc::new(crate::device_last_seen::DeviceLastSeen::default());
        let seen_ts = 1_764_460_800_u64;
        member_local.note_local(
            "dev_00000000000000000000000000000042",
            Some("10.0.0.42"),
            seen_ts,
        );
        let member_for_rpc = Arc::clone(&member_local);
        let rpc: wrendns_cluster::net::RpcHandler = Arc::new(move |_peer, _kind, body| {
            let asked = String::from_utf8_lossy(&body).contains("\"device_last_seen\"");
            let snap = member_for_rpc.local_snapshot();
            Box::pin(async move {
                if !asked {
                    return Err("unknown read".to_owned());
                }
                serde_json::to_vec(&snap).map_err(|e| e.to_string())
            })
        });
        let (replica_cluster, primary_cluster, stop, dirs) = rt.block_on(replica_of(rpc));
        let h = rt.block_on(async { harness_in(cfg, Some(Arc::clone(&replica_cluster))) });
        assert_eq!(
            h.src
                .device_last_seen
                .merged_last_seen("dev_00000000000000000000000000000042"),
            None
        );
        let local: Shared = Arc::new(crate::api_backend::ApiBackend {
            src: Arc::clone(&h.src),
        });
        let fed = crate::federated::Federated::new(
            local,
            Arc::clone(&replica_cluster),
            Arc::clone(&h.src.cmdb),
        );
        // Run exactly one merge round off the runtime worker, matching device_last_seen::run.
        rt.block_on(async {
            let src = Arc::clone(&h.src);
            tokio::task::spawn_blocking(move || {
                crate::device_last_seen::merge_once(&src, &fed, seen_ts + 60);
            })
            .await
            .unwrap();
        });
        let rec = h
            .src
            .device_last_seen
            .merged_record("dev_00000000000000000000000000000042")
            .expect("merged record present after one merge");
        assert_eq!(rec.last_seen, seen_ts);
        assert_eq!(rec.matchers.get("10.0.0.42"), Some(&seen_ts));
        let api_clients = crate::api_backend::ApiBackend {
            src: Arc::clone(&h.src),
        }
        .clients();
        assert_eq!(
            api_clients
                .iter()
                .find(|c| c.name == "tablet")
                .and_then(|c| c.last_seen_at),
            Some(i64::try_from(seen_ts).unwrap())
        );
        let _ = stop.send(true);
        rt.shutdown_background();
        drop((h, replica_cluster, primary_cluster, dirs));
    });
}

/// REQ: CLD-903 (T36.7, ADR-1186) — the list before an unlink has the devices that another member saw,
/// and names a member that does not know the question instead of leaving its devices out unsaid.
#[test]
fn cld_903_the_devices_of_another_member_are_listed_and_an_older_one_is_named() {
    finish_within(|| {
        use wrendns_api::cloud_api::{CloudHostedDevice, HostedUse};
        for knows in [true, false] {
            let rt = multi_thread_runtime(2);
            let phone = CloudHostedDevice {
                key: "name:phone".into(),
                last_at_home: Some(1_764_460_800),
                ..CloudHostedDevice::default()
            };
            let theirs = HostedUse {
                known: true,
                since: 1_764_000_000,
                devices: vec![phone.clone()],
            };
            let rpc: wrendns_cluster::net::RpcHandler = Arc::new(move |_peer, _kind, body| {
                let asked = String::from_utf8_lossy(&body).contains("\"hosted_use\"");
                let theirs = theirs.clone();
                Box::pin(async move {
                    if !(asked && knows) {
                        return Err("unknown read".to_owned());
                    }
                    serde_json::to_vec(&theirs).map_err(|e| e.to_string())
                })
            });
            let (replica, primary, stop, dirs) = rt.block_on(replica_of(rpc));
            let h = rt.block_on(async { harness_in("", Some(Arc::clone(&replica))) });
            let local: Shared = Arc::new(crate::api_backend::ApiBackend {
                src: Arc::clone(&h.src),
            });
            let fed = crate::federated::Federated::new(
                local,
                Arc::clone(&replica),
                Arc::clone(&h.src.cmdb),
            );
            let (all, missing) = rt.block_on(async {
                tokio::task::spawn_blocking(move || (fed.hosted_use(), fed.missing_nodes()))
                    .await
                    .unwrap()
            });
            assert!(all.known);
            assert_eq!(all.devices, if knows { vec![phone] } else { vec![] });
            assert_eq!(missing.len(), usize::from(!knows), "{missing:?}");
            let _ = stop.send(true);
            rt.shutdown_background();
            drop((h, replica, primary, dirs));
        }
    });
}

/// REQ: CLD-929 (T36.7, ADR-1183 point 8) — over the cluster channel: the primary's keys and those of a
/// node that is gone are listed and kept, a key that it claims for this node is not, and a member with an
/// older build is named.
#[test]
fn cld_929_the_keys_of_another_member_are_listed_and_kept() {
    finish_within(|| {
        use wrendns_api::cloud_api::CloudCertificate;
        for knows in [true, false] {
            let rt = multi_thread_runtime(2);
            let rows: Arc<std::sync::OnceLock<Vec<CloudCertificate>>> = Arc::default();
            let told = Arc::clone(&rows);
            let rpc: wrendns_cluster::net::RpcHandler = Arc::new(move |_peer, _kind, body| {
                let asked = String::from_utf8_lossy(&body).contains("\"own_certificates\"");
                let told = told.get().cloned();
                Box::pin(async move {
                    match told {
                        Some(rows) if asked && knows => {
                            serde_json::to_vec(&rows).map_err(|e| e.to_string())
                        }
                        _ => Err("unknown read".to_owned()),
                    }
                })
            });
            let (replica, primary, stop, dirs) = rt.block_on(replica_of(rpc));
            let row = |node: &str, key: &str| CloudCertificate {
                node_id: node.into(),
                site: "example-dns.wrendns.net".into(),
                key_sha256: key.repeat(32),
                heard_at: crate::pipeline::unix_now(),
                ..CloudCertificate::default()
            };
            let theirs = primary.identity.meta.node_id.clone();
            rows.set(vec![
                row(&theirs, "a1"),
                row("00000000000000cc", "a2"),
                row(&replica.identity.meta.node_id, "a3"),
            ])
            .unwrap();
            let h = rt.block_on(async { harness_in("", Some(Arc::clone(&replica))) });
            let local: Shared = Arc::new(crate::api_backend::ApiBackend {
                src: Arc::clone(&h.src),
            });
            let fed = crate::federated::Federated::new(
                Arc::clone(&local),
                Arc::clone(&replica),
                Arc::clone(&h.src.cmdb),
            );
            let keys = |all: &[CloudCertificate]| {
                let mut v: Vec<_> = (all.iter())
                    .map(|c| (c.key_sha256[..2].to_owned(), c.removed))
                    .collect();
                v.sort();
                v
            };
            let want = if knows {
                vec![("a1".to_owned(), false), ("a2".to_owned(), true)]
            } else {
                vec![]
            };
            let (all, missing) = rt.block_on(async {
                tokio::task::spawn_blocking(move || (fed.own_certificates(), fed.missing_nodes()))
                    .await
                    .unwrap()
            });
            assert_eq!(keys(&all), want);
            assert_eq!(missing.len(), usize::from(!knows), "{missing:?}");
            // Nothing is kept by reading; the gathering keeps it, for when the primary is gone.
            assert_eq!(local.own_certificates(), []);
            rt.block_on(crate::cloud::own_certs::gather(&h.src, &replica));
            assert_eq!(keys(&local.own_certificates()), want);
            let _ = stop.send(true);
            rt.shutdown_background();
            drop((h, replica, primary, dirs));
        }
    });
}

/// REQ: DSC-919, API-901 (T46.1 AC 4) — over a real loopback mTLS cluster channel, the evaluating
/// node fetches both `DiscoveryHealth` and `InventoryAlerts` from the node `[discovery]`
/// designates, firing `infra_offline`, `infra_cpu`, `ip_conflict`, and `new_devices_burst`.
#[test]
#[allow(clippy::too_many_lines)] // builds peer health store + inventory + loopback mTLS cluster
fn dsc_919_t46_1_primary_reads_designated_discovery_health_and_inventory() {
    use crate::discovery::health_store::{HealthDeviceSample, HealthStore};
    use crate::discovery::inventory::{Inventory, NameKind, Observation, Source};

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let cfg = "[discovery]\nenabled = true\nnode = \"other-node\"\n";
    let now = 1_700_005_000u64;

    // Populate designated peer's HealthStore (one offline device, one high-CPU device).
    let store = Arc::new(HealthStore::default());
    let src_id = crate::cmdb::model::SourceId {
        kind: "snmp".to_owned(),
        instance: Some("sw1".to_owned()),
        feed: None,
    };
    store.record_source_poll(
        &src_id,
        &[
            HealthDeviceSample {
                device_id: "d-off".to_owned(),
                cpu_pct: None,
                mem_pct: None,
                storage_pct: None,
                temp_c: None,
            },
            HealthDeviceSample {
                device_id: "d-hot".to_owned(),
                cpu_pct: Some(95.0),
                mem_pct: None,
                storage_pct: None,
                temp_c: None,
            },
        ],
        &[],
        now - 600,
    );
    store.record_source_poll(
        &src_id,
        &[HealthDeviceSample {
            device_id: "d-hot".to_owned(),
            cpu_pct: Some(95.0),
            mem_pct: None,
            storage_pct: None,
            temp_c: None,
        }],
        &[],
        now - 300,
    );
    store.record_source_poll(
        &src_id,
        &[HealthDeviceSample {
            device_id: "d-hot".to_owned(),
            cpu_pct: Some(95.0),
            mem_pct: None,
            storage_pct: None,
            temp_c: None,
        }],
        &[],
        now,
    );

    // Populate designated peer's Inventory (IP conflict + 5 new devices within 10 minutes).
    let mut inv = Inventory::new(now - 200_000);
    let mut o1 = Observation::new(Source::Router, now - 100);
    o1.mac = Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x01]);
    o1.ip = Some("198.51.100.42".parse().unwrap());
    o1.name = Some((NameKind::RouterAlias, "printer".to_owned()));
    let mut o2 = Observation::new(Source::Router, now - 90);
    o2.mac = Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x02]);
    o2.ip = Some("198.51.100.42".parse().unwrap());
    let mut batch = vec![o1, o2];
    for i in 3..=5u8 {
        let mut o = Observation::new(Source::Router, now - 60);
        o.mac = Some([0x00, 0x11, 0x22, 0x33, 0x44, i]);
        o.ip = Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            198, 51, 100, i,
        )));
        batch.push(o);
    }
    inv.apply(&batch, now - 60);
    let inv = Arc::new(inv);

    let store_rpc = Arc::clone(&store);
    let inv_rpc = Arc::clone(&inv);
    let rpc: wrendns_cluster::net::RpcHandler = Arc::new(move |_peer, _kind, body| {
        let parsed: Result<serde_json::Value, _> = serde_json::from_slice(&body);
        let store_rpc = Arc::clone(&store_rpc);
        let inv_rpc = Arc::clone(&inv_rpc);
        Box::pin(async move {
            let v = parsed.map_err(|e| e.to_string())?;
            let min_level = u8::try_from(v["min_level"].as_u64().unwrap_or(0)).unwrap_or(0);
            match v["read"].as_str() {
                Some("discovery_health") => {
                    let resp =
                        store_rpc.snapshot_discovery(true, Some("peer".to_owned()), min_level, now);
                    serde_json::to_vec(&resp).map_err(|e| e.to_string())
                }
                Some("inventory_alerts") => {
                    let qnow = v["now"].as_u64().unwrap_or(now);
                    let resp = crate::discovery::runtime::inventory_alerts_snapshot(
                        &inv_rpc, min_level, qnow,
                    );
                    serde_json::to_vec(&resp).map_err(|e| e.to_string())
                }
                _ => Err("unknown read".to_owned()),
            }
        })
    });

    let (replica_cluster, primary_cluster, stop, dirs) = rt.block_on(replica_of(rpc));
    let h = rt.block_on(async { harness_in(cfg, Some(Arc::clone(&replica_cluster))) });
    // Ensure this node treats itself as non-designated while discovery is enabled (so it asks peer).
    let loaded_cfg = h.src.config.load_full();
    let own = crate::discovery::runtime::own_of(Some(&replica_cluster), &loaded_cfg);
    let dg = h.src.discovery.next_generation();
    h.src
        .discovery
        .reconcile(dg, &loaded_cfg, dirs.0.path(), &own, None, None, None);
    let g = h.src.cmdb.next_generation();
    h.src.cmdb.reconcile(
        g,
        &loaded_cfg,
        dirs.0.path(),
        &own,
        crate::cmdb::thread::Feeds::default(),
    );
    let local: Shared = Arc::new(crate::api_backend::ApiBackend {
        src: Arc::clone(&h.src),
    });
    let fed = crate::federated::Federated::new(
        local,
        Arc::clone(&replica_cluster),
        Arc::clone(&h.src.cmdb),
    );
    let (health_got, inv_got) =
        rt.block_on(async { (fed.discovery_health(), fed.inventory_alerts(now)) });
    assert!(health_got.enabled);
    assert_eq!(
        crate::network_alerts::observe_infra_offline(&health_got).len(),
        1
    );
    assert_eq!(
        crate::network_alerts::observe_infra_cpu(&health_got, None).len(),
        1
    );

    assert!(inv_got.enabled);
    assert_eq!(
        crate::network_alerts::observe_ip_conflict(&inv_got).len(),
        1
    );
    assert_eq!(
        crate::network_alerts::observe_new_devices_burst(&inv_got, None).len(),
        1
    );

    let _ = stop.send(true);
    rt.shutdown_background();
    drop((h, replica_cluster, primary_cluster, dirs));
}
