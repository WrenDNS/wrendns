// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-925 (T44.0) - when a configured device's name changed and what changed it, through
//! every path that writes a name: an administrator's session, an operator's session, an agent
//! (a direct write and MCP `apply_plan`), a user's API token, Basic credentials, an import, a
//! restore, and a configuration file at reload; a name set before the record reads `unknown`.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use serde_json::{Value, json};
use wrendns_api::auth;

use super::*;
use crate::credential_tests::{Harness, harness_with};

const PASSWORD: &str = "correct horse battery";

fn node() -> Harness {
    harness_with(
        "",
        None,
        vec![wrendns_config::Cidr::parse("127.0.0.0/8").unwrap()],
        auth::Settings {
            allow_insecure_basic: true,
            ..auth::Settings::default()
        },
    )
}

fn now() -> u64 {
    crate::pipeline::unix_now()
}

fn request(method: &str, uri: &str, body: Option<&Value>) -> axum::http::request::Builder {
    let _ = body;
    Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("x-wrendns-reason", "a test")
        .extension(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            40000,
        ))))
}

fn body(b: Option<&Value>) -> Body {
    b.map_or_else(Body::empty, |b| Body::from(b.to_string()))
}

/// A request from a fresh signed-in session of `user`.
fn as_session(
    h: &Harness,
    user_id: i64,
    method: &str,
    uri: &str,
    b: Option<&Value>,
) -> Request<Body> {
    let user = h.auth.state().user(user_id).unwrap().unwrap();
    let s = h
        .auth
        .start_session(&user, "127.0.0.1".parse().unwrap(), now())
        .unwrap();
    request(method, uri, b)
        .header("cookie", format!("{}={}", auth::routes::COOKIE, s.cookie))
        .header("x-csrf-token", &s.csrf)
        .body(body(b))
        .unwrap()
}

fn as_bearer(bearer: &str, method: &str, uri: &str, b: Option<&Value>) -> Request<Body> {
    request(method, uri, b)
        .header("authorization", format!("Bearer {bearer}"))
        .body(body(b))
        .unwrap()
}

fn as_basic(user: &str, method: &str, uri: &str, b: Option<&Value>) -> Request<Body> {
    let cred = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{PASSWORD}"));
    request(method, uri, b)
        .header("authorization", format!("Basic {cred}"))
        .body(body(b))
        .unwrap()
}

/// An agent token with `scopes`; its bearer.
fn agent_bearer(h: &Harness, scopes: &[&str]) -> String {
    let (id, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    let state = h.auth.state();
    state
        .create_token(
            &id,
            h.admin_id,
            "agent",
            &auth::crypto::secret_hash(&secret),
            "admin",
            None,
            now(),
        )
        .unwrap();
    state
        .set_token_agent(&id, &scopes.join(" "), None, Some(600))
        .unwrap();
    format!("tt_{id}_{secret}")
}

async fn send(h: &Harness, req: Request<Body>) -> (StatusCode, Value) {
    let (s, _, t) = h.send(req).await;
    (s, serde_json::from_str(&t).unwrap_or(Value::String(t)))
}

fn device(n: u8) -> Value {
    json!({ "match": [format!("203.0.113.{n}")] })
}

/// The device's name record as the API answers it: `(nameOrigin, nameChangedAt)`.
async fn origin_of(h: &Harness, name: &str) -> (String, Option<i64>) {
    let (s, v) = send(h, as_bearer(&h.bearer, "GET", "/api/v1/clients", None)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let items = v["items"].as_array().cloned().unwrap_or_default();
    let d = items
        .iter()
        .find(|d| d["name"] == name)
        .unwrap_or_else(|| panic!("no device {name}: {v}"));
    (
        d["nameOrigin"].as_str().unwrap_or_default().to_owned(),
        d["nameChangedAt"].as_i64(),
    )
}

/// Runs a reload as the harness's loop does (the files changed, or nothing did).
async fn reload(h: &Harness) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    h.src.reload.send(tx).await.unwrap();
    assert!(rx.await.unwrap());
}

/// REQ: DSC-925 - one case per origin, each through the path that writes the name.
#[allow(clippy::too_many_lines)] // one case per origin, in one node
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_925_name_origin_per_write_path() {
    let h = node();
    // The first reconcile marks what is already in force; nothing is.
    reload(&h).await;
    let before = i64::try_from(now()).unwrap();
    let st = h.auth.state();
    let operator = h
        .auth
        .create_user("op", PASSWORD, auth::Role::Operator, false, now())
        .unwrap();
    let _ = h
        .auth
        .create_user("scripted", PASSWORD, auth::Role::Operator, true, now())
        .unwrap();
    // An administrator's session.
    let (s, v) = send(
        &h,
        as_session(
            &h,
            h.admin_id,
            "PUT",
            "/api/v1/clients/dev-admin",
            Some(&device(1)),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // An operator's session.
    let (s, v) = send(
        &h,
        as_session(
            &h,
            operator.id,
            "PUT",
            "/api/v1/clients/dev-operator",
            Some(&device(2)),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // A user's API token.
    let (s, v) = send(
        &h,
        as_bearer(
            &h.bearer,
            "PUT",
            "/api/v1/clients/dev-token",
            Some(&device(3)),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Basic credentials.
    let (s, v) = send(
        &h,
        as_basic(
            "scripted",
            "PUT",
            "/api/v1/clients/dev-basic",
            Some(&device(4)),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // An agent, straight to the route.
    let agent = agent_bearer(&h, &["config:write:clients", "config:read"]);
    let (s, v) = send(
        &h,
        as_bearer(&agent, "PUT", "/api/v1/clients/dev-agent", Some(&device(5))),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // An agent through MCP: plan, then apply_plan.
    let rpc = |id: u64, tool: &str, args: Value| json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": tool, "arguments": args}});
    let (_, plan) = send(
        &h,
        as_bearer(
            &agent,
            "POST",
            "/mcp",
            Some(&rpc(
                1,
                "plan_assign_client",
                json!({"client": "dev-mcp", "groups": ["default"], "match": ["203.0.113.6"], "reason": "a test"}),
            )),
        ),
    )
    .await;
    let id = plan["result"]["structuredContent"]["planId"]
        .as_str()
        .unwrap_or_else(|| panic!("no plan: {plan}"))
        .to_owned();
    let (_, applied) = send(
        &h,
        as_bearer(
            &agent,
            "POST",
            "/mcp",
            Some(&rpc(2, "apply_plan", json!({"planId": id}))),
        ),
    )
    .await;
    assert_ne!(applied["result"]["isError"], true, "{applied}");
    // A configuration file read at reload.
    let mut file = (*h.src.file_config.load_full()).clone();
    file.client.push(
        serde_json::from_value(json!({"name": "dev-file", "match": ["203.0.113.7"]})).unwrap(),
    );
    h.src.file_config.store(Arc::new(file));
    reload(&h).await;
    // An import: a Pi-hole import plan with one device, applied as the import route applies it.
    let id = crate::pihole_import::plan_for_test(
        &h.src,
        "[[client]]\nname = \"dev-import\"\nmatch = [\"203.0.113.8\"]\n",
        "admin",
    );
    let out = crate::pihole_import::apply(Arc::clone(&h.src), id, "admin".to_owned())
        .await
        .unwrap();
    assert_eq!(out["applied"], true, "{out}");
    assert!(
        st.managed(crate::managed::CLIENT)
            .unwrap()
            .iter()
            .any(|e| e.name == "dev-import"),
        "the import stored the device"
    );
    for (name, want) in [
        ("dev-admin", "admin_session"),
        ("dev-operator", "operator"),
        ("dev-token", "api_token"),
        ("dev-basic", "basic"),
        ("dev-agent", "agent"),
        ("dev-mcp", "agent"),
        ("dev-file", "config_file"),
        ("dev-import", "import"),
    ] {
        let (origin, at) = origin_of(&h, name).await;
        assert_eq!(origin, want, "{name}");
        assert!(at.is_some_and(|t| t >= before), "{name}: {at:?}");
    }
    // A restore: the restored data directory carries the marker, and the next start records
    // every name as the restore's.
    mark_restored(h.dir_path(), 1_700_000_000).unwrap();
    reconcile_in(&h.src, &h.src.config.load_full());
    for name in ["dev-admin", "dev-file", "dev-import"] {
        assert_eq!(
            origin_of(&h, name).await,
            ("restore".to_owned(), Some(1_700_000_000)),
            "{name}"
        );
    }
    assert!(
        !h.dir_path().join(RESTORE_MARKER).exists(),
        "the marker is spent"
    );
}

/// REQ: DSC-925 - an edit of another field keeps the name's origin and time; a rename does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_925_other_field_edit_keeps_name_origin() {
    let h = node();
    reload(&h).await;
    let (s, v) = send(
        &h,
        as_session(
            &h,
            h.admin_id,
            "PUT",
            "/api/v1/clients/printer",
            Some(&device(9)),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let first = origin_of(&h, "printer").await;
    assert_eq!(first.0, "admin_session");
    // A token changes the matchers and the kind: the name stays the administrator's.
    let edit = json!({"match": ["203.0.113.10", "203.0.113.11"], "kind": "printer"});
    let (s, v) = send(
        &h,
        as_bearer(&h.bearer, "PUT", "/api/v1/clients/printer", Some(&edit)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(origin_of(&h, "printer").await, first);
    // The same token renames it: the new name is the token's.
    let rename = json!({"name": "office-printer", "match": ["203.0.113.10"]});
    let (s, v) = send(
        &h,
        as_bearer(&h.bearer, "PUT", "/api/v1/clients/printer", Some(&rename)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(origin_of(&h, "office-printer").await.0, "api_token");
    assert!(
        !all(h.auth.state()).contains_key("printer"),
        "the old name's record goes with it"
    );
}

/// REQ: DSC-925 - a name in force before the record existed (an older build) reads `unknown`,
/// with no time; a later reload does not make it new.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_925_name_from_older_build_reads_unknown() {
    let h = node();
    let mut file = (*h.src.file_config.load_full()).clone();
    file.client.push(
        serde_json::from_value(json!({"name": "old-device", "match": ["203.0.113.20"]})).unwrap(),
    );
    h.src.file_config.store(Arc::new(file));
    // The first reconcile after the upgrade.
    reload(&h).await;
    assert_eq!(
        origin_of(&h, "old-device").await,
        ("unknown".to_owned(), None)
    );
    reload(&h).await;
    assert_eq!(
        origin_of(&h, "old-device").await,
        ("unknown".to_owned(), None)
    );
    // An unreadable record reads `unknown` too.
    h.auth
        .state()
        .meta_set("client_name:old-device", Some("not json"))
        .unwrap();
    assert_eq!(
        origin_of(&h, "old-device").await,
        ("unknown".to_owned(), None)
    );
}

/// REQ: DSC-925 - the records alone: a hint for a name on record changes nothing; the first run
/// marks what is in force `unknown` but takes a hint left for it.
#[test]
fn dsc_925_reconcile_rules() {
    let dir = tempfile::tempdir().unwrap();
    let state = State::open(&dir.path().join("state.db")).unwrap();
    let inf = |n: &str, f: bool| InForce {
        name: n.to_owned(),
        from_file: f,
    };
    let mut hints = BTreeMap::new();
    hints.insert("new".to_owned(), NameOrigin::Agent);
    reconcile_with(
        &state,
        &[inf("old", true), inf("new", false)],
        &hints,
        None,
        100,
    )
    .unwrap();
    let m = all(&state);
    assert_eq!(m["old"], NameMeta::UNKNOWN);
    assert_eq!(
        m["new"],
        NameMeta {
            changed_at: Some(100),
            origin: NameOrigin::Agent
        }
    );
    let mut hints = BTreeMap::new();
    hints.insert("new".to_owned(), NameOrigin::Basic);
    reconcile_with(
        &state,
        &[inf("old", true), inf("new", false)],
        &hints,
        None,
        200,
    )
    .unwrap();
    assert_eq!(
        all(&state)["new"].origin,
        NameOrigin::Agent,
        "already on record"
    );
    assert_eq!(NameOrigin::parse("api_token"), NameOrigin::ApiToken);
    assert_eq!(NameOrigin::parse("nonsense"), NameOrigin::Unknown);
}

/// REQ: DSC-925 - a write leaves its hint before it stores the name, so a reload that runs
/// before the name is stored (a timer, a file watcher) leaves the hint for the reload that finds
/// the name; a write that is not stored withdraws its hint.
#[test]
fn dsc_925_hint_outlives_a_reload_before_its_write() {
    let dir = tempfile::tempdir().unwrap();
    let state = State::open(&dir.path().join("state.db")).unwrap();
    let data_dir = dir.path().join("data");
    let dd = data_dir.to_string_lossy().into_owned();
    let inf = |n: &str| InForce {
        name: n.to_owned(),
        from_file: false,
    };
    // The first reconcile: nothing in force.
    reconcile(&state, &[], &data_dir, 10);
    hint(&dd, "laptop", NameOrigin::Agent);
    // A reload runs before the write is stored: the name is not in force yet.
    reconcile(&state, &[], &data_dir, 20);
    // The write's own reload finds the name.
    reconcile(&state, &[inf("laptop")], &data_dir, 30);
    assert_eq!(
        all(&state)["laptop"],
        NameMeta {
            changed_at: Some(30),
            origin: NameOrigin::Agent
        }
    );
    // A write that was not stored withdraws its hint: the name given later is not its caller's.
    hint(&dd, "tablet", NameOrigin::Basic);
    withdraw(&dd, "tablet", NameOrigin::Basic);
    reconcile(&state, &[inf("laptop"), inf("tablet")], &data_dir, 40);
    assert_eq!(all(&state)["tablet"].origin, NameOrigin::Unknown);
}

/// REQ: DSC-925 - a write that is refused when it is stored leaves no hint behind: the name a
/// configuration file gives later is the file's, not the refused write's caller's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_925_failed_write_withdraws_its_hint() {
    use wrendns_api::Backend as _;
    let h = node();
    reload(&h).await;
    let backend = crate::api_backend::ApiBackend {
        src: Arc::clone(&h.src),
    };
    // A stale expected version: the store refuses the write.
    let r = backend
        .write_client(wrendns_api::ClientWrite {
            name: "kiosk".to_owned(),
            input: Some(serde_json::from_value(device(40)).unwrap()),
            dry_run: false,
            expect: Some(999),
            by: "admin".to_owned(),
            simulate: None,
            origin: Some("agent".to_owned()),
            id: None,
            role: None,
            role_name: None,
        })
        .await;
    assert!(r.is_err(), "{r:?}");
    let mut file = (*h.src.file_config.load_full()).clone();
    file.client
        .push(serde_json::from_value(json!({"name": "kiosk", "match": ["203.0.113.40"]})).unwrap());
    h.src.file_config.store(Arc::new(file));
    reload(&h).await;
    assert_eq!(origin_of(&h, "kiosk").await.0, "config_file");
}

/// REQ: DSC-925 - the caller's word a replica forwards is taken only when it names one of the
/// five kinds of caller; a member that says `restore`, `config_file` or `import` gets `unknown`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_925_forwarded_origin_only_names_a_caller() {
    use wrendns_api::Backend as _;
    let h = node();
    reload(&h).await;
    let backend = crate::api_backend::ApiBackend {
        src: Arc::clone(&h.src),
    };
    for (n, name, said, want) in [
        (50, "fw-restore", "restore", "unknown"),
        (51, "fw-file", "config_file", "unknown"),
        (52, "fw-import", "import", "unknown"),
        (53, "fw-token", "api_token", "api_token"),
    ] {
        backend
            .write_client(wrendns_api::ClientWrite {
                name: name.to_owned(),
                input: Some(serde_json::from_value(device(n)).unwrap()),
                dry_run: false,
                expect: None,
                by: "admin via node-b".to_owned(),
                simulate: None,
                origin: Some(said.to_owned()),
                id: None,
                role: None,
                role_name: None,
            })
            .await
            .unwrap();
        let (origin, at) = origin_of(&h, name).await;
        assert_eq!(origin, want, "{name}");
        assert!(at.is_some(), "{name}: a change made now");
    }
    assert_eq!(NameOrigin::from_caller("agent"), NameOrigin::Agent);
    assert_eq!(NameOrigin::from_caller("restore"), NameOrigin::Unknown);
}

/// Writes `blob` as the applied `node-managed.json` of a fresh replica data directory.
fn replica_with_blob(
    blob: &[u8],
) -> (
    tempfile::TempDir,
    wrendns_cluster::sync::BlobRef,
    wrendns_config::Config,
) {
    let dir = tempfile::tempdir().unwrap();
    let store = wrendns_cluster::sync::BlobStore::open(dir.path()).unwrap();
    let blob_ref = wrendns_cluster::sync::blob_ref(crate::node_managed::BLOB, blob);
    store.put(&blob_ref, blob).unwrap();
    let manifest = wrendns_cluster::sync::ClusterManifest {
        node_managed: Some(blob_ref.clone()),
        ..Default::default()
    };
    let cluster_dir = wrendns_cluster::node::dir_of(dir.path());
    std::fs::create_dir_all(&cluster_dir).unwrap();
    std::fs::write(
        cluster_dir.join(crate::replication::APPLIED),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let mut cfg = wrendns_config::Config::default();
    cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_string_lossy()).unwrap();
    (dir, blob_ref, cfg)
}

/// REQ: DSC-925 (T44.9) - a rename on the primary replicates the exact origin and change time to
/// replicas via the node-managed blob, a file-only reload bumps `client_names::version` without
/// bumping `state.config_version()`, promotion seeds the notes without resetting them, and
/// demotion clears them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dsc_925_name_origin_is_replicated() {
    let h = node();
    reload(&h).await;
    let (s, v) = send(
        &h,
        as_session(
            &h,
            h.admin_id,
            "PUT",
            "/api/v1/clients/printer",
            Some(&device(60)),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let rename = json!({"name": "office-printer", "match": ["203.0.113.60"]});
    let (s, v) = send(
        &h,
        as_bearer(&h.bearer, "PUT", "/api/v1/clients/printer", Some(&rename)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (p_origin, p_at) = origin_of(&h, "office-printer").await;
    assert_eq!(p_origin, "api_token");
    let p_at = u64::try_from(p_at.expect("rename sets changedAt")).unwrap();

    // A file-only reload must invalidate the node-managed export via client_names::version
    // without bumping state.config_version().
    let cfg_ver_before = h.auth.state().config_version().unwrap();
    let nm_ver_before = version(h.auth.state());
    let mut file = (*h.src.file_config.load_full()).clone();
    file.client.push(
        serde_json::from_value(json!({"name": "file-box", "match": ["203.0.113.61"]})).unwrap(),
    );
    h.src.file_config.store(Arc::new(file));
    reload(&h).await;
    assert_eq!(
        h.auth.state().config_version().unwrap(),
        cfg_ver_before,
        "reconcile_in must never bump config_version"
    );
    assert!(
        version(h.auth.state()) > nm_ver_before,
        "reconcile_in must bump client_names::version when entries change"
    );

    let blob = crate::node_managed::export(h.auth.state());
    let (_replica_dir, blob_ref, replica_cfg) = replica_with_blob(&blob);
    let shown = display(None, &replica_cfg, false);
    let want = Some(NameMeta {
        changed_at: Some(p_at),
        origin: NameOrigin::ApiToken,
    });
    assert_eq!(shown.get("office-printer").copied(), want);
    assert_eq!(
        shown.get("file-box").map(|m| m.origin),
        Some(NameOrigin::ConfigFile)
    );

    // Promotion seeds the exact records into state.db without touching config_version, and a
    // following reconcile preserves them.
    let promoted = tempfile::tempdir().unwrap();
    let promoted_state_path = promoted.path().join("state.db");
    let promoted_cdir = wrendns_cluster::node::dir_of(promoted.path());
    std::fs::create_dir_all(&promoted_cdir).unwrap();
    assert!(crate::node_managed::seed_once(
        &promoted_state_path,
        &promoted_cdir,
        &blob_ref.hash,
        &blob,
    ));
    let pstate = State::open(&promoted_state_path).unwrap();
    assert_eq!(all(&pstate).get("office-printer").copied(), want);
    let kept = InForce {
        name: "office-printer".to_owned(),
        from_file: false,
    };
    reconcile_with(&pstate, &[kept], &BTreeMap::new(), None, p_at + 50).unwrap();
    assert_eq!(all(&pstate).get("office-printer").copied(), want);
    drop(pstate);

    // Demotion clears stale notes and the seeding marker.
    crate::node_managed::clear_stale(&promoted_state_path, &promoted_cdir);
    let pstate = State::open(&promoted_state_path).unwrap();
    assert!(all(&pstate).is_empty());
    assert!(pstate.meta_get(SEEDED).unwrap().is_none());
}

/// REQ: CLU-010, DSC-925 (T44.9) - an N-1 member ignores `client_name` entries while still
/// reading `client` rows and keeping its config intact; unknown future origins degrade to
/// `unknown` keeping `changedAt`; malformed bodies are skipped; a replica following an older
/// primary without `client_name` entries reads empty metadata (API shows `unknown`).
#[test]
fn clu_010_dsc_925_client_name_ignored_by_n_minus_1() {
    let rows = vec![
        (
            crate::managed::CLIENT.to_owned(),
            "laptop".to_owned(),
            json!({ "name": "laptop", "match": ["192.0.2.20"] }).to_string(),
        ),
        (
            KIND.to_owned(),
            "laptop".to_owned(),
            json!({ "changedAt": 1_700_000_000u64, "origin": "admin_session" }).to_string(),
        ),
    ];
    let full = crate::node_managed::encode(&rows);
    let older: Vec<&str> = crate::node_managed::KINDS
        .iter()
        .copied()
        .filter(|k| *k != KIND)
        .collect();
    let old = crate::node_managed::parse_kinds(&full, &older).unwrap();
    assert!(old.iter().all(|e| e.kind != KIND));
    let shared = crate::node_managed::parse_shared(&full).unwrap().unwrap();
    let laptop = shared
        .iter()
        .find(|e| e.kind == crate::managed::CLIENT && e.name == "laptop")
        .unwrap();
    let _: wrendns_config::ClientConfig = serde_json::from_value(laptop.body.clone()).unwrap();

    let mut cfg = crate::credential_tests::config(
        "[[client]]\nname = \"laptop\"\nmatch = [\"192.0.2.20\"]\n",
    );
    crate::node_managed::overlay_blob(&mut cfg, &full);
    assert_eq!(cfg.client.len(), 1);
    assert_eq!(cfg.client[0].name.as_str(), "laptop");

    let entries = vec![
        crate::node_managed::Entry {
            kind: KIND.to_owned(),
            name: "future-dev".to_owned(),
            body: json!({ "changedAt": 1_700_000_123u64, "origin": "future_source" }),
        },
        crate::node_managed::Entry {
            kind: KIND.to_owned(),
            name: "bad-time".to_owned(),
            body: json!({ "changedAt": "not-a-number", "origin": "agent" }),
        },
        crate::node_managed::Entry {
            kind: KIND.to_owned(),
            name: "bad-shape".to_owned(),
            body: json!("nope"),
        },
    ];
    let decoded = of_entries(&entries);
    assert_eq!(decoded.len(), 1, "{decoded:?}");
    assert_eq!(
        decoded.get("future-dev").copied(),
        Some(NameMeta {
            changed_at: Some(1_700_000_123),
            origin: NameOrigin::Unknown,
        })
    );

    // A replica following an older primary with no client_name entries reads an empty map.
    let old_blob = crate::node_managed::encode(&[]);
    let (_dir, _ref, replica_cfg) = replica_with_blob(&old_blob);
    assert!(display(None, &replica_cfg, false).is_empty());
}
