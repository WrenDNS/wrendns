// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-920 (fix/cmdb-pull-with-paired-token) - a paired companion pulls the node's feed and
//! imports its CMDB with its own paired token (the one the node's `cmdb` preset grants
//! `cmdb:observe` and `ops:cmdb_export`), picks up a rotated one, prefers it to a token file, and
//! sends it to no host but the paired node. An unpaired companion still uses the token file.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::{any, get, post};
use serde_json::json;

use crate::client::{HttpFeed, PullCredential};
use crate::node_import;
use crate::pull::Feed as _;
use crate::tests_11b::{db, serve};
use crate::tests_11b_signin::{companion_cred, member_at, rotated_cred, signin_with};

/// The token file's token (an unpaired companion's).
fn file_cred() -> String {
    "f".repeat(28)
}

#[derive(Default)]
struct Node {
    /// The token the node accepts now; `rotated_from` draws `401 token_rotated`.
    current: String,
    rotated_from: Option<String>,
    /// Every bearer token presented, in order.
    seen: Vec<String>,
    pulls: usize,
}

type NodeState = Arc<Mutex<Node>>;

fn bearer(h: &axum::http::HeaderMap) -> String {
    h.get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default()
        .to_owned()
}

fn gate(n: &mut Node, h: &axum::http::HeaderMap) -> Option<axum::response::Response> {
    let got = bearer(h);
    n.seen.push(got.clone());
    if got == n.current {
        return None;
    }
    let code = if n.rotated_from.as_deref() == Some(got.as_str()) {
        "token_rotated"
    } else {
        "token_invalid"
    };
    Some(
        (
            axum::http::StatusCode::UNAUTHORIZED,
            axum::Json(json!({ "code": code })),
        )
            .into_response(),
    )
}

/// A node that serves the feed, the export and the token pull, and checks the token presented.
async fn node(token: &str) -> (std::net::SocketAddr, NodeState) {
    async fn obs(State(s): State<NodeState>, h: axum::http::HeaderMap) -> axum::response::Response {
        if let Some(r) = gate(&mut s.lock().unwrap(), &h) {
            return r;
        }
        axum::Json(json!({"producer": "node-a", "epoch": "00000000000000aa", "floor": 0, "next": "00000000000000aa.0", "more": false, "items": []})).into_response()
    }
    async fn export(
        State(s): State<NodeState>,
        h: axum::http::HeaderMap,
    ) -> axum::response::Response {
        if let Some(r) = gate(&mut s.lock().unwrap(), &h) {
            return r;
        }
        let head = json!({"type": "header", "schema": node_import::SCHEMA, "cmdb_schema": 1, "node": "node-a"});
        let end = json!({"type": "end", "next": null, "lines": 0});
        format!("{head}\n{end}\n").into_response()
    }
    async fn rotated(
        State(s): State<NodeState>,
        h: axum::http::HeaderMap,
    ) -> axum::response::Response {
        let mut n = s.lock().unwrap();
        let got = bearer(&h);
        n.seen.push(got.clone());
        if n.rotated_from.as_deref() == Some(got.as_str()) {
            n.pulls += 1;
            n.rotated_from = None;
            return axum::Json(json!({ "token": n.current })).into_response();
        }
        (
            axum::http::StatusCode::CONFLICT,
            axum::Json(json!({"code": "token_already_pulled"})),
        )
            .into_response()
    }
    let s = Arc::new(Mutex::new(Node {
        current: token.to_owned(),
        ..Node::default()
    }));
    let app = Router::new()
        .route("/api/v1/observations", get(obs))
        .route(node_import::ROUTE, get(export))
        .route("/api/v1/companions/self/token/rotated", post(rotated))
        .with_state(s.clone());
    (serve(app).await, s)
}

/// A host that is not the paired node: it records any token it is sent.
async fn stranger() -> (std::net::SocketAddr, Arc<Mutex<Vec<String>>>) {
    async fn all(
        State(s): State<Arc<Mutex<Vec<String>>>>,
        h: axum::http::HeaderMap,
    ) -> axum::response::Response {
        s.lock().unwrap().push(bearer(&h));
        (axum::http::StatusCode::UNAUTHORIZED, "").into_response()
    }
    let s = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new().route("/{*p}", any(all)).with_state(s.clone());
    (serve(app).await, s)
}

#[tokio::test]
async fn dsc_920_a_paired_companion_pulls_and_imports_with_its_paired_token() {
    let (addr, n) = node(&companion_cred()).await;
    let dir = tempfile::tempdir().unwrap();
    let si = signin_with(dir.path(), vec![member_at("node-a", &[addr])], Vec::new());
    // No node address set: the pairing's addresses are used.
    let (feed, why) = HttpFeed::choose(Some(&si), None, None, None).unwrap();
    let feed = feed.expect("a paired companion pulls without a token file");
    assert!(why.is_none());
    assert_eq!(feed.credential(), PullCredential::Paired);
    let page = feed.page(None).await.unwrap();
    assert_eq!(page.producer, "node-a");
    let (_d, store) = db();
    let r = node_import::import(&store, &feed, 1).await.unwrap();
    assert_eq!(r.pages, 1);
    // The node address set to one of the pairing's addresses works the same way.
    let (feed2, _) =
        HttpFeed::choose(Some(&si), Some(&format!("http://{addr}")), None, None).unwrap();
    let feed2 = feed2.unwrap();
    assert_eq!(feed2.credential(), PullCredential::Paired);
    feed2.page(None).await.unwrap();
    let seen = n.lock().unwrap().seen.clone();
    assert_eq!(seen.len(), 3);
    assert!(
        seen.iter().all(|t| *t == companion_cred()),
        "the paired token only"
    );
    // The token is in no debug output.
    assert!(!format!("{feed:?}").contains(&companion_cred()));
}

#[tokio::test]
async fn dsc_920_a_rotated_paired_token_is_picked_up() {
    let (addr, n) = node(&rotated_cred()).await;
    n.lock().unwrap().rotated_from = Some(companion_cred());
    let dir = tempfile::tempdir().unwrap();
    let si = signin_with(dir.path(), vec![member_at("node-a", &[addr])], Vec::new());
    let (feed, _) = HttpFeed::choose(Some(&si), None, None, None).unwrap();
    let feed = feed.unwrap();
    feed.page(None)
        .await
        .expect("the pull goes on with the new token");
    // The next call uses the new token at once, and the token was pulled once.
    feed.page(None).await.unwrap();
    let g = n.lock().unwrap();
    assert_eq!(g.pulls, 1);
    assert_eq!(g.seen.last().unwrap(), &rotated_cred());
    assert!(!si.pairing_needed());
    let stored = std::fs::read_to_string(dir.path().join(crate::signin::FILE_NAME)).unwrap();
    assert!(stored.contains(&rotated_cred()));
}

#[tokio::test]
async fn dsc_920_the_paired_token_beats_the_token_file() {
    let (addr, n) = node(&companion_cred()).await;
    let dir = tempfile::tempdir().unwrap();
    let si = signin_with(dir.path(), vec![member_at("node-a", &[addr])], Vec::new());
    let url = format!("http://{addr}");
    let (feed, _) = HttpFeed::choose(Some(&si), Some(&url), Some(&file_cred()), None).unwrap();
    let feed = feed.unwrap();
    assert_eq!(feed.credential(), PullCredential::Paired);
    feed.page(None).await.unwrap();
    assert_eq!(n.lock().unwrap().seen, vec![companion_cred()]);
}

#[tokio::test]
async fn dsc_920_an_unpaired_companion_uses_the_token_file() {
    let (addr, n) = node(&file_cred()).await;
    let url = format!("http://{addr}");
    let (feed, why) = HttpFeed::choose(None, Some(&url), Some(&file_cred()), None).unwrap();
    let feed = feed.unwrap();
    assert!(why.is_none());
    assert_eq!(feed.credential(), PullCredential::TokenFile);
    feed.page(None).await.unwrap();
    let (_d, store) = db();
    node_import::import(&store, &feed, 1).await.unwrap();
    assert_eq!(n.lock().unwrap().seen, vec![file_cred(), file_cred()]);
    // Unpaired without a token: no pull.
    let (none, why) = HttpFeed::choose(None, Some(&url), None, None).unwrap();
    assert!(none.is_none() && why.is_none());
}

#[tokio::test]
async fn dsc_920_the_paired_token_goes_to_no_other_host() {
    let (addr, n) = node(&companion_cred()).await;
    let (other, got) = stranger().await;
    let dir = tempfile::tempdir().unwrap();
    let si = signin_with(dir.path(), vec![member_at("node-a", &[addr])], Vec::new());
    let other_url = format!("http://{other}");
    // A node address the pairing does not list: no paired pull, and the reason says why.
    let (feed, why) = HttpFeed::choose(Some(&si), Some(&other_url), None, None).unwrap();
    assert!(feed.is_none());
    assert!(
        why.unwrap()
            .contains("not one of the paired node's addresses")
    );
    // With a token file, that address gets the file's token, never the paired one.
    let (feed, _) =
        HttpFeed::choose(Some(&si), Some(&other_url), Some(&file_cred()), None).unwrap();
    let feed = feed.unwrap();
    assert_eq!(feed.credential(), PullCredential::TokenFile);
    assert!(feed.page(None).await.is_err());
    assert_eq!(*got.lock().unwrap(), vec![file_cred()]);
    assert_eq!(n.lock().unwrap().seen, Vec::<String>::new());
    assert!(!si.is_node_address(&other_url));
    assert!(si.is_node_address(&format!("http://{addr}/base/path")));
}

#[test]
fn dsc_920_the_status_says_which_credential_the_pull_uses() {
    let mut s = crate::config::Settings {
        node_token_problem: Some("the node token file is missing".into()),
        node_url: Some("https://node-a.example.test".into()),
        ..crate::config::Settings::default()
    };
    s.set_pull(true, Some(PullCredential::Paired), None);
    let v = serde_json::to_value(&s).unwrap();
    assert_eq!(v["pull_credential"], "paired");
    assert_eq!(v["pull"], true);
    assert_eq!(v["paired"], true);
    assert!(
        v["node_token_problem"].is_null(),
        "the file's reasons are for unpaired use"
    );
    s.set_pull(false, Some(PullCredential::TokenFile), None);
    assert_eq!(
        serde_json::to_value(&s).unwrap()["pull_credential"],
        "token_file"
    );
    s.set_pull(true, None, Some("why".into()));
    let v = serde_json::to_value(&s).unwrap();
    assert_eq!(v["pull_credential"], "none");
    assert_eq!(v["pull"], false);
    assert_eq!(v["pull_problem"], "why");
    assert!(!v.to_string().contains(&companion_cred()));
}

/// REQ: DSC-920 (review item 2) - a paired companion whose node URL is not one of the pairing's
/// addresses and that has no usable token file does not pull: the health answer says so (the
/// node's Companions card shows the code) and the settings keep the token file's reason.
#[tokio::test]
async fn dsc_920_a_paired_companion_whose_pull_is_off_says_why() {
    use crate::tests_11c::{app_with, json, raw, serve as serve_app};
    let tok = "dev-token-0123456789";
    let mut s = crate::config::Settings {
        node_url: Some("http://127.0.0.1:8053".into()),
        node_token: crate::config::TokenState::Missing,
        node_token_file: Some("/run/secrets/wrendns-cmdb/node-token".into()),
        node_token_problem: Some("the node token file does not exist yet".into()),
        ..crate::config::Settings::default()
    };
    s.set_pull(
        true,
        None,
        Some("not one of the paired node's addresses".into()),
    );
    assert_eq!(
        s.node_token_problem.as_deref(),
        Some("the node token file does not exist yet"),
        "the file is the only way left to pull, so its reason stays"
    );
    let addr = serve_app(app_with(s.clone(), Some(tok))).await;
    let (st, _, body) = raw(addr, "GET", crate::api::HEALTH_PATH, "", "").await;
    assert_eq!(st, 200);
    let h = json(&body);
    assert_eq!(h["status"], "degraded");
    assert_eq!(h["reason"], crate::api::REASON_PULL_NOT_PAIRED);
    assert_eq!(h["reason"], "pull_off_node_url_not_paired");
    let auth = format!("Authorization: Bearer {tok}\r\n");
    let (_, _, body) = raw(addr, "GET", "/api/v1/status", &auth, "").await;
    let v = json(&body);
    assert_eq!(v["settings"]["pull"], false);
    assert_eq!(v["settings"]["paired"], true);
    assert_eq!(
        v["settings"]["node_token_problem"],
        "the node token file does not exist yet"
    );
    assert_eq!(
        v["settings"]["pull_problem"],
        "not one of the paired node's addresses"
    );
    // Paired and pulling (no node URL, or a pairing address): no reason.
    s.set_pull(true, Some(PullCredential::Paired), None);
    s.node_url = None;
    let addr = serve_app(app_with(s, Some(tok))).await;
    let (_, _, body) = raw(addr, "GET", crate::api::HEALTH_PATH, "", "").await;
    assert_eq!(json(&body)["status"], "ok", "{body}");
}

/// REQ: DSC-920 (review item 1) - the shipped compose file passes `WRENDNS_CMDB_NODE_URL` with
/// no default, so it arrives empty: an empty (or blank) value is exactly unset, and a paired
/// companion then pulls from the pairing's addresses.
#[test]
fn dsc_920_an_empty_node_url_is_unset() {
    let unset = crate::config::Config::from_args(&[], |_: &str| None, true).unwrap();
    for v in ["", "   "] {
        let env = |k: &str| (k == "WRENDNS_CMDB_NODE_URL").then(|| v.to_owned());
        let c = crate::config::Config::from_args(&[], env, true).unwrap();
        assert_eq!(c.node_url, None, "`{v}`");
        assert_eq!(c.node_url, unset.node_url);
        assert_eq!(c.peer, unset.peer);
        assert_eq!(c.settings().node_url, None);
        assert!(!c.settings().pull);
    }
    let flag = ["--node-url=".to_owned()];
    assert_eq!(
        crate::config::Config::from_args(&flag, |_: &str| None, true)
            .unwrap()
            .node_url,
        None
    );
}

/// A cluster member that doesn't run the CMDB: every call draws the node's 503 (`not_here`).
async fn not_designated() -> (std::net::SocketAddr, Arc<Mutex<usize>>) {
    async fn all(State(s): State<Arc<Mutex<usize>>>) -> axum::response::Response {
        *s.lock().unwrap() += 1;
        (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(json!({"code": "unavailable", "detail": "this node doesn't run the CMDB"})),
        )
            .into_response()
    }
    let s = Arc::new(Mutex::new(0));
    let app = Router::new().route("/{*p}", any(all)).with_state(s.clone());
    (serve(app).await, s)
}

/// REQ: DSC-920 (#384) - in a cluster only the designated node serves the CMDB: a member that
/// answers 503 is passed over and the next one asked, so the import reaches the designated node.
/// When every member answers 503, the 503 comes back.
#[tokio::test]
async fn dsc_920_a_member_that_answers_503_is_passed_over() {
    let (busy, hits) = not_designated().await;
    let (addr, n) = node(&companion_cred()).await;
    let dir = tempfile::tempdir().unwrap();
    let si = signin_with(
        dir.path(),
        // Members are asked in node order: the one that answers 503 comes first.
        vec![member_at("node-a", &[busy]), member_at("node-b", &[addr])],
        Vec::new(),
    );
    let (feed, _) = HttpFeed::choose(Some(&si), None, None, None).unwrap();
    let feed = feed.unwrap();
    let (_d, store) = db();
    let r = node_import::import(&store, &feed, 1).await.unwrap();
    assert_eq!(r.pages, 1);
    assert!(*hits.lock().unwrap() >= 1, "the first member was asked");
    assert_eq!(n.lock().unwrap().seen, vec![companion_cred()]);

    // Every member answers 503: the 503 is the answer.
    let (busy2, _) = not_designated().await;
    let dir2 = tempfile::tempdir().unwrap();
    let si2 = signin_with(
        dir2.path(),
        vec![member_at("node-b", &[busy]), member_at("node-c", &[busy2])],
        Vec::new(),
    );
    let (s, _) = si2
        .node_get(None, node_import::ROUTE)
        .await
        .expect("a 503 is an answer, not a transport error");
    assert_eq!(s, axum::http::StatusCode::SERVICE_UNAVAILABLE);
    assert!(!si2.pairing_needed(), "a 503 stops nothing");
}
