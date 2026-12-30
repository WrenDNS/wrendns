// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.11b, T31.11 criterion (7); ADR-1121) - the tests of the real sign-in: the
//! published ticket vectors, the handoff over HTTP, the session's life, key rotation, the merging
//! rules, the sign-out poll and a failing node, agents by introspection, the pre-session limits,
//! the pairing bundle and the member TLS pins.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::format_collect
)]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde_json::{Value, json};

use crate::signin::keys::{Bundle, Jwk, Jwks, KeySet, KeysAnswer, Member, kid_of};
use crate::signin::ticket::{self, Code, Current, EndedPre, Expect, PreSession, State as TState};
use crate::signin::{self, Role, Signin};
use crate::store::Db;
use crate::tests_11b::{db, serve};

/// REQ: DSC-918 (T31.11 criterion 7; contract v1 section 7.14.4) - every published ticket vector
/// gives its expected outcome through the companion's checks.
#[test]
fn dsc_918_ticket_vectors() {
    let text = include_str!("../../../docs/companions/vectors/ticket-vectors.json");
    let d: Value = serde_json::from_str(text).unwrap();
    let now = d["now"].as_i64().unwrap();
    let issuer = d["issuer"].as_str().unwrap();
    let companion = d["companion_id"].as_str().unwrap();
    let members: BTreeSet<String> = d["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["node"].as_str().unwrap().to_owned())
        .collect();
    let jwks: Vec<Jwk> = serde_json::from_value(d["jwks"]["keys"].clone()).unwrap();
    let mut n = 0;
    for v in d["vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let st = &v["state"];
        let mut state = TState::default();
        for p in st["pre_sessions"].as_array().unwrap() {
            state.pre.insert(
                p["nonce"].as_str().unwrap().into(),
                PreSession {
                    binding: p["binding"].as_str().unwrap().into(),
                    purpose: p["purpose"].as_str().unwrap().into(),
                    mode: p["mode"].as_str().unwrap().into(),
                    expires_at: p["expires_at"].as_i64().unwrap(),
                    ret: p["return"].as_str().map(Into::into),
                    route: p["route"].as_str().map(Into::into),
                    action: p["action"].as_str().map(Into::into),
                    client: String::new(),
                    seq: 0,
                },
            );
        }
        for p in st["expired_pre_sessions"].as_array().unwrap() {
            state.ended_pre.insert(
                p["nonce"].as_str().unwrap().into(),
                EndedPre {
                    binding: p["binding"].as_str().unwrap().into(),
                    mode: p["mode"].as_str().unwrap().into(),
                    ret: p["return"].as_str().map(Into::into),
                    route: p["route"].as_str().map(Into::into),
                    remember_until: p["remember_until"].as_i64().unwrap(),
                },
            );
        }
        for j in st["seen_jtis"].as_array().unwrap() {
            state.jtis.insert(
                j["jti"].as_str().unwrap().into(),
                j["until"].as_i64().unwrap(),
            );
        }
        if let Some(t) = st["recorded_tenant"].as_str() {
            state.tenants.insert(issuer.into(), t.into());
        }
        for e in st["ended_sessions"].as_array().unwrap() {
            state.ended.push(ticket::Ended {
                sid: e["sid"].as_str().unwrap().into(),
                node: e["node"].as_str().unwrap().into(),
                at: e["at"].as_i64().unwrap(),
                remember_until: e["remember_until"].as_i64().unwrap(),
            });
        }
        for f in st["failing_nodes"].as_array().unwrap() {
            state.failing.insert(f.as_str().unwrap().into());
        }
        let current = st["current_session"].as_object().map(|c| Current {
            iss: c["iss"].as_str().unwrap().into(),
            sub: c["sub"].as_str().unwrap().into(),
            sid: c["sid"].as_str().unwrap().into(),
        });
        let expect = &v["expect"];
        let result = ticket::parse(v["ticket"].as_str().unwrap())
            .map_err(ticket::Refused::from)
            .and_then(|p| {
                let key = jwks
                    .iter()
                    .find(|j| j.kid == p.kid)
                    .map(|j| ticket::VerifyKey {
                        node: j.node.clone(),
                        public: crate::signin::keys::key_of(j).unwrap(),
                    });
                ticket::verify(
                    &p,
                    key.as_ref(),
                    &members,
                    Expect {
                        issuer,
                        companion_id: companion,
                    },
                    &mut state,
                    st["binding"].as_str(),
                    current.as_ref(),
                    now,
                )
            });
        if expect["ok"].as_bool().unwrap() {
            let ok = result.unwrap_or_else(|e| panic!("{id}: refused {:?}", e.code));
            assert_eq!(
                ok.claims.purpose,
                expect["purpose"].as_str().unwrap(),
                "{id}"
            );
            if let Some(t) = expect["recorded_tenant"].as_str() {
                let recorded = ok
                    .record_tenant
                    .clone()
                    .or_else(|| state.tenants.get(issuer).cloned());
                assert_eq!(recorded.as_deref(), Some(t), "{id}");
            }
            if let Some(a) = expect["effective_action"].as_str() {
                assert_eq!(ok.effective_action.as_deref(), Some(a), "{id}");
            }
        } else {
            let e = result.err().unwrap_or_else(|| panic!("{id}: accepted"));
            assert_eq!(e.code.as_str(), expect["code"].as_str().unwrap(), "{id}");
            assert_eq!(
                i64::from(e.code.status()),
                expect["status"].as_i64().unwrap(),
                "{id}"
            );
        }
        n += 1;
    }
    assert!(n >= 40, "only {n} vectors");
}

/// A signing key of the fake node.
pub(crate) struct NodeKey {
    pair: Ed25519KeyPair,
    pub(crate) jwk: Jwk,
}

pub(crate) fn node_key(node: &str) -> NodeKey {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let raw = pair.public_key().as_ref().to_vec();
    let jwk = Jwk {
        kty: "OKP".into(),
        crv: "Ed25519".into(),
        x: URL_SAFE_NO_PAD.encode(&raw),
        kid: kid_of(&raw),
        alg: "EdDSA".into(),
        key_use: "sig".into(),
        node: node.into(),
        status: "current".into(),
    };
    NodeKey { pair, jwk }
}

const ISSUER: &str = "wrendns:reg:testregistry01";
const SID: &str = "FgPKnu6FD7d0q9OO8jwtsA";
const ORIGIN: &str = "https://cmdb.example.test";

/// The companion's credential at the fake node, and an agent's limited one (made at run time).
pub(crate) fn companion_cred() -> String {
    "c".repeat(28)
}
fn agent_cred() -> String {
    format!("tt_{}_{}", "A".repeat(16), "a".repeat(43))
}
/// A node token of the node's shape that the fake node does not vouch for.
fn tt(c: char) -> String {
    format!("tt_{}_{}", "B".repeat(16), c.to_string().repeat(43))
}
/// The token the fake node rotates the companion's to.
pub(crate) fn rotated_cred() -> String {
    "n".repeat(28)
}
fn auth(cred: &str) -> String {
    format!("Bearer {cred}")
}

/// A ticket for the CMDB companion, signed by `k`, with `edit` applied to the claims.
pub(crate) fn sign(k: &NodeKey, nonce: &str, now: i64, edit: impl FnOnce(&mut Value)) -> String {
    let header = json!({"alg": "EdDSA", "typ": ticket::TYP, "kid": k.jwk.kid});
    let mut claims = json!({
        "iss": ISSUER, "aud": "wrendns-companion:cmdb", "node": k.jwk.node, "via": "lan",
        "kind": "user", "sub": "user:7", "name": "alice", "role": "operator", "perms": [],
        "amr": ["pwd", "otp"], "auth_time": now - 100, "sid": SID, "session_exp": now + 12 * 3600,
        "purpose": "signin", "nonce": nonce, "iat": now, "exp": now + 60,
        "jti": signin::random_b64(16).unwrap(),
    });
    edit(&mut claims);
    let h = URL_SAFE_NO_PAD.encode(header.to_string());
    let p = URL_SAFE_NO_PAD.encode(claims.to_string());
    let sig = k.pair.sign(format!("{h}.{p}").as_bytes());
    format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
}

/// The fake node's state.
#[derive(Default)]
struct Fake {
    keys: Vec<Jwk>,
    members: Vec<Member>,
    ended: Vec<(String, i64)>,
    down: bool,
    keys_calls: usize,
    introspect_calls: usize,
    /// The node rotated the companion token to this one: the old one draws `401 token_rotated`
    /// everywhere but the pull.
    rotated_to: Option<String>,
    /// Pulls of the rotated token (the second is `409 token_already_pulled`).
    pulls: usize,
    /// The pull answers this status instead (a transient failure).
    rotate_fail: Option<u16>,
}

type FakeState = Arc<Mutex<Fake>>;

/// `None` when the call may go on; else the answer.
fn gate(g: &Fake, h: &axum::http::HeaderMap) -> Option<axum::response::Response> {
    if g.down {
        return Some((axum::http::StatusCode::SERVICE_UNAVAILABLE, "").into_response());
    }
    let got = h.get("authorization").and_then(|v| v.to_str().ok());
    let cur = g.rotated_to.clone().unwrap_or_else(companion_cred);
    if got == Some(auth(&cur).as_str()) {
        return None;
    }
    if g.rotated_to.is_some() && got == Some(auth(&companion_cred()).as_str()) {
        return Some(
            (
                axum::http::StatusCode::UNAUTHORIZED,
                axum::Json(json!({"code": "token_rotated"})),
            )
                .into_response(),
        );
    }
    Some((axum::http::StatusCode::SERVICE_UNAVAILABLE, "").into_response())
}

async fn fake_node(f: FakeState) -> std::net::SocketAddr {
    async fn keys(
        State(f): State<FakeState>,
        h: axum::http::HeaderMap,
    ) -> axum::response::Response {
        let mut g = f.lock().unwrap();
        g.keys_calls += 1;
        if let Some(r) = gate(&g, &h) {
            return r;
        }
        axum::Json(json!({"schema": "wrendns.companion.keys/1", "node": "node-a", "keys": g.keys, "members": g.members, "time": "2026-12-18T00:00:00Z"})).into_response()
    }
    async fn ended(
        State(f): State<FakeState>,
        h: axum::http::HeaderMap,
    ) -> axum::response::Response {
        let g = f.lock().unwrap();
        if let Some(r) = gate(&g, &h) {
            return r;
        }
        let ended: Vec<Value> = g
            .ended
            .iter()
            .map(|(s, a)| json!({"sid": s, "at": a, "reason": "signed_out"}))
            .collect();
        axum::Json(json!({"node": "node-a", "cursor": "c1", "more": false, "ended": ended}))
            .into_response()
    }
    async fn introspect(
        State(f): State<FakeState>,
        h: axum::http::HeaderMap,
        body: String,
    ) -> axum::response::Response {
        let mut g = f.lock().unwrap();
        g.introspect_calls += 1;
        if let Some(r) = gate(&g, &h) {
            return r;
        }
        let v: Value = serde_json::from_str(&body).unwrap();
        if v["token"].as_str() == Some(agent_cred().as_str()) {
            axum::Json(json!({"active": true, "sub": "token:3", "owner": "user:7", "name": "runner", "role": "operator"})).into_response()
        } else {
            axum::Json(json!({"active": false})).into_response()
        }
    }
    async fn rotated(
        State(f): State<FakeState>,
        h: axum::http::HeaderMap,
    ) -> axum::response::Response {
        let mut g = f.lock().unwrap();
        let got = h.get("authorization").and_then(|v| v.to_str().ok());
        if g.down || g.rotated_to.is_none() || got != Some(auth(&companion_cred()).as_str()) {
            return (
                axum::http::StatusCode::UNAUTHORIZED,
                axum::Json(json!({"code": "token_invalid"})),
            )
                .into_response();
        }
        if let Some(st) = g.rotate_fail {
            return (
                axum::http::StatusCode::from_u16(st).unwrap(),
                axum::Json(json!({"code": "unavailable"})),
            )
                .into_response();
        }
        g.pulls += 1;
        if g.pulls == 1 {
            axum::Json(json!({"token": g.rotated_to})).into_response()
        } else {
            (
                axum::http::StatusCode::CONFLICT,
                axum::Json(json!({"code": "token_already_pulled"})),
            )
                .into_response()
        }
    }
    let app = Router::new()
        .route("/api/v1/companions/self/token/rotated", post(rotated))
        .route("/api/v1/companions/self/keys", get(keys))
        .route("/api/v1/companions/self/ended-sessions", get(ended))
        .route("/api/v1/companions/self/introspect", post(introspect))
        .with_state(f);
    serve(app).await
}

fn member(n: &str) -> Member {
    Member {
        node: n.into(),
        api: vec![format!("https://{n}.example.test")],
        tls_pins: vec!["webpki".into()],
    }
}

fn bundle(members: Vec<Member>, keys: Vec<Jwk>) -> Bundle {
    Bundle {
        schema: "wrendns.companion.pairing/1".into(),
        contract: 1,
        companion_id: "cmdb".into(),
        label: "CMDB".into(),
        issuer: ISSUER.into(),
        token: companion_cred(),
        upstream: ORIGIN.into(),
        members,
        jwks: Jwks { keys },
        frame_origins: vec!["https://node-a.example.test".into()],
        launch_origins: vec!["https://node-a.example.test".into()],
    }
}

struct Rig {
    dir: tempfile::TempDir,
    db: Arc<Db>,
    node: std::net::SocketAddr,
    signin: Arc<Signin>,
    fake: FakeState,
    key: NodeKey,
    addr: std::net::SocketAddr,
}

/// A paired companion (its bundle naming the fake node) and its API on a socket.
async fn rig() -> Rig {
    rig_with(crate::transport::Transport::Tls).await
}

/// [`rig`] with how requests reach the companion.
async fn rig_with(transport: crate::transport::Transport) -> Rig {
    let key = node_key("node-a");
    let fake: FakeState = Arc::new(Mutex::new(Fake::default()));
    let node = fake_node(fake.clone()).await;
    let m = Member {
        node: "node-a".into(),
        api: vec![format!("http://{node}")],
        tls_pins: vec!["webpki".into()],
    };
    {
        let mut g = fake.lock().unwrap();
        g.keys = vec![key.jwk.clone()];
        g.members = vec![m.clone()];
    }
    let b = bundle(vec![m], vec![key.jwk.clone()]);
    let dir = tempfile::tempdir().unwrap();
    signin::pair(dir.path(), &serde_json::to_string(&b).unwrap()).unwrap();
    let db = Arc::new(Db::open(&dir.path().join("cmdb.db")).unwrap());
    let signin = Signin::load(dir.path(), db.clone(), Vec::new())
        .unwrap()
        .unwrap();
    let app = crate::api::App {
        db: db.clone(),
        dev_token: None,
        dev_operator_token: None,
        max_disk_mib: 1024,
        signin: Some(signin.clone()),
        // The sign-in endpoints answer only over HTTPS (T31.24): the rig's server is plain TCP
        // with the settings of the companion's own TLS listener, which serves HTTPS only.
        settings: std::sync::Arc::new(crate::config::Settings {
            transport,
            ..Default::default()
        }),
        feed: None,
    };
    let addr = serve(crate::api::router(app)).await;
    Rig {
        dir,
        db,
        node,
        signin,
        fake,
        key,
        addr,
    }
}

/// A raw HTTP/1.1 request: the status, the `Set-Cookie` values and the JSON body.
async fn call(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, Vec<String>, Value) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let extra: String = headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}\r\n"))
        .collect();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: cmdb.example.test\r\n{extra}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out).into_owned();
    let status: u16 = text.split(' ').nth(1).unwrap().parse().unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let cookies = head
        .lines()
        .filter_map(|l| {
            l.strip_prefix("set-cookie: ")
                .or_else(|| l.strip_prefix("Set-Cookie: "))
        })
        .map(str::to_owned)
        .collect();
    (
        status,
        cookies,
        serde_json::from_str(body).unwrap_or(Value::Null),
    )
}

fn cookie_value(cookies: &[String], name: &str) -> Option<String> {
    cookies
        .iter()
        .find_map(|c| c.strip_prefix(&format!("{name}=")))
        .map(|c| c.split(';').next().unwrap().to_owned())
}

const PRE: &str = "/.well-known/wrendns-companion/v1/pre-session";
const HANDOFF: &str = "/.well-known/wrendns-companion/v1/handoff";
const SIGNIN: &str = r#"{"purpose":"signin","mode":"frame"}"#;

/// REQ: DSC-918 (T31.11 criterion 7; ADR-1121) - the whole handoff over HTTP: a pre-session from
/// the companion's own page, a node-signed ticket, the companion's own session (a `__Host-`
/// cookie), the API by that session, and the refusals: another origin, a replayed ticket, a
/// ticket of another browser, a write from a session without the companion's own origin.
#[tokio::test]
async fn dsc_918_handoff_end_to_end() {
    let r = rig().await;
    let own = [("Origin", ORIGIN), ("Sec-Fetch-Site", "same-origin")];
    // Another page's origin, or none, is refused.
    let evil = [("Origin", "https://evil.example")];
    let (st, _, v) = call(r.addr, "POST", PRE, &evil, SIGNIN).await;
    assert_eq!((st, v["code"].as_str()), (403, Some("origin_refused")));
    let (st, _, _) = call(r.addr, "POST", PRE, &[], SIGNIN).await;
    assert_eq!(st, 403);
    let cross = [("Origin", ORIGIN), ("Sec-Fetch-Site", "cross-site")];
    let (st, _, _) = call(r.addr, "POST", PRE, &cross, SIGNIN).await;
    assert_eq!(st, 403);
    // A step-up needs a session; an unknown field is a bad request.
    let step = r#"{"purpose":"step_up","mode":"frame","action":"x","reason":"y"}"#;
    let (st, _, v) = call(r.addr, "POST", PRE, &own, step).await;
    assert_eq!((st, v["code"].as_str()), (403, Some("no_session")));
    let extra = r#"{"purpose":"signin","mode":"frame","x":1}"#;
    let (st, _, _) = call(r.addr, "POST", PRE, &own, extra).await;
    assert_eq!(st, 400);
    // The pre-session.
    let (st, cookies, v) = call(r.addr, "POST", PRE, &own, SIGNIN).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["expires_in"], 120);
    assert_eq!(v["companion_id"], "cmdb");
    let binding = cookie_value(&cookies, signin::BINDING_COOKIE).unwrap();
    let bc = cookies
        .iter()
        .find(|c| c.starts_with(signin::BINDING_COOKIE))
        .unwrap();
    for attr in [
        "Path=/",
        "Secure",
        "HttpOnly",
        "SameSite=Strict",
        "Max-Age=1800",
    ] {
        assert!(bc.contains(attr), "{bc}");
    }
    let nonce = v["nonce"].as_str().unwrap().to_owned();
    // The ticket and the handoff.
    let now = signin::now_secs();
    let t = sign(&r.key, &nonce, now, |_| {});
    let pre_cookie = format!("{}={binding}", signin::BINDING_COOKIE);
    let mut h = own.to_vec();
    h.push(("Cookie", &pre_cookie));
    let body = json!({ "ticket": t }).to_string();
    let (st, cookies, v) = call(r.addr, "POST", HANDOFF, &h, &body).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(
        (
            v["source"].as_str(),
            v["role"].as_str(),
            v["name"].as_str(),
            v["sid"].as_str()
        ),
        (Some("wrendns"), Some("operator"), Some("alice"), Some(SID))
    );
    let sess = cookie_value(&cookies, signin::SESSION_COOKIE).unwrap();
    let sc = cookies
        .iter()
        .find(|c| c.starts_with(signin::SESSION_COOKIE))
        .unwrap();
    for attr in ["Path=/", "Secure", "HttpOnly", "SameSite=Strict"] {
        assert!(sc.contains(attr), "{sc}");
    }
    // At most 8 hours although the node session runs 12.
    let max_age: i64 = sc.split("Max-Age=").nth(1).unwrap().trim().parse().unwrap();
    assert!(
        max_age <= signin::SESSION_MAX_SECS && max_age > signin::SESSION_MAX_SECS - 60,
        "{max_age}"
    );
    // The same ticket again: replayed.
    let (st, _, v) = call(r.addr, "POST", HANDOFF, &h, &body).await;
    assert_eq!((st, v["code"].as_str()), (401, Some("ticket_replayed")));
    // A ticket of another browser (no binding cookie).
    let (_, _, v) = call(r.addr, "POST", PRE, &own, SIGNIN).await;
    let t2 = sign(&r.key, v["nonce"].as_str().unwrap(), now, |_| {});
    let (st, _, v) = call(
        r.addr,
        "POST",
        HANDOFF,
        &own,
        &json!({"ticket": t2}).to_string(),
    )
    .await;
    assert_eq!((st, v["code"].as_str()), (401, Some("ticket_nonce")));
    // The API by the session: reads; a write without the companion's own origin is refused.
    let sc = format!("{}={sess}", signin::SESSION_COOKIE);
    let (st, _, v) = call(r.addr, "GET", "/api/v1/status", &[("Cookie", &sc)], "").await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(
        (
            v["you"]["source"].as_str(),
            v["you"]["role"].as_str(),
            v["you"]["iss"].as_str()
        ),
        (Some("wrendns"), Some("operator"), Some(ISSUER))
    );
    let (st, _, _) = call(
        r.addr,
        "POST",
        "/api/v1/observations",
        &[("Cookie", &sc)],
        "[]",
    )
    .await;
    assert_eq!(st, 403);
    let with_origin = [("Cookie", sc.as_str()), ("Origin", ORIGIN)];
    let (st, _, _) = call(r.addr, "POST", "/api/v1/observations", &with_origin, "[]").await;
    assert_eq!(
        st, 422,
        "the write passes the sign-in (and is refused for holding no record)"
    );
    // An embedded page that names another session gets 409.
    let other = [
        ("Cookie", sc.as_str()),
        ("WrenDNS-Sid", "AAAAAAAAAAAAAAAAAAAAAA"),
    ];
    let (st, _, _) = call(r.addr, "GET", "/api/v1/status", &other, "").await;
    assert_eq!(st, 409);
    // GET session, then end.
    let session_path = "/.well-known/wrendns-companion/v1/session";
    let (st, _, v) = call(r.addr, "GET", session_path, &[("Cookie", &sc)], "").await;
    assert_eq!(
        (st, v["source"].as_str(), v["sid"].as_str()),
        (200, Some("wrendns"), Some(SID))
    );
    let foreign = [("Cookie", sc.as_str()), ("Origin", "https://evil.example")];
    let (st, _, _) = call(r.addr, "GET", session_path, &foreign, "").await;
    assert_eq!(st, 403);
    let mut h = own.to_vec();
    h.push(("Cookie", &sc));
    let end = "/.well-known/wrendns-companion/v1/end";
    let (st, cookies, _) = call(r.addr, "POST", end, &h, &json!({"sid": SID}).to_string()).await;
    assert_eq!(st, 204);
    let cleared = format!("{}=;", signin::SESSION_COOKIE);
    assert!(cookies.iter().any(|c| c.starts_with(&cleared)));
    let (st, _, _) = call(r.addr, "GET", "/api/v1/status", &[("Cookie", &sc)], "").await;
    assert_eq!(st, 401);
    // A viewer may read, never write.
    let (_, cookies, v) = call(r.addr, "POST", PRE, &own, SIGNIN).await;
    let b2 = cookie_value(&cookies, signin::BINDING_COOKIE).unwrap();
    let t3 = sign(&r.key, v["nonce"].as_str().unwrap(), now, |c| {
        c["role"] = json!("viewer");
    });
    let pc = format!("{}={b2}", signin::BINDING_COOKIE);
    let mut h = own.to_vec();
    h.push(("Cookie", &pc));
    let (st, cookies, _) = call(
        r.addr,
        "POST",
        HANDOFF,
        &h,
        &json!({"ticket": t3}).to_string(),
    )
    .await;
    assert_eq!(st, 200);
    let vc = format!(
        "{}={}",
        signin::SESSION_COOKIE,
        cookie_value(&cookies, signin::SESSION_COOKIE).unwrap()
    );
    let (st, _, _) = call(r.addr, "GET", "/api/v1/status", &[("Cookie", &vc)], "").await;
    assert_eq!(st, 200);
    let w = [("Cookie", vc.as_str()), ("Origin", ORIGIN)];
    let (st, _, _) = call(r.addr, "POST", "/api/v1/observations", &w, "[]").await;
    assert_eq!(st, 403);
}

fn frame_req() -> signin::PreSessionRequest {
    serde_json::from_value(json!({"purpose": "signin", "mode": "frame"})).unwrap()
}

/// REQ: DSC-918 (ADR-1121; section 7.14.6) - the session ends at the node session's end when
/// that comes before 8 hours; a ticket for the same user and `sid` updates the session in place;
/// one for another user replaces it.
#[tokio::test]
async fn dsc_918_session_life_and_replacement() {
    let r = rig().await;
    let now = signin::now_secs();
    let req = frame_req();
    let (n1, b, _) = r
        .signin
        .pre_session(&req, None, None, "127.0.0.1", now)
        .unwrap();
    let t = sign(&r.key, &n1, now, |c| {
        c["session_exp"] = json!(now + 3600);
    });
    let (cookie, s, _) = r.signin.handoff(&t, Some(&b), None, now).await.unwrap();
    let cookie = cookie.unwrap();
    assert_eq!(s.expires_at, now + 3600, "never past the node session");
    // Same user and sid: updated in place, the cookie kept, still at most 8 h from the first.
    let (n2, _, _) = r
        .signin
        .pre_session(&req, Some(&b), None, "127.0.0.1", now)
        .unwrap();
    let t = sign(&r.key, &n2, now + 5, |c| {
        c["session_exp"] = json!(now + 20 * 3600);
        c["role"] = json!("admin");
    });
    let (again, s2, _) = r
        .signin
        .handoff(&t, Some(&b), Some(&cookie), now + 5)
        .await
        .unwrap();
    assert!(again.is_none());
    assert_eq!(
        (s2.role, s2.expires_at),
        (Role::Admin, now + signin::SESSION_MAX_SECS)
    );
    // Another user: a new session, the old one gone.
    let (n3, _, _) = r
        .signin
        .pre_session(&req, Some(&b), None, "127.0.0.1", now)
        .unwrap();
    let t = sign(&r.key, &n3, now + 6, |c| {
        c["sub"] = json!("user:8");
    });
    let (other, s3, _) = r
        .signin
        .handoff(&t, Some(&b), Some(&cookie), now + 6)
        .await
        .unwrap();
    assert_eq!(s3.sub, "user:8");
    assert!(r.signin.session(&cookie, now + 6).is_none());
    let other = other.unwrap();
    assert!(r.signin.session(&other, now + 6).is_some());
    // A ticket naming another audience is refused.
    let (n4, _, _) = r
        .signin
        .pre_session(&req, Some(&b), None, "127.0.0.1", now)
        .unwrap();
    let t = sign(&r.key, &n4, now, |c| {
        c["aud"] = json!("wrendns-companion:xdr");
    });
    let e = r.signin.handoff(&t, Some(&b), None, now).await.unwrap_err();
    assert_eq!(e.code, "ticket_invalid");
    // A session past its end is gone.
    assert!(r.signin.session(&other, now + 12 * 3600).is_none());
}

/// REQ: DSC-918 (section 7.14.5) - a ticket signed by a key the companion does not know yet
/// makes one refresh of the key set (at most once a minute), and then passes; a key the node
/// drops stops verifying after the next refresh.
#[tokio::test]
async fn dsc_918_key_rotation_refreshes_on_an_unknown_kid() {
    let r = rig().await;
    let now = signin::now_secs();
    let rotated = node_key("node-a");
    r.fake.lock().unwrap().keys = vec![r.key.jwk.clone(), rotated.jwk.clone()];
    let req = frame_req();
    let (n, b, _) = r
        .signin
        .pre_session(&req, None, None, "127.0.0.1", now)
        .unwrap();
    let t = sign(&rotated, &n, now, |_| {});
    r.signin.handoff(&t, Some(&b), None, now).await.unwrap();
    assert_eq!(r.fake.lock().unwrap().keys_calls, 1);
    // A key nobody publishes: refused, and no second refresh within the minute.
    let stranger = node_key("node-a");
    let (n, b, _) = r
        .signin
        .pre_session(&req, Some(&b), None, "127.0.0.1", now)
        .unwrap();
    let t = sign(&stranger, &n, now, |_| {});
    let e = r
        .signin
        .handoff(&t, Some(&b), None, now + 5)
        .await
        .unwrap_err();
    assert_eq!(e.code, "ticket_key");
    assert_eq!(r.fake.lock().unwrap().keys_calls, 1);
    // The old key leaves the node's set and stops verifying after the refresh.
    r.fake.lock().unwrap().keys = vec![rotated.jwk.clone()];
    assert!(r.signin.refresh_keys(now + 3600).await);
    let (n, b, _) = r
        .signin
        .pre_session(&req, Some(&b), None, "127.0.0.1", now)
        .unwrap();
    let t = sign(&r.key, &n, now, |_| {});
    let e = r
        .signin
        .handoff(&t, Some(&b), None, now + 6)
        .await
        .unwrap_err();
    assert_eq!(e.code, "ticket_key");
}

fn answer(node: &str, keys: Vec<Jwk>, members: Vec<Member>) -> (String, KeysAnswer) {
    (
        node.to_owned(),
        KeysAnswer {
            schema: "wrendns.companion.keys/1".into(),
            node: node.into(),
            keys,
            members,
        },
    )
}

/// REQ: DSC-918 (section 7.14.5) - the merging rules: a member's keys come only from its own
/// answer; a key whose `kid` is not its own is dropped; the member list changes only by a
/// majority, and a removed member's keys go at once.
#[test]
fn dsc_918_key_set_merging_rules() {
    let a = node_key("node-a");
    let b = node_key("node-b");
    let c = node_key("node-c");
    let mut ks = KeySet {
        members: vec![member("node-a"), member("node-b"), member("node-c")],
        ..KeySet::default()
    };
    let mut bad_kid = a.jwk.clone();
    bad_kid.kid = "AAAAAAAAAAAAAAAAAAAAAA".into();
    let all = || vec![member("node-a"), member("node-b"), member("node-c")];
    // node-a reports a key for node-b: never used.
    ks.merge(&[answer(
        "node-a",
        vec![a.jwk.clone(), b.jwk.clone(), bad_kid],
        all(),
    )]);
    assert_eq!(ks.find(&a.jwk.kid).unwrap().node, "node-a");
    assert!(ks.find(&b.jwk.kid).is_none());
    // An answer whose node is not the member asked does not count.
    let before = ks.clone();
    let (_, forged) = answer("node-b", vec![b.jwk.clone()], all());
    ks.merge(&[("node-a".to_owned(), forged)]);
    assert_eq!(ks, before);
    // One member of three proposing to drop node-c: no majority, the list stays.
    ks.merge(&[answer("node-c", vec![c.jwk.clone()], all())]);
    assert!(ks.find(&c.jwk.kid).is_some());
    let two = || vec![member("node-a"), member("node-b")];
    ks.merge(&[answer("node-a", vec![a.jwk.clone()], two())]);
    assert_eq!(ks.members.len(), 3);
    // Two of three: the list changes and node-c's keys go.
    ks.merge(&[
        answer("node-a", vec![a.jwk.clone()], two()),
        answer("node-b", vec![b.jwk.clone()], two()),
    ]);
    assert_eq!(ks.members.len(), 2);
    assert!(ks.find(&c.jwk.kid).is_none());
    assert_eq!(ks.find(&b.jwk.kid).unwrap().node, "node-b");
}

/// REQ: DSC-918 (section 7.14.6) - an `ended` entry from the poll ends the session of its `sid`,
/// and a ticket of that `sid` issued before the end is refused; a member that has not answered
/// for 15 minutes is failing: its sessions end and its tickets are refused.
#[tokio::test]
async fn dsc_918_sign_outs_and_a_failing_node() {
    let r = rig().await;
    let now = signin::now_secs();
    let req = frame_req();
    let (n, b, _) = r
        .signin
        .pre_session(&req, None, None, "127.0.0.1", now)
        .unwrap();
    let (c, _, _) = r
        .signin
        .handoff(&sign(&r.key, &n, now, |_| {}), Some(&b), None, now)
        .await
        .unwrap();
    let c = c.unwrap();
    // A ticket of the same sid, in flight.
    let (n2, _, _) = r
        .signin
        .pre_session(&req, Some(&b), None, "127.0.0.1", now)
        .unwrap();
    let late = sign(&r.key, &n2, now, |_| {});
    r.fake.lock().unwrap().ended = vec![(SID.into(), now + 2)];
    r.signin.poll_once(now + 3).await;
    assert!(
        r.signin.session(&c, now + 3).is_none(),
        "the sign-out at the node ended it"
    );
    let e = r
        .signin
        .handoff(&late, Some(&b), None, now + 3)
        .await
        .unwrap_err();
    assert_eq!(e.code, "session_ended");
    // A new session, then the node stops answering.
    r.fake.lock().unwrap().ended.clear();
    let (n, _, _) = r
        .signin
        .pre_session(&req, Some(&b), None, "127.0.0.1", now)
        .unwrap();
    let t = sign(&r.key, &n, now + 4, |c| {
        c["sid"] = json!("HAWk6XM3-70z9P-3LPuHuw");
    });
    let (c, _, _) = r.signin.handoff(&t, Some(&b), None, now + 4).await.unwrap();
    let c = c.unwrap();
    r.signin.poll_once(now + 5).await;
    r.fake.lock().unwrap().down = true;
    r.signin.poll_once(now + 300).await;
    assert!(
        r.signin.session(&c, now + 300).is_some(),
        "five minutes without an answer is not yet failing"
    );
    let later = now + 5 + signin::FAILING_SECS;
    r.signin.poll_once(later).await;
    assert!(r.signin.session(&c, later).is_none());
    let (n, _, _) = r
        .signin
        .pre_session(&req, Some(&b), None, "127.0.0.1", later)
        .unwrap();
    let t = sign(&r.key, &n, later, |c| {
        c["sid"] = json!("JW1f1oLRIyP5FkcjMVa8ag");
    });
    let e = r
        .signin
        .handoff(&t, Some(&b), None, later)
        .await
        .unwrap_err();
    assert_eq!((e.status, e.code), (503, "poll_failing"));
    r.signin
        .with_state(|s| assert!(s.failing.contains("node-a")));
}

/// REQ: DSC-918 (ADR-1121 point 12, section 7.13) - an agent's node token is accepted only when
/// the node's introspection says it is limited to this companion, with the role it names; the
/// answer is cached for 60 seconds; a token the node does not vouch for is 401; an unreachable
/// node fails closed.
#[tokio::test]
async fn dsc_918_agents_by_introspection() {
    let r = rig().await;
    let a = auth(&agent_cred());
    let agent = [("Authorization", a.as_str())];
    let (st, _, v) = call(r.addr, "GET", "/api/v1/status", &agent, "").await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(
        (v["you"]["source"].as_str(), v["you"]["role"].as_str()),
        (Some("wrendns_token"), Some("operator"))
    );
    let (st, _, _) = call(r.addr, "GET", "/api/v1/status", &agent, "").await;
    assert_eq!(st, 200);
    assert_eq!(
        r.fake.lock().unwrap().introspect_calls,
        1,
        "the second is answered from the cache"
    );
    // A token of the node's shape the node does not vouch for: 401, and remembered (the
    // negative cache), so the second try does not reach the node.
    let full = auth(&tt('f'));
    for _ in 0..2 {
        let (st, _, _) = call(
            r.addr,
            "GET",
            "/api/v1/status",
            &[("Authorization", full.as_str())],
            "",
        )
        .await;
        assert_eq!(st, 401);
    }
    assert_eq!(r.fake.lock().unwrap().introspect_calls, 2);
    // Not the node's shape, or oversized: 401 without asking the node.
    for bad in [
        "f".repeat(30),
        "x".repeat(600),
        format!("tt_{}_{}", "A".repeat(15), "a".repeat(44)),
        format!("tt_{}_{}", "A".repeat(16), "a b".repeat(10)),
        format!("wdt_{}_{}", "A".repeat(16), "a".repeat(43)),
    ] {
        let h = auth(&bad);
        let (st, _, _) = call(
            r.addr,
            "GET",
            "/api/v1/status",
            &[("Authorization", h.as_str())],
            "",
        )
        .await;
        assert_eq!(st, 401, "{bad}");
    }
    assert_eq!(
        r.fake.lock().unwrap().introspect_calls,
        2,
        "a token not of the node's shape never reaches the node"
    );
    r.fake.lock().unwrap().down = true;
    let other = auth(&tt('o'));
    let (st, _, _) = call(
        r.addr,
        "GET",
        "/api/v1/status",
        &[("Authorization", other.as_str())],
        "",
    )
    .await;
    assert_eq!(st, 503);
    let (st, _, _) = call(r.addr, "GET", "/api/v1/status", &[], "").await;
    assert_eq!(st, 401);
}

/// REQ: DSC-918 (section 7.14.6) - the pre-session's limits: at most 8 live per binding (the
/// oldest goes and is remembered as ended), 60 a minute per client address (an IPv6 /64 counted
/// as one); a tab's `return` must be a launch origin and its `route` the companion's own.
#[test]
fn dsc_918_pre_session_limits() {
    let (_d, db) = db();
    let b = bundle(vec![member("node-a")], Vec::new());
    let si = Signin::new(
        "/nonexistent/signin.json".into(),
        Arc::new(db),
        b.clone(),
        KeySet::from_bundle(&b),
        Vec::new(),
    );
    let req = frame_req();
    let (first, bind, _) = si.pre_session(&req, None, None, "10.0.0.1", 100).unwrap();
    for _ in 0..8 {
        si.pre_session(&req, Some(&bind), None, "10.0.0.1", 100)
            .unwrap();
    }
    assert!(si.with_state(|s| !s.pre.contains_key(&first) && s.ended_pre.contains_key(&first)));
    for _ in 9..signin::PRE_RATE {
        si.pre_session(&req, Some(&bind), None, "10.0.0.1", 100)
            .unwrap();
    }
    let e = si
        .pre_session(&req, Some(&bind), None, "10.0.0.1", 100)
        .unwrap_err();
    assert_eq!((e.status, e.code), (429, "rate_limited"));
    assert!(e.retry_after.is_some());
    si.pre_session(&req, None, None, "10.0.0.2", 100).unwrap();
    assert_eq!(
        signin::client_key(Some("2001:db8:1:2:3:4:5:6".parse().unwrap())),
        signin::client_key(Some("2001:db8:1:2:ffff::1".parse().unwrap()))
    );
    let tab = |ret: &str, route: &str| -> signin::PreSessionRequest {
        serde_json::from_value(
            json!({"purpose": "signin", "mode": "tab", "return": ret, "route": route}),
        )
        .unwrap()
    };
    let e = si
        .pre_session(
            &tab("https://evil.example", "/ci"),
            None,
            None,
            "10.0.0.3",
            100,
        )
        .unwrap_err();
    assert_eq!(e.code, "bad_return");
    for bad in [
        "//evil.example/x",
        "/%2Ewell-known/wrendns-companion/v1/handoff",
        "javascript:alert(1)",
        "/a\\b",
    ] {
        let e = si
            .pre_session(
                &tab("https://node-a.example.test", bad),
                None,
                None,
                "10.0.0.3",
                100,
            )
            .unwrap_err();
        assert_eq!(e.code, "bad_route", "{bad}");
    }
    let good = tab("https://node-a.example.test", "/ci/x?q=1#top");
    let (_, _, life) = si.pre_session(&good, None, None, "10.0.0.3", 100).unwrap();
    assert_eq!(life, 600);
}

/// REQ: DSC-918 - a pairing bundle for another companion, of another schema, without members or
/// with a bad pin is refused; the stored file is owner-only and the debug form hides the token.
#[test]
fn dsc_918_pairing_bundle_checks() {
    let ok = serde_json::to_value(bundle(
        vec![Member {
            node: "node-a".into(),
            api: vec!["https://node-a.example.test:8443".into()],
            tls_pins: vec!["webpki".into()],
        }],
        Vec::new(),
    ))
    .unwrap();
    assert!(signin::parse_bundle(&ok.to_string()).is_ok());
    for (k, v) in [
        ("companion_id", json!("xdr")),
        ("schema", json!("wrendns.companion.pairing/2")),
        ("members", json!([])),
        ("issuer", json!("someone")),
        ("token", json!("short")),
        ("upstream", json!("http://cmdb.example.test.invalid:80/x")),
    ] {
        let mut b = ok.clone();
        b[k] = v;
        assert!(signin::parse_bundle(&b.to_string()).is_err(), "{k}");
    }
    let mut b = ok.clone();
    b["members"][0]["tls_pins"] = json!(["md5:abc"]);
    assert!(signin::parse_bundle(&b.to_string()).is_err());
    let dir = tempfile::tempdir().unwrap();
    signin::pair(dir.path(), &ok.to_string()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let m = std::fs::metadata(dir.path().join(signin::FILE_NAME))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(m & 0o777, 0o600);
    }
    let shown = format!("{:?}", signin::parse_bundle(&ok.to_string()).unwrap());
    assert!(!shown.contains(&companion_cred()));
}

/// REQ: DSC-918 (section 7.14.5) - the TLS check of a call to a member: an `spki_sha256` pin of
/// the member's key passes whatever the name; a wrong pin fails; `webpki` with an unknown CA
/// fails.
#[tokio::test]
async fn dsc_918_member_tls_pins() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let kp = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["node-a.example.test".to_owned()])
        .unwrap()
        .self_signed(&kp)
        .unwrap();
    let der = cert.der().to_vec();
    // The pin is SHA-256 of the SubjectPublicKeyInfo, as the node computes it.
    let spki = rcgen::PublicKeyData::subject_public_key_info(&kp);
    let want = format!(
        "spki_sha256:{}",
        URL_SAFE_NO_PAD.encode(ring::digest::digest(&ring::digest::SHA256, &spki).as_ref())
    );
    assert_eq!(crate::signin::tls::pin_of(&der).unwrap(), want);
    let pkcs8 = rustls::pki_types::PrivatePkcs8KeyDer::from(kp.serialize_der());
    let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![rustls::pki_types::CertificateDer::from(der.clone())],
        pkcs8.into(),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            let acc = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut t) = acc.accept(s).await {
                    let mut buf = [0u8; 4096];
                    let _ = t.read(&mut buf).await;
                    let _ = t
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                        )
                        .await;
                    let _ = t.shutdown().await;
                }
            });
        }
    });
    let client = crate::signin::node::NodeClient::new(Vec::new());
    let m = |pins: Vec<String>| Member {
        node: "node-a".into(),
        api: vec![format!("https://127.0.0.1:{}", addr.port())],
        tls_pins: pins,
    };
    let t = std::time::Duration::from_secs(2);
    let (st, body) = client
        .call(&m(vec![want.clone()]), "t", "GET", "/x", None, t)
        .await
        .unwrap();
    assert_eq!((st.as_u16(), &body[..]), (200, &b"{}"[..]));
    let wrong = format!("spki_sha256:{}", "A".repeat(43));
    assert!(
        client
            .call(&m(vec![wrong]), "t", "GET", "/x", None, t)
            .await
            .is_err()
    );
    assert!(
        client
            .call(&m(vec!["webpki".into()]), "t", "GET", "/x", None, t)
            .await
            .is_err()
    );
}

/// REQ: DSC-918 - the helpers: RFC 3339 times and the route rule.
#[test]
fn dsc_918_helpers() {
    assert_eq!(crate::signin::routes::rfc3339(0), "1970-01-01T00:00:00Z");
    assert_eq!(
        crate::signin::routes::rfc3339(1_795_860_000),
        "2026-11-28T10:00:00Z"
    );
    assert!(signin::route_ok("/ci/ci_1?x=%2F#a"));
    assert!(!signin::route_ok("/.WELL-KNOWN/wrendns-companion/v1/x"));
    assert_eq!(Code::PollFailing.status(), 503);
}

// -- the review's fixes (T31.11b) ---------------------------------------------------------------------

/// Signs in once through the rig: the cookie value.
async fn sign_in(r: &Rig, now: i64, sid: &str) -> String {
    let (n, b, _) = r
        .signin
        .pre_session(&frame_req(), None, None, "127.0.0.1", now)
        .unwrap();
    let t = sign(&r.key, &n, now, |c| c["sid"] = json!(sid));
    r.signin
        .handoff(&t, Some(&b), None, now)
        .await
        .unwrap()
        .0
        .unwrap()
}

/// A ticket for a fresh pre-session of the rig, with `edit` applied: (ticket, binding).
fn ticket_for(r: &Rig, now: i64, edit: impl FnOnce(&mut Value)) -> (String, String) {
    let (n, b, _) = r
        .signin
        .pre_session(&frame_req(), None, None, "127.0.0.1", now)
        .unwrap();
    (sign(&r.key, &n, now, edit), b)
}

/// REQ: DSC-918 (section 7.14.6) - failing lasts until the member answers again: a failing member
/// that holds no session is still polled, and a good answer clears it, so its tickets are
/// accepted again.
#[tokio::test]
async fn dsc_918_a_failing_node_recovers_when_it_answers_again() {
    let r = rig().await;
    let now = signin::now_secs();
    let c = sign_in(&r, now, "HAWk6XM3-70z9P-3LPuHuw").await;
    r.fake.lock().unwrap().down = true;
    let later = now + signin::FAILING_SECS;
    r.signin.poll_once(later).await;
    assert!(r.signin.session(&c, later).is_none());
    r.signin
        .with_state(|s| assert!(s.failing.contains("node-a")));
    // The node answers again: the next poll clears it, though no session is left to poll for.
    r.fake.lock().unwrap().down = false;
    r.signin.poll_once(later + 60).await;
    r.signin
        .with_state(|s| assert!(s.failing.is_empty(), "failing clears on a good answer"));
    sign_in(&r, later + 61, "JW1f1oLRIyP5FkcjMVa8ag").await;
}

/// REQ: DSC-918 (section 7.14.6) - the 15 minutes count from the first session of a new run of
/// sessions from a member, never from a session of an earlier run.
#[tokio::test]
async fn dsc_918_failing_counts_from_the_new_run_of_sessions() {
    let r = rig().await;
    let now = signin::now_secs();
    let c = sign_in(&r, now, "HAWk6XM3-70z9P-3LPuHuw").await;
    r.signin.poll_once(now + 1).await;
    assert!(r.signin.end(Some(&c), "HAWk6XM3-70z9P-3LPuHuw"));
    // Ten minutes later a new session; the node has stopped answering.
    r.fake.lock().unwrap().down = true;
    let t2 = now + 600;
    let c2 = sign_in(&r, t2, "JW1f1oLRIyP5FkcjMVa8ag").await;
    // Sixteen minutes after the first run, six after the new one: not failing yet.
    let t3 = now + 16 * 60;
    r.signin.poll_once(t3).await;
    assert!(
        r.signin.session(&c2, t3).is_some(),
        "the new run's session is only six minutes old"
    );
    r.signin
        .with_state(|s| assert!(!s.failing.contains("node-a")));
    // Fifteen minutes after the new run started: failing.
    let t4 = t2 + signin::FAILING_SECS;
    r.signin.poll_once(t4).await;
    assert!(r.signin.session(&c2, t4).is_none());
}

/// A sign-in whose members are `members` (each with its own addresses), on the rig's fake node.
pub(crate) fn signin_with(
    dir: &std::path::Path,
    members: Vec<Member>,
    keys: Vec<Jwk>,
) -> Arc<Signin> {
    let b = bundle(members, keys);
    signin::pair(dir, &serde_json::to_string(&b).unwrap()).unwrap();
    let db = Arc::new(Db::open(&dir.join("cmdb.db")).unwrap());
    Signin::load(dir, db, Vec::new()).unwrap().unwrap()
}

pub(crate) fn member_at(n: &str, addrs: &[std::net::SocketAddr]) -> Member {
    Member {
        node: n.into(),
        api: addrs.iter().map(|a| format!("http://{a}")).collect(),
        tls_pins: vec!["webpki".into()],
    }
}

/// REQ: DSC-918 (section 7.14.5) - a rotated token is pulled once in all, even when several
/// calls draw `token_rotated` at once (the refresh asks every member in parallel); the calls go
/// on with the new token and nothing stops.
#[tokio::test]
async fn dsc_918_a_rotated_token_is_pulled_once() {
    let r = rig().await;
    let dir = tempfile::tempdir().unwrap();
    let members = vec![
        member_at("node-a", &[r.node]),
        member_at("node-b", &[r.node]),
        member_at("node-c", &[r.node]),
    ];
    r.fake.lock().unwrap().members = members.clone();
    let si = signin_with(dir.path(), members, vec![r.key.jwk.clone()]);
    r.fake.lock().unwrap().rotated_to = Some(rotated_cred());
    si.refresh_keys(signin::now_secs()).await;
    assert_eq!(r.fake.lock().unwrap().pulls, 1, "pulled once in all");
    assert!(!si.pairing_needed());
    // The new token is in use (only it passes the fake node now) and stored.
    let p = si
        .introspect(&agent_cred(), signin::now_secs())
        .await
        .unwrap();
    assert!(p.is_some());
    let stored = std::fs::read_to_string(dir.path().join(signin::FILE_NAME)).unwrap();
    assert!(stored.contains(&rotated_cred()));
}

/// REQ: DSC-918 (section 7.14.5) - a transient failure of the pull (a 5xx) is not
/// `token_already_pulled`: nothing stops, and the next call pulls the token.
#[tokio::test]
async fn dsc_918_a_transient_pull_failure_stops_nothing() {
    let r = rig().await;
    {
        let mut g = r.fake.lock().unwrap();
        g.rotated_to = Some(rotated_cred());
        g.rotate_fail = Some(503);
    }
    let now = signin::now_secs();
    r.signin.refresh_keys(now).await;
    assert!(!r.signin.pairing_needed(), "a 503 stops nothing");
    assert_eq!(r.fake.lock().unwrap().pulls, 0);
    r.fake.lock().unwrap().rotate_fail = None;
    r.signin.refresh_keys(now + 3600).await;
    assert_eq!(r.fake.lock().unwrap().pulls, 1);
    assert!(!r.signin.pairing_needed());
    assert!(
        r.signin
            .introspect(&agent_cred(), now + 3600)
            .await
            .unwrap()
            .is_some()
    );
}

/// REQ: DSC-918 (section 7.14.5) - `409 token_already_pulled`: the token is read again; a newer
/// one (here written to `signin.json` by another pairing) is used, and only without one do the
/// calls stop.
#[tokio::test]
async fn dsc_918_token_already_pulled_reads_the_token_again() {
    let r = rig().await;
    {
        let mut g = r.fake.lock().unwrap();
        g.rotated_to = Some(rotated_cred());
        g.pulls = 1;
    }
    let mut b: Bundle = bundle(
        r.fake.lock().unwrap().members.clone(),
        vec![r.key.jwk.clone()],
    );
    b.token = rotated_cred();
    signin::pair(r.dir.path(), &serde_json::to_string(&b).unwrap()).unwrap();
    let now = signin::now_secs();
    let p = r.signin.introspect(&agent_cred(), now).await.unwrap();
    assert!(p.is_some(), "the token in signin.json is used");
    assert!(!r.signin.pairing_needed());
    // Without a newer token anywhere: the calls stop (the contract's reaction).
    let r = rig().await;
    {
        let mut g = r.fake.lock().unwrap();
        g.rotated_to = Some(rotated_cred());
        g.pulls = 1;
    }
    r.signin.refresh_keys(now).await;
    assert!(r.signin.pairing_needed());
    let (st, _, h) = call(r.addr, "GET", crate::api::HEALTH_PATH, &[], "").await;
    assert_eq!(st, 200);
    assert_eq!(h["status"], "degraded");
    assert_eq!(h["reason"], crate::api::REASON_PAIRING_NEEDED);
}

/// REQ: DSC-918 (section 7.14.5) - the key refresh waits at most 2 s for a member in all (not
/// 2 s for each of its addresses) and 3 s in all, and merges the answers that came in time.
#[tokio::test]
async fn dsc_918_key_refresh_bounds_and_keeps_partial_answers() {
    let r = rig().await;
    // A member whose two addresses accept and never answer.
    let mut held = Vec::new();
    let mut addrs = Vec::new();
    for _ in 0..2 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        addrs.push(l.local_addr().unwrap());
        held.push(tokio::spawn(async move {
            let mut socks = Vec::new();
            loop {
                if let Ok((s, _)) = l.accept().await {
                    socks.push(s);
                }
            }
        }));
    }
    let dir = tempfile::tempdir().unwrap();
    let members = vec![member_at("node-a", &[r.node]), member_at("node-b", &addrs)];
    let rotated = node_key("node-a");
    {
        let mut g = r.fake.lock().unwrap();
        g.members = members.clone();
        g.keys = vec![r.key.jwk.clone(), rotated.jwk.clone()];
    }
    let si = signin_with(dir.path(), members, vec![r.key.jwk.clone()]);
    let started = std::time::Instant::now();
    let changed = si.refresh_keys(signin::now_secs()).await;
    let took = started.elapsed();
    assert!(
        changed,
        "node-a's answer is merged although node-b never answered"
    );
    assert!(
        took < std::time::Duration::from_millis(2900),
        "took {took:?}: 2 s for the silent member in all"
    );
    // node-a's new key verifies a ticket now.
    let now = signin::now_secs();
    let (n, b, _) = si
        .pre_session(&frame_req(), None, None, "127.0.0.1", now)
        .unwrap();
    si.handoff(&sign(&rotated, &n, now, |_| {}), Some(&b), None, now)
        .await
        .unwrap();
    for h in held {
        h.abort();
    }
}

/// REQ: DSC-918 (ADR-1121 point 12) - introspection is bounded: past the concurrency limit a
/// token is answered 503 without asking the node; full caches drop their oldest entry, not
/// everything.
#[tokio::test]
async fn dsc_918_introspection_is_bounded() {
    let r = rig().await;
    let now = signin::now_secs();
    let held = r
        .signin
        .introspect_slots()
        .try_acquire_many(u32::try_from(signin::INTROSPECT_CONCURRENCY).unwrap())
        .unwrap();
    assert_eq!(
        r.signin.introspect(&agent_cred(), now).await,
        Err(signin::Unchecked::Busy)
    );
    assert_eq!(r.fake.lock().unwrap().introspect_calls, 0);
    drop(held);
    assert!(
        r.signin
            .introspect(&agent_cred(), now)
            .await
            .unwrap()
            .is_some()
    );
    // The cache at its limit drops the oldest entry only.
    let mut m: std::collections::HashMap<[u8; 32], i64> = std::collections::HashMap::new();
    for i in 0..3u8 {
        signin::cache_insert(&mut m, [i; 32], i64::from(i) + 1, |v| *v, 3, 10);
    }
    signin::cache_insert(&mut m, [9; 32], 10, |v| *v, 3, 10);
    assert_eq!(m.len(), 3);
    assert!(!m.contains_key(&[0; 32]), "the oldest went");
    assert!(m.contains_key(&[1; 32]) && m.contains_key(&[9; 32]));
    // Expired entries go first.
    signin::cache_insert(&mut m, [8; 32], 100, |v| *v, 3, 100);
    assert_eq!(m.len(), 1);
    assert!(signin::node_token_shape(&agent_cred()));
    assert!(!signin::node_token_shape("tt_short_x"));
}

/// REQ: DSC-918 (P4) - the first-seen tenant must be stored: when the store refuses the write,
/// the sign-in fails and no tenant is pinned in memory only.
#[tokio::test]
async fn dsc_918_a_tenant_that_cannot_be_stored_fails_the_signin() {
    let r = rig().await;
    r.db.write(|tx| {
        tx.c.execute_batch(
            "CREATE TRIGGER no_tenant BEFORE INSERT ON meta WHEN NEW.key LIKE 'signin.tenant.%'
             BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        )?;
        Ok(())
    })
    .unwrap();
    let now = signin::now_secs();
    let (t, b) = ticket_for(&r, now, |c| c["tenant"] = json!("acme"));
    let e = r.signin.handoff(&t, Some(&b), None, now).await.unwrap_err();
    assert_eq!((e.status, e.code), (500, "internal"));
    assert_eq!(r.signin.status(now)["sessions"], 0);
    // Nothing was pinned: once the store takes writes, another tenant is the first one seen.
    r.db.write(|tx| {
        tx.c.execute_batch("DROP TRIGGER no_tenant")?;
        Ok(())
    })
    .unwrap();
    let (t, b) = ticket_for(&r, now, |c| c["tenant"] = json!("other"));
    r.signin.handoff(&t, Some(&b), None, now).await.unwrap();
    assert_eq!(
        crate::tests_11b::count(
            &r.db,
            "SELECT COUNT(*) FROM meta WHERE key LIKE 'signin.tenant.%' AND value = 'other'"
        ),
        1
    );
}

/// REQ: DSC-918 (section 7.14.4 checks 4 and 6) - through `handoff`: a late ticket and a ticket
/// whose signature is not its known key's are refused, and no session is made.
#[tokio::test]
async fn dsc_918_handoff_refuses_late_and_forged_tickets() {
    let r = rig().await;
    let now = signin::now_secs();
    let (t, b) = ticket_for(&r, now, |c| {
        c["auth_time"] = json!(now - 300);
        c["iat"] = json!(now - 200);
        c["exp"] = json!(now - 140);
    });
    let e = r.signin.handoff(&t, Some(&b), None, now).await.unwrap_err();
    assert_eq!(e.code, "ticket_expired");
    // The known key's `kid`, signed by another key.
    let (t, b) = ticket_for(&r, now, |_| {});
    let (input, _) = t.rsplit_once('.').unwrap();
    let other = node_key("node-a");
    let forged = format!(
        "{input}.{}",
        URL_SAFE_NO_PAD.encode(other.pair.sign(input.as_bytes()).as_ref())
    );
    let e = r
        .signin
        .handoff(&forged, Some(&b), None, now)
        .await
        .unwrap_err();
    assert_eq!(e.code, "ticket_invalid");
    assert_eq!(r.signin.status(now)["sessions"], 0);
    // The genuine ticket still passes (the forgery consumed nothing it needed).
    let (t, b) = ticket_for(&r, now, |_| {});
    r.signin.handoff(&t, Some(&b), None, now).await.unwrap();
}

/// REQ: DSC-918 (T31.11b review, item 2) - the rotated token (stored from a spawned task) and the
/// key set (stored by `refresh_keys`) are written at once from many threads: each change is
/// followed by its own store, and the file written last holds the latest token and key set,
/// because each snapshot is taken and written under one lock.
#[test]
fn dsc_918_concurrent_persists_keep_the_latest_state() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(signin::FILE_NAME);
    let b = bundle(vec![member("node-a")], Vec::new());
    let ks = KeySet::from_bundle(&b);
    let bundle_m = Mutex::new(b);
    let keyset_m = Mutex::new(ks);
    for round in 0..20 {
        std::thread::scope(|s| {
            for i in 0..8 {
                let (bm, km, path) = (&bundle_m, &keyset_m, &path);
                s.spawn(move || {
                    if i % 2 == 0 {
                        bm.lock().unwrap().token = format!("tok-{round:02}-{i}-").repeat(3);
                    } else {
                        km.lock().unwrap().members = vec![member(&format!("node-{round}-{i}"))];
                    }
                    signin::persist_to(path, bm, km);
                });
            }
        });
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            v["bundle"]["token"].as_str().unwrap(),
            bundle_m.lock().unwrap().token,
            "round {round}: the file holds the latest token"
        );
        assert_eq!(
            v["keyset"]["members"][0]["node"].as_str().unwrap(),
            keyset_m.lock().unwrap().members[0].node,
            "round {round}: the file holds the latest key set"
        );
    }
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        1,
        "nothing left beside it"
    );
}

/// REQ: DSC-918, API-906 (T31.24, owner decision 2026-12-18; contract v1 section 7.14) - a paired
/// companion on plain HTTP: the sign-in endpoints, `frame-origins` and `embed` answer 404
/// (`https_required`) and the health says why nobody can sign in (`signin_off_no_https`).
#[tokio::test]
async fn dsc_918_a_paired_companion_on_plain_http_has_no_signin() {
    let r = rig().await;
    let app = crate::api::App {
        db: r.db.clone(),
        dev_token: None,
        dev_operator_token: None,
        max_disk_mib: 1024,
        signin: Some(r.signin.clone()),
        settings: std::sync::Arc::default(),
        feed: None,
    };
    let addr = serve(crate::api::router(app)).await;
    let own = [("Origin", "https://cmdb.example.test")];
    for (m, p, b) in [
        (
            "POST",
            "pre-session",
            r#"{"purpose":"signin","mode":"frame"}"#,
        ),
        ("POST", "handoff", r#"{"ticket":"x"}"#),
        ("GET", "session", ""),
        ("POST", "end", r#"{"sid":"x"}"#),
    ] {
        let (st, cookies, body) = call(
            addr,
            m,
            &format!("{}/{p}", crate::signin::routes::PREFIX),
            &own,
            b,
        )
        .await;
        assert_eq!(st, 404, "{p}");
        assert_eq!(body["code"], "https_required", "{p}");
        assert!(cookies.is_empty(), "{p}");
    }
    // T31.24 review, item 5: `frame-origins` and `embed` too.
    for p in ["frame-origins", "embed"] {
        let (st, _, body) = call(
            addr,
            "GET",
            &format!("{}/{p}", crate::signin::routes::PREFIX),
            &[],
            "",
        )
        .await;
        assert_eq!((st, body["code"].as_str()), (404, Some("https_required")));
    }
    let (st, _, h) = call(addr, "GET", crate::api::HEALTH_PATH, &[], "").await;
    assert_eq!(st, 200);
    assert_eq!(h["status"], "degraded");
    assert_eq!(h["reason"], crate::api::REASON_SIGNIN_NO_HTTPS);
    assert_eq!(h["https"], "none");
    // The rig itself (the settings of the companion's own TLS) is healthy.
    let (_, _, h) = call(r.addr, "GET", crate::api::HEALTH_PATH, &[], "").await;
    assert_eq!(h["status"], "ok");
    assert_eq!(h["https"], "tls");
}

/// REQ: DSC-918 (T31.24 review, item 1) - behind a declared proxy the sign-in's rate limit counts
/// the client the proxy reports (`X-Forwarded-For`), not the proxy: one client's limit leaves
/// another's alone. On the companion's own TLS a client's `X-Forwarded-For` is never read: changing
/// it does not escape the limit.
#[tokio::test]
async fn dsc_918_pre_session_limits_count_the_client_behind_the_proxy() {
    let proxy =
        crate::transport::Transport::Proxy(crate::transport::parse_list("127.0.0.1").unwrap());
    let r = rig_with(proxy).await;
    let from = |c: &'static str| {
        [
            ("Origin", ORIGIN),
            ("Sec-Fetch-Site", "same-origin"),
            ("X-Forwarded-Proto", "https"),
            ("X-Forwarded-For", c),
        ]
    };
    for _ in 0..signin::PRE_RATE {
        let (st, _, v) = call(r.addr, "POST", PRE, &from("198.51.100.1"), SIGNIN).await;
        assert_eq!(st, 200, "{v}");
    }
    let (st, _, v) = call(r.addr, "POST", PRE, &from("198.51.100.1"), SIGNIN).await;
    assert_eq!((st, v["code"].as_str()), (429, Some("rate_limited")));
    // A forged entry on the left does not move the client.
    let (st, _, _) = call(
        r.addr,
        "POST",
        PRE,
        &from("203.0.113.66, 198.51.100.1"),
        SIGNIN,
    )
    .await;
    assert_eq!(st, 429);
    let (st, _, v) = call(r.addr, "POST", PRE, &from("198.51.100.2"), SIGNIN).await;
    assert_eq!(st, 200, "another client behind the proxy: {v}");
    let waiting = r.signin.with_state(|s| {
        s.pre
            .values()
            .filter(|p| p.client == "198.51.100.2")
            .count()
    });
    assert_eq!(waiting, 1, "the pending store keys on the reported client");

    // On the companion's own TLS, `X-Forwarded-For` is the client's to write: it is not read.
    let r = rig().await;
    let own = |c: String| {
        [
            ("Origin", ORIGIN.to_owned()),
            ("Sec-Fetch-Site", "same-origin".to_owned()),
            ("X-Forwarded-For", c),
        ]
    };
    for i in 0..signin::PRE_RATE {
        let h = own(format!("198.51.100.{i}"));
        let h: Vec<(&str, &str)> = h.iter().map(|(k, v)| (*k, v.as_str())).collect();
        assert_eq!(call(r.addr, "POST", PRE, &h, SIGNIN).await.0, 200);
    }
    let h = own("198.51.100.200".into());
    let h: Vec<(&str, &str)> = h.iter().map(|(k, v)| (*k, v.as_str())).collect();
    assert_eq!(call(r.addr, "POST", PRE, &h, SIGNIN).await.0, 429);
}
