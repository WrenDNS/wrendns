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
struct NodeKey {
    pair: Ed25519KeyPair,
    jwk: Jwk,
}

fn node_key(node: &str) -> NodeKey {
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
fn companion_cred() -> String {
    "c".repeat(28)
}
fn agent_cred() -> String {
    "a".repeat(20)
}
fn auth(cred: &str) -> String {
    format!("Bearer {cred}")
}

/// A ticket for the CMDB companion, signed by `k`, with `edit` applied to the claims.
fn sign(k: &NodeKey, nonce: &str, now: i64, edit: impl FnOnce(&mut Value)) -> String {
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
}

type FakeState = Arc<Mutex<Fake>>;

fn authorised(h: &axum::http::HeaderMap) -> bool {
    h.get("authorization").and_then(|v| v.to_str().ok()) == Some(auth(&companion_cred()).as_str())
}

async fn fake_node(f: FakeState) -> std::net::SocketAddr {
    async fn keys(
        State(f): State<FakeState>,
        h: axum::http::HeaderMap,
    ) -> axum::response::Response {
        let mut g = f.lock().unwrap();
        g.keys_calls += 1;
        if g.down || !authorised(&h) {
            return (axum::http::StatusCode::SERVICE_UNAVAILABLE, "").into_response();
        }
        axum::Json(json!({"schema": "wrendns.companion.keys/1", "node": "node-a", "keys": g.keys, "members": g.members, "time": "2026-12-18T00:00:00Z"})).into_response()
    }
    async fn ended(
        State(f): State<FakeState>,
        h: axum::http::HeaderMap,
    ) -> axum::response::Response {
        let g = f.lock().unwrap();
        if g.down || !authorised(&h) {
            return (axum::http::StatusCode::SERVICE_UNAVAILABLE, "").into_response();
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
        if g.down || !authorised(&h) {
            return (axum::http::StatusCode::SERVICE_UNAVAILABLE, "").into_response();
        }
        let v: Value = serde_json::from_str(&body).unwrap();
        if v["token"].as_str() == Some(agent_cred().as_str()) {
            axum::Json(json!({"active": true, "sub": "token:3", "owner": "user:7", "name": "runner", "role": "operator"})).into_response()
        } else {
            axum::Json(json!({"active": false})).into_response()
        }
    }
    let app = Router::new()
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
    _dir: tempfile::TempDir,
    signin: Arc<Signin>,
    fake: FakeState,
    key: NodeKey,
    addr: std::net::SocketAddr,
}

/// A paired companion (its bundle naming the fake node) and its API on a socket.
async fn rig() -> Rig {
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
        db,
        dev_token: None,
        max_disk_mib: 1024,
        signin: Some(signin.clone()),
    };
    let addr = serve(crate::api::router(app)).await;
    Rig {
        _dir: dir,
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
    let full = auth(&"f".repeat(30));
    let (st, _, _) = call(
        r.addr,
        "GET",
        "/api/v1/status",
        &[("Authorization", full.as_str())],
        "",
    )
    .await;
    assert_eq!(st, 401);
    let long = auth(&"x".repeat(600));
    let (st, _, _) = call(
        r.addr,
        "GET",
        "/api/v1/status",
        &[("Authorization", long.as_str())],
        "",
    )
    .await;
    assert_eq!(st, 401);
    assert_eq!(
        r.fake.lock().unwrap().introspect_calls,
        2,
        "an oversized token never reaches the node"
    );
    r.fake.lock().unwrap().down = true;
    let other = auth(&"o".repeat(30));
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
        rustls::crypto::ring::default_provider(),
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
