// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-907 (T42.3) - the layer around a linked computer's routes, on routes that answer with what
//! the layer let through.

#![allow(clippy::many_single_char_names)] // status, body and rig, by letter

use std::net::IpAddr;

use axum::Router;
use axum::routing::{any, get, post};
use tower::ServiceExt as _;
use wrendns_store::state::State as Store;

use super::super::rows::{CodeHash, EndReason, Link, LinkState, Stamp, TokenHash};
use super::super::store::{Currency, Linked};
use super::*;
use crate::auth::{Role, Settings, ThroughTunnel, crypto};

const NOW: u64 = 1_800_000_000;

struct Rig {
    auth: Arc<Auth>,
    app: Router,
    link: String,
}

fn token() -> (String, TokenHash) {
    let (id, secret) = (crypto::random_id(), crypto::random_secret());
    let hash = crypto::hex(&crypto::secret_hash(&secret));
    (format!("tt_{id}_{secret}"), TokenHash { id, hash })
}

fn add(auth: &Auth, id: &str) -> String {
    let (t, hash) = token();
    let row = Link {
        state: LinkState::Active,
        token: Some(hash),
        code: None,
        changed: Stamp::default(),
        line: 0,
        ..Link::offered(
            format!("dev_{id}"),
            "Sam".into(),
            "root".into(),
            1,
            CodeHash {
                hash: String::new(),
                until: 0,
            },
        )
    };
    auth.links()
        .change(auth.state(), 0, |r| {
            r.links.insert(id.into(), row);
            Ok(())
        })
        .unwrap();
    t
}

/// The gate over routes that say which link it let in; everything else as the API has it.
fn rig(settings: Settings) -> Rig {
    let auth = Arc::new(Auth::new(Arc::new(Store::in_memory().unwrap()), settings));
    let link = add(&auth, "l1");
    let backend: Shared = Arc::new(crate::tests::Fake::default());
    let who = |req: Request| async move {
        req.extensions()
            .get::<Linked>()
            .map_or_else(String::new, |l| l.link.device.clone())
    };
    let own = Router::new()
        .route("/api/v1/self", any(who))
        .route("/api/v1/self/blocked", get(who))
        .route(
            "/api/v1/self/big",
            get(|| async { "x".repeat(MAX_ANSWER + 1) }),
        )
        .route(
            "/api/v1/self/long",
            get(|| async { Problem::invalid("é".repeat(600)).field("f".repeat(200)) }),
        )
        .route(
            "/api/v1/self/odd",
            get(|| async { Problem::new(Code::Unauthorized, "a word that tells").reason("why") }),
        )
        .route("/api/v1/auth/link", post(|| async { "in" }))
        .layer(axum::middleware::from_fn_with_state(
            (backend, Arc::clone(&auth)),
            guard,
        ));
    let rest = Router::new()
        .route("/api/v1/stats/summary", any(|| async { "rest" }))
        .route("/mcp", any(|| async { "rest" }))
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&auth),
            crate::auth::routes::authenticate,
        ));
    Rig {
        auth,
        app: own.merge(rest),
        link,
    }
}

/// A request from 192.0.2.9 over the API's own TLS.
fn https(method: &str, path: &str, authorization: Option<&str>) -> Request {
    let mut r = http(method, path, authorization, [192, 0, 2, 9]);
    r.extensions_mut().insert(TlsConnection);
    r
}

fn http(method: &str, path: &str, authorization: Option<&str>, from: [u8; 4]) -> Request {
    let mut r = Request::builder().method(method).uri(path);
    if let Some(a) = authorization {
        r = r.header("authorization", a);
    }
    let mut r = r.body(Body::empty()).unwrap();
    r.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((from, 40_000))));
    r
}

async fn send(app: &Router, r: Request) -> (u16, String) {
    let a = app.clone().oneshot(r).await.unwrap();
    let status = a.status().as_u16();
    let b = axum::body::to_bytes(a.into_body(), 1 << 20).await.unwrap();
    (status, String::from_utf8(b.to_vec()).unwrap())
}

fn code(body: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    v["code"].as_str().unwrap().to_owned()
}

fn bearer(t: &str) -> String {
    format!("Bearer {t}")
}

/// An API token of an administrator; with `scopes`, an agent's.
fn api_token(auth: &Auth, scopes: Option<&str>) -> String {
    let name = scopes.map_or("root", |_| "owner");
    let user = auth
        .create_user(name, "correct horse battery", Role::Admin, false, NOW)
        .unwrap();
    let (id, secret) = (crypto::random_id(), crypto::random_secret());
    let hash = crypto::secret_hash(&secret);
    auth.state()
        .create_token(&id, user.id, name, &hash, "admin", None, NOW)
        .unwrap();
    if let Some(s) = scopes {
        auth.state().set_token_agent(&id, s, None, None).unwrap();
    }
    format!("tt_{id}_{secret}")
}

// REQ: API-907 (AC 1) - a link token opens its own routes and no other; every other credential is
// refused there by its kind, and a handler gets the link from the token alone.
#[tokio::test]
async fn api_907_device_branch_allows_only_its_paths() {
    let r = rig(Settings::default());
    let other = add(&r.auth, "l2");
    let mine = bearer(&r.link);
    for (t, device) in [(&r.link, "dev_l1"), (&other, "dev_l2")] {
        // The caller names another device: nothing reads that.
        let path = "/api/v1/self?device=dev_l1&id=dev_l2";
        let got = send(&r.app, https("GET", path, Some(&bearer(t)))).await;
        assert_eq!(got, (200, device.to_owned()));
    }
    for (m, path) in [
        ("GET", "/api/v1/stats/summary"),
        ("POST", "/api/v1/stats/summary"),
        ("POST", "/mcp"),
    ] {
        let (s, b) = send(&r.app, https(m, path, Some(&mine))).await;
        assert_eq!((s, code(&b).as_str()), (403, "forbidden"), "{m} {path}");
    }
    let (admin, agent) = (
        api_token(&r.auth, None),
        api_token(&r.auth, Some("config:read")),
    );
    for (cred, want) in [
        (bearer(&admin), "forbidden"),
        (bearer(&agent), "agent_not_allowed"),
        ("Basic cm9vdDpjb3JyZWN0".to_owned(), "forbidden"),
    ] {
        for path in ["/api/v1/self", "/api/v1/self/blocked"] {
            let (s, b) = send(&r.app, https("GET", path, Some(&cred))).await;
            assert_eq!((s, code(&b).as_str()), (403, want), "{path}");
        }
    }
    let user = r.auth.state().user_by_name("root").unwrap().unwrap();
    let ip: IpAddr = [192, 0, 2, 9].into();
    let real = crate::auth::routes::now();
    let sess = r.auth.start_session(&user, ip, real).unwrap();
    let mut req = https("GET", "/api/v1/self", None);
    let cookie = format!("{}={}", crate::auth::routes::HOST_COOKIE, sess.cookie);
    req.headers_mut().insert("cookie", cookie.parse().unwrap());
    let (s, b) = send(&r.app, req).await;
    assert_eq!((s, code(&b).as_str()), (403, "forbidden"));
}

// REQ: API-907 (AC 2) - a revoked, a lapsed, an ended and an unknown token, a wrong secret, no token at
// all, and a handler's own 401: one body, octet for octet.
#[tokio::test]
async fn api_907_one_401_body() {
    let r = rig(Settings::default());
    let mut seen = Vec::new();
    for (id, reason) in [
        ("a", EndReason::Revoked),
        ("b", EndReason::Unconfirmed),
        ("c", EndReason::Ended),
        ("d", EndReason::Exposed),
    ] {
        let t = add(&r.auth, id);
        r.auth
            .links()
            .change(r.auth.state(), 0, |rows| {
                rows.links.get_mut(id).unwrap().end(5, reason);
                Ok(())
            })
            .unwrap();
        seen.push(send(&r.app, https("GET", "/api/v1/self", Some(&bearer(&t)))).await);
    }
    let unknown = token().0;
    let wrong = format!("{}{}", &r.link[..21], &unknown[21..]);
    for t in [unknown.as_str(), wrong.as_str(), "", "nonsense"] {
        seen.push(send(&r.app, https("GET", "/api/v1/self", Some(&bearer(t)))).await);
    }
    seen.push(send(&r.app, https("GET", "/api/v1/self", None)).await);
    let own = bearer(&r.link);
    seen.push(send(&r.app, https("GET", "/api/v1/self/odd", Some(&own))).await);
    let first = seen[0].clone();
    assert_eq!((first.0, code(&first.1).as_str()), (401, "unauthorized"));
    assert!(!first.1.contains("reason"), "{}", first.1);
    assert!(seen.iter().all(|s| *s == first), "{seen:#?}");
}

// REQ: API-907 (AC 3) - 50 failures here lock nobody out, by address or by name, and a password is never
// looked at.
#[tokio::test]
async fn api_907_401s_do_not_count_in_the_lockout() {
    use base64::Engine as _;
    let r = rig(Settings::default());
    api_token(&r.auth, None);
    let guess = base64::engine::general_purpose::STANDARD.encode("root:wrong");
    for i in 0..50 {
        let t = token().0;
        let got = send(&r.app, https("GET", "/api/v1/self", Some(&bearer(&t)))).await;
        assert_eq!(got.0, 401, "{i}");
        let basic = format!("Basic {guess}");
        let got = send(&r.app, https("GET", "/api/v1/self", Some(&basic))).await;
        assert_eq!(got.0, 403, "{i}");
    }
    let ip: IpAddr = [192, 0, 2, 9].into();
    for key in ["a:192.0.2.9", "u:root"] {
        assert_eq!(r.auth.locked(key, crate::auth::routes::now()), None);
    }
    r.auth
        .login("root", "correct horse battery", None, None, ip, NOW)
        .unwrap();
}

// REQ: API-907 (AC 4) - plain HTTP: 403 and no redirect, from the node itself too; the token is spent at
// once, on whatever route it was sent to, and the node knows which link to end.
#[tokio::test]
async fn api_907_plain_http_revokes_the_token() {
    for (path, from) in [
        ("/api/v1/self", [192, 0, 2, 9]),
        ("/api/v1/self", [127, 0, 0, 1]),
        ("/api/v1/auth/link", [192, 0, 2, 9]),
        ("/api/v1/stats/summary", [127, 0, 0, 1]),
    ] {
        let r = rig(Settings::default());
        let method = if path.ends_with("link") {
            "POST"
        } else {
            "GET"
        };
        let mine = bearer(&r.link);
        let (s, b) = send(&r.app, http(method, path, Some(&mine), from)).await;
        let want = if path.contains("stats") {
            "forbidden"
        } else {
            "insecure_transport"
        };
        assert_eq!((s, code(&b).as_str()), (403, want), "{path} {from:?}");
        assert!(!b.contains(&r.link[20..]));
        let spent = r.auth.links().still_exposed(r.auth.state());
        assert_eq!(spent.len(), 1, "{path}");
        assert_eq!(
            (spent[0].device.as_str(), spent[0].link.as_str()),
            ("dev_l1", "l1")
        );
        let after = send(&r.app, https("GET", "/api/v1/self", Some(&mine))).await;
        assert_eq!(after.0, 401, "{path}: the token still works");
    }
    // A token that is no link's changes nothing.
    let r = rig(Settings::default());
    let t = bearer(&token().0);
    assert_eq!(
        send(
            &r.app,
            http("GET", "/api/v1/self", Some(&t), [192, 0, 2, 9])
        )
        .await
        .0,
        403
    );
    assert_eq!(r.auth.links().still_exposed(r.auth.state()).len(), 0);
}

// REQ: API-907 (AC 5) - `X-Forwarded-Proto: https` counts from a listed proxy only, not from the
// loopback interface by itself; and nothing comes in through the cloud.
#[tokio::test]
async fn api_907_only_a_listed_proxy_says_https() {
    let listed = Settings {
        trusted_proxies: vec![([10, 0, 0, 2].into(), 32)],
        ..Settings::default()
    };
    for (from, want) in [
        ([10, 0, 0, 2], 200),
        ([10, 0, 0, 3], 403),
        ([127, 0, 0, 1], 403),
    ] {
        let r = rig(listed.clone());
        let mut req = http("GET", "/api/v1/self", Some(&bearer(&r.link)), from);
        req.headers_mut()
            .insert("x-forwarded-proto", "https".parse().unwrap());
        assert_eq!(send(&r.app, req).await.0, want, "{from:?}");
    }
    let r = rig(listed);
    let mut req = https("GET", "/api/v1/self", Some(&bearer(&r.link)));
    req.extensions_mut().insert(ThroughTunnel);
    let (s, b) = send(&r.app, req).await;
    assert_eq!((s, code(&b).as_str()), (403, "remote_not_allowed"));
}

// REQ: API-907 (AC 6) - no answer over 64 KiB, a problem's texts within their maxima, and `Date` on an
// answer as the server sends it.
#[tokio::test]
async fn api_907_answers_are_bounded() {
    let r = rig(Settings::default());
    let mine = bearer(&r.link);
    let (s, b) = send(&r.app, https("GET", "/api/v1/self/big", Some(&mine))).await;
    assert!(s == 500 && b.len() < 1024, "{s} {}", b.len());
    let (s, b) = send(&r.app, https("GET", "/api/v1/self/long", Some(&mine))).await;
    let v: serde_json::Value = serde_json::from_str(&b).unwrap();
    let chars = |k: &str| v[k].as_str().unwrap().chars().count();
    assert_eq!((s, chars("detail"), chars("field")), (400, 512, 128));

    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let app = r.app.clone();
    tokio::spawn(async move {
        axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap();
    });
    let raw = tokio::task::spawn_blocking(move || {
        use std::io::{Read as _, Write as _};
        let mut c = std::net::TcpStream::connect(addr).unwrap();
        c.write_all(b"GET /api/v1/self HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
            .unwrap();
        let mut s = String::new();
        c.read_to_string(&mut s).unwrap();
        s.to_lowercase()
    })
    .await
    .unwrap();
    assert!(
        raw.contains("\r\ndate: ") && !raw.contains("\r\nlocation: "),
        "{raw}"
    );
}

// REQ: API-907 (AC 7) - a device's name in an answer.
#[test]
fn api_907_device_name_is_cleaned() {
    assert_eq!(
        device_name("Office\u{202e}retnirp\u{2066}"),
        "Officeretnirp"
    );
    assert_eq!(device_name("a\u{200b}b\u{7}c"), "abc");
    assert_eq!(device_name(&"é".repeat(80)), "é".repeat(64));
}

// REQ: CLU-901, API-907 - a member that may have missed a write sends an unknown token elsewhere (503), and
// still names another credential for what it is.
#[tokio::test]
async fn api_907_a_stale_member_never_says_401() {
    let r = rig(Settings::default());
    r.auth.links().set_currency(|| Currency::Stale);
    let admin = api_token(&r.auth, None);
    let v = send(
        &r.app,
        https("GET", "/api/v1/self", Some(&bearer(&token().0))),
    )
    .await;
    assert_eq!(v.0, 503);
    assert!(v.1.contains("identities_stale"));
    let got = send(&r.app, https("GET", "/api/v1/self", Some(&bearer(&admin)))).await;
    assert_eq!(got.0, 403);
}

// REQ: API-907 (AC 9) - each operation has its own count, whatever the answer.
#[tokio::test]
async fn api_907_every_operation_is_counted() {
    let names: Vec<_> = counts().iter().map(|c| c.0).collect();
    assert_eq!(names, ["self", "unlink", "blocked", "report", "link"]);
    let r = rig(Settings::default());
    let mine = bearer(&r.link);
    for (i, (m, path)) in [
        ("GET", "/api/v1/self"),
        ("DELETE", "/api/v1/self"),
        ("GET", "/api/v1/self/blocked"),
        ("PUT", "/api/v1/self/report"),
        ("POST", "/api/v1/auth/link"),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(op(&m.parse().unwrap(), path), Some(i));
    }
    assert_eq!(op(&Method::GET, "/api/v1/self/x"), None);
    // The counters are the process's, and other tests call too: they only grow.
    let before = counts()[2].1;
    for t in [mine, bearer("tt_x")] {
        send(&r.app, https("GET", "/api/v1/self/blocked", Some(&t))).await;
    }
    assert!(counts()[2].1 >= before + 2);
}

// REQ: API-907 (AC 8) - a build without these routes answers 404 there, whatever is sent: that is how a
// client tells an older node from a link that is over.
#[tokio::test]
async fn api_907_older_node_answers_404() {
    let r = rig(Settings::default());
    let older = Router::new()
        .route("/api/v1/stats/summary", any(|| async { "rest" }))
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&r.auth),
            crate::auth::routes::authenticate,
        ))
        .fallback(|uri: axum::http::Uri| async move { crate::not_found(&uri) });
    let mine = bearer(&r.link);
    for path in ["/api/v1/self", "/api/v1/self/x", "/api/v1/auth/link"] {
        for t in [None, Some(mine.as_str())] {
            let (s, b) = send(&older, https("GET", path, t)).await;
            assert_eq!((s, code(&b).as_str()), (404, "not_found"), "{path}");
        }
    }
}

/// `spec/vectors/device-link/round.json`.
fn vector_file() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/vectors/device-link/round.json")
}

// REQ: API-907 (AC 11; design section 0, When a 401 counts) - the published answers of one round of a
// client's 401 schedule. The bodies are this node's own; the client's rule is stated with each.
#[tokio::test]
async fn api_907_round_vectors() {
    use serde_json::json;
    let r = rig(Settings::default());
    let answer = |name: &str, counts: bool, trusted: bool, p: Problem| {
        let (status, retry) = (p.status, p.retry_after);
        json!({
            "name": name,
            "trustedConnection": trusted,
            "status": status,
            "contentType": "application/problem+json",
            "retryAfter": retry,
            "body": serde_json::to_value(&p).unwrap(),
            "counts": counts,
        })
    };
    let trust = |name: &str, pins: &[&str], failed: &str| {
        json!({
            "name": name,
            "apiPins": pins,
            "failure": failed,
            "counts": false,
            "countsAsPinFailure": true,
        })
    };
    let own_401 = send(&r.app, https("GET", "/api/v1/self", None)).await.1;
    assert_eq!(own_401, serde_json::to_string(&unknown()).unwrap());
    let answers = json!([
        answer("counting-401", true, true, unknown()),
        answer("identities-stale", false, true, super::super::store::stale()),
        answer("older-member", false, true, crate::not_found(&"/api/v1/self".parse().unwrap())),
        answer("forbidden", false, true, not_a_link()),
        answer(
            "rate-limited",
            false,
            true,
            Problem::new(Code::RateLimited, "too many calls with this link token").retry_after(30)
        ),
        {
            "name": "captive-portal-401",
            "trustedConnection": true,
            "status": 401,
            "contentType": "text/html",
            "retryAfter": null,
            "body": null,
            "counts": false,
        },
        answer("401-over-an-untrusted-connection", false, false, unknown()),
    ]);
    let round = |name: &str, of: &[&str], counts: bool| json!({ "name": name, "answers": of, "counts": counts });
    let doc = json!({
        "description": "One round of a linked client's 401 schedule: which answers count toward a lost link. An answer counts when it is a 401 with exactly this problem body, over a connection that passed the pin or chain check. A round counts when it has at least one answer over a trusted connection and every one of them counts.",
        "contract": { "link": 1 },
        "answers": answers,
        "rounds": [
            round("every address says 401", &["counting-401", "counting-401"], true),
            round("one member is stale", &["counting-401", "identities-stale"], false),
            round("one member is older", &["counting-401", "older-member"], false),
            round("one address is not trusted", &["counting-401", "401-over-an-untrusted-connection"], true),
            round("no trusted answer", &["401-over-an-untrusted-connection"], false),
            round("no answer", &[], false),
            round("a 401 without the body", &["captive-portal-401"], false),
            round("limited", &["rate-limited"], false),
            round("another credential", &["forbidden"], false),
        ],
        // REQ: API-908 (AC 19) - api_908_unpinned_chain_failure_vector.
        "trust": {
            "description": "What an address that fails the check of its key means. A failure is no answer: it never counts toward a lost link. One that lasts lets the client offer a replacement link, whether it was the pin or the certificate chain that failed.",
            "cases": [
                trust("a pinned key that was changed", &["sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="], "pin"),
                trust("no pins, and the member's key changed while the client was away", &[], "chain"),
            ],
        },
    });
    // The rounds follow from the answers by the rule in the description.
    for r in doc["rounds"].as_array().unwrap() {
        let of = |n: &serde_json::Value| {
            let all = doc["answers"].as_array().unwrap();
            all.iter().find(|a| a["name"] == *n).unwrap().clone()
        };
        let mut heard: Vec<_> = r["answers"].as_array().unwrap().iter().map(of).collect();
        heard.retain(|a| a["trustedConnection"] == true);
        let counts = !heard.is_empty() && heard.iter().all(|a| a["counts"] == true);
        assert_eq!(r["counts"], counts, "{r}");
    }
    let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
    if std::env::var_os("UPDATE_VECTORS").is_some() {
        std::fs::create_dir_all(vector_file().parent().unwrap()).unwrap();
        std::fs::write(vector_file(), &text).unwrap();
    }
    let kept = std::fs::read_to_string(vector_file()).unwrap_or_default();
    assert_eq!(
        kept.replace("\r\n", "\n"),
        text,
        "spec/vectors/device-link/round.json is out of date: run UPDATE_VECTORS=1 cargo test -p wrendns-api api_907_round_vectors"
    );
}

// REQ: API-908 (T42.5 AC 19) - the vectors hold a link without pins whose member's key changed while the client was away:
// a failure of the chain, which counts as a pin failure for the replacement of the link, and as no 401.
#[test]
fn api_908_unpinned_chain_failure_vector() {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/vectors/device-link/round.json"
    );
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
    let cases = v["trust"]["cases"].as_array().unwrap();
    let c = cases.iter().find(|c| c["failure"] == "chain").unwrap();
    assert_eq!(c["apiPins"], serde_json::json!([]));
    assert_eq!(
        (&c["counts"], &c["countsAsPinFailure"]),
        (&false.into(), &true.into())
    );
}
