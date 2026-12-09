// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-912 (T55.2; ADR-1139 points 1 to 6 and 12) - blocks from a companion, end to end on a
//! node: an entry blocks at once and stops when it lapses; a companion sees and changes only its
//! own entries; the scope is needed and the administrator's rule routes refuse the companions'
//! ID space; the 500-entry cap, the refused names and the write rate; the audit; removal of a
//! companion takes its entries; the node that stores a rule judges it again; Explain names the
//! companion; the rule kind replicates as it did.

use std::net::SocketAddr;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use wrendns_api::auth;
use wrendns_api::problem::Code;
use wrendns_api::{Backend, ManagedKind, ManagedWrite};

use crate::api_backend::ApiBackend;
use crate::credential_tests::{Harness, harness_with};

const DAY: u64 = 86_400;

fn node(extra: &str) -> Harness {
    harness_with(
        extra,
        None,
        vec![wrendns_config::Cidr::parse("127.0.0.0/8").unwrap()],
        auth::Settings::default(),
    )
}

fn now() -> u64 {
    crate::pipeline::unix_now()
}

fn companion_token(h: &Harness, id: &str, scopes: &[&str]) -> String {
    let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_owned()).collect();
    h.auth.issue_companion_token(id, &scopes, now()).unwrap()
}

fn bearer(token: &str, method: &str, uri: &str, body: Option<&Value>) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .extension(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            40000,
        ))))
        .body(body.map_or_else(Body::empty, |v| Body::from(v.to_string())))
        .unwrap()
}

async fn send(h: &Harness, r: Request<Body>) -> (StatusCode, Value) {
    let (s, _, t) = h.send(r).await;
    (s, serde_json::from_str(&t).unwrap_or(Value::String(t)))
}

async fn put(h: &Harness, token: &str, entry: &str, body: &Value) -> (StatusCode, Value) {
    send(
        h,
        bearer(
            token,
            "PUT",
            &format!("/api/v1/companions/self/blocks/{entry}"),
            Some(body),
        ),
    )
    .await
}

async fn del(h: &Harness, token: &str, entry: &str) -> (StatusCode, Value) {
    send(
        h,
        bearer(
            token,
            "DELETE",
            &format!("/api/v1/companions/self/blocks/{entry}"),
            None,
        ),
    )
    .await
}

async fn list(h: &Harness, token: &str) -> (StatusCode, Value) {
    send(
        h,
        bearer(token, "GET", "/api/v1/companions/self/blocks", None),
    )
    .await
}

fn block_body(domain: &str) -> Value {
    json!({ "domain": domain, "reason": "seen in a detection" })
}

/// An administrator's interactive session (cookie and CSRF token), for the admin routes.
fn admin_session(h: &Harness) -> (String, String) {
    let user = h
        .auth
        .create_user(
            "alice",
            "correct horse battery",
            auth::Role::Admin,
            false,
            now(),
        )
        .unwrap();
    let s = h
        .auth
        .start_session(&user, std::net::Ipv4Addr::LOCALHOST.into(), now())
        .unwrap();
    (s.cookie, s.csrf)
}

fn session_req(
    s: &(String, String),
    method: &str,
    uri: &str,
    body: Option<&Value>,
) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", format!("wrendns_session={}", s.0))
        .header("x-csrf-token", &s.1)
        .header("content-type", "application/json")
        .extension(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            40000,
        ))))
        .body(body.map_or_else(Body::empty, |v| Body::from(v.to_string())))
        .unwrap()
}

fn wire(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for l in name.split('.') {
        out.push(u8::try_from(l.len()).unwrap());
        out.extend(l.bytes());
    }
    out.push(0);
    out
}

/// What the policy's quick-rule lookup does for `name` at `at` (Unix seconds): `Some(true)` is an
/// allow, `Some(false)` a block, `None` no rule.
fn quick(h: &Harness, name: &str, at: u64) -> Option<bool> {
    let cfg = h.src.config.load();
    let (local, _) = wrendns_policy::LocalData::from_config(&cfg);
    let policy = crate::pipeline::Policy::from_config(&cfg, local);
    let ident = wrendns_policy::Identity {
        client: None,
        source: wrendns_policy::clients::IdSource::Default,
        net: None,
    };
    policy
        .quick
        .decide(
            &wire(name),
            ident,
            "10.0.0.9".parse().unwrap(),
            &[],
            i64::try_from(at).unwrap(),
        )
        .map(|m| m.allow)
}

fn rules_of(h: &Harness, companion: &str) -> usize {
    crate::companion_blocks::entries_of(&h.src.config.load(), companion).len()
}

/// Stores a rule row straight into the state and applies it (a test seam for rows the routes
/// cannot make: a lapsed entry, the 500 of the cap).
async fn seed(h: &Harness, rules: &[wrendns_config::RuleConfig]) {
    for r in rules {
        h.auth
            .state()
            .put_managed(
                crate::managed::RULE,
                r.id.as_str(),
                &serde_json::to_string(r).unwrap(),
                None,
                None,
                now(),
                "test",
            )
            .unwrap();
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    h.src.reload.send(tx).await.unwrap();
    assert!(rx.await.unwrap());
}

fn seeded_rule(
    id: &str,
    by: &str,
    domain: &str,
    expires: &str,
    note: &str,
) -> wrendns_config::RuleConfig {
    serde_json::from_value(json!({
        "id": id, "action": "block", "domain": domain, "expires": expires,
        "note": note, "created_by": by,
    }))
    .unwrap()
}

fn rfc(at: u64) -> String {
    wrendns_api::time::format_us(at * 1_000_000)
}

// REQ: API-912 (T55.2 AC 1, 2) - an entry blocks at once (the policy lookup returns a block for
// the name and its subdomains, for everyone) and stops blocking when it lapses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_912_an_entry_blocks_at_once_and_stops_when_it_lapses() {
    let h = node("");
    let tok = companion_token(&h, "xdr", &["companion:self", "block:write"]);
    assert_eq!(quick(&h, "c2.example.net", now()), None);

    let (s, v) = put(&h, &tok, "det_1", &block_body("C2.Example.net.")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["block"]["domain"], "c2.example.net");
    assert_eq!(v["block"]["companion"], "xdr");
    assert_eq!(v["block"]["reason"], "seen in a detection");
    assert_eq!(v["replaced"], false);
    // Stored as a quick rule of the companion's, with the reason in the note.
    let cfg = h.src.config.load();
    let rule = cfg
        .rule
        .iter()
        .find(|r| r.id.as_str() == "c-xdr-det_1")
        .unwrap();
    assert_eq!(rule.created_by.as_deref(), Some("companion:xdr"));
    assert_eq!(rule.note.as_deref(), Some("seen in a detection"));
    assert_eq!(rule.action, wrendns_config::RuleAction::Block);
    drop(cfg);

    // It blocks the name and its subdomains, now; the default life is 24 hours.
    assert_eq!(quick(&h, "c2.example.net", now()), Some(false));
    assert_eq!(quick(&h, "www.c2.example.net", now()), Some(false));
    assert_eq!(quick(&h, "example.net", now()), None);
    assert_eq!(quick(&h, "c2.example.net", now() + DAY - 120), Some(false));
    assert_eq!(
        quick(&h, "c2.example.net", now() + DAY + 120),
        None,
        "lapsed"
    );

    // Replacing it keeps one entry, with the new life.
    let (s, v) = put(
        &h,
        &tok,
        "det_1",
        &json!({"domain": "c2.example.net", "reason": "again", "expires_in": 120}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["replaced"], true);
    assert_eq!(rules_of(&h, "xdr"), 1);
    assert_eq!(quick(&h, "c2.example.net", now() + 200), None);

    let (s, v) = list(&h, &tok).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["limit"], 500);
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    assert_eq!(v["items"][0]["entry"], "det_1");
    assert_eq!(v["items"][0]["reason"], "again");

    let (s, v) = del(&h, &tok, "det_1").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(quick(&h, "c2.example.net", now()), None);
    assert_eq!(del(&h, &tok, "det_1").await.0, StatusCode::NOT_FOUND);
}

// REQ: API-912 (T55.2 AC 3) - a companion cannot read, change or delete another companion's
// entries or an administrator's rules; a companion's ID never reaches another's space.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::many_single_char_names, clippy::too_many_lines)]
async fn api_912_a_companion_sees_and_changes_only_its_own_entries() {
    let h = node("");
    let a = companion_token(&h, "xdr", &["companion:self", "block:write"]);
    let b = companion_token(&h, "other", &["companion:self", "block:write"]);
    let ab = companion_token(&h, "xdr-b", &["companion:self", "block:write"]);
    assert_eq!(
        put(&h, &a, "e1", &block_body("a.example.net")).await.0,
        StatusCode::OK
    );
    // An administrator's rule, and a lookalike made by an administrator in the companion's space.
    let (s, _, v) = h
        .call(
            "PUT",
            "/api/v1/rules/office",
            Some(&json!({"action": "allow", "domain": "ok.example.org"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // B sees nothing of A's, cannot delete it, and its own entry of the same name is separate.
    let (s, v) = list(&h, &b).await;
    assert_eq!(
        (s, v["items"].as_array().unwrap().len()),
        (StatusCode::OK, 0)
    );
    assert_eq!(del(&h, &b, "e1").await.0, StatusCode::NOT_FOUND);
    assert_eq!(rules_of(&h, "xdr"), 1);
    assert_eq!(
        put(&h, &b, "e1", &block_body("b.example.net")).await.0,
        StatusCode::OK
    );
    assert_eq!(rules_of(&h, "xdr"), 1);
    assert_eq!(rules_of(&h, "other"), 1);
    // A cannot delete an administrator's rule (it names only entries of its own space), and a
    // companion whose ID extends another's (`xdr-b`) has its own space.
    assert_eq!(del(&h, &a, "office").await.0, StatusCode::NOT_FOUND);
    assert!(
        h.src
            .config
            .load()
            .rule
            .iter()
            .any(|r| r.id.as_str() == "office")
    );
    assert_eq!(
        put(&h, &ab, "e1", &block_body("c.example.net")).await.0,
        StatusCode::OK
    );
    assert_eq!(rules_of(&h, "xdr-b"), 1);
    assert_eq!(rules_of(&h, "xdr"), 1);
    // An entry name with `-` (which could reach another space) is refused.
    let (s, v) = put(&h, &a, "b-x", &block_body("d.example.net")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    // No other path: a companion cannot reach the rule routes, the lists or the rule list.
    for (m, u) in [
        ("PUT", "/api/v1/rules/c-xdr-e1"),
        ("DELETE", "/api/v1/rules/c-xdr-e1"),
        ("GET", "/api/v1/rules"),
        ("DELETE", "/api/v1/companions/self/blocks"),
        ("GET", "/api/v1/companions/xdr/blocks"),
        ("DELETE", "/api/v1/companions/xdr/blocks/e1"),
    ] {
        let body = json!({"action": "block", "domain": "x.example.net"});
        let (s, v) = send(&h, bearer(&b, m, u, Some(&body))).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{m} {u}: {v}");
        assert_eq!(v["code"], "companion_token_refused", "{m} {u}");
    }
}

// REQ: API-912 (T55.2 AC 3; ADR-1139 point 4, 5) - without the scope a companion gets 403; the
// administrator's rule routes refuse `c-` IDs for everyone but an administrator.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_912_the_scope_is_needed_and_the_rule_routes_refuse_the_prefix() {
    let h = node("");
    let plain = companion_token(&h, "xdr", &["companion:self", "dns:queries:read"]);
    for (m, u) in [
        ("GET", "/api/v1/companions/self/blocks"),
        ("PUT", "/api/v1/companions/self/blocks/e1"),
        ("DELETE", "/api/v1/companions/self/blocks/e1"),
    ] {
        let (s, v) = send(&h, bearer(&plain, m, u, Some(&block_body("a.example.net")))).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{m}: {v}");
        assert_eq!(v["code"], "companion_token_refused");
    }
    assert_eq!(rules_of(&h, "xdr"), 0);

    // An operator (a `write` token) cannot write or remove a `c-` ID; an administrator can.
    let op = h
        .auth
        .create_user(
            "olive",
            "correct horse battery",
            auth::Role::Operator,
            false,
            now(),
        )
        .unwrap();
    let (id, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    h.auth
        .state()
        .create_token(
            &id,
            op.id,
            "w",
            &auth::crypto::secret_hash(&secret),
            "write",
            None,
            now(),
        )
        .unwrap();
    let op_tok = format!("tt_{id}_{secret}");
    let rule = json!({"action": "block", "domain": "x.example.net"});
    for id in ["c-xdr-e1", "C-xdr-e1", "c-whatever"] {
        let (s, v) = send(
            &h,
            bearer(&op_tok, "PUT", &format!("/api/v1/rules/{id}"), Some(&rule)),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{id}: {v}");
        let (s, _) = send(
            &h,
            bearer(&op_tok, "DELETE", &format!("/api/v1/rules/{id}"), None),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{id}");
    }
    // An operator's other rules are as before.
    let (s, v) = send(
        &h,
        bearer(&op_tok, "PUT", "/api/v1/rules/mine", Some(&rule)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // An administrator may.
    let (s, _, v) = h.call("PUT", "/api/v1/rules/c-xdr-e1", Some(&rule)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, v) = h.call("DELETE", "/api/v1/rules/c-xdr-e1", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

// REQ: API-912 (T55.2 AC 4; ADR-1139 point 2) - at most 500 entries per companion (replacing one
// is not a new one), and the shared limit of quick rules still holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_912_the_cap_of_500_and_the_shared_limit() {
    let h = node("");
    let tok = companion_token(&h, "xdr", &["companion:self", "block:write"]);
    let at = rfc(now() + DAY);
    let mut rules: Vec<_> = (0..500)
        .map(|i| {
            seeded_rule(
                &format!("c-xdr-e{i}"),
                "companion:xdr",
                &format!("h{i}.example.net"),
                &at,
                "seed",
            )
        })
        .collect();
    seed(&h, &rules).await;
    assert_eq!(rules_of(&h, "xdr"), 500);
    let (s, v) = put(&h, &tok, "one_more", &block_body("more.example.net")).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["code"], "block_limit_reached");
    // Replacing one of the 500 is allowed.
    let (s, v) = put(&h, &tok, "e7", &block_body("seven.example.net")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(rules_of(&h, "xdr"), 500);
    // Another companion has its own 500, but the shared 1,000 stops it.
    let other = companion_token(&h, "other", &["companion:self", "block:write"]);
    rules.clear();
    rules.extend((0..499).map(|i| {
        seeded_rule(
            &format!("c-other-e{i}"),
            "companion:other",
            &format!("o{i}.example.net"),
            &at,
            "seed",
        )
    }));
    seed(&h, &rules).await;
    assert_eq!(h.src.config.load().rule.len(), 999);
    assert_eq!(
        put(&h, &other, "e499", &block_body("last.example.net"))
            .await
            .0,
        StatusCode::OK
    );
    let (s, v) = put(&h, &other, "e500", &block_body("over.example.net")).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["code"], "block_limit_reached");
}

// REQ: API-912 (T55.2 AC 4; ADR-1139 point 5) - the node's own names, the cluster's, the root,
// public suffixes and single labels are refused; so is a domain above one of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_912_refused_names_through_the_api() {
    let h = node(
        r#"
[node]
name = "pi-01"
[api]
public_url = "https://pi-01.home.example.net"
[local]
device_domain = "home.example.net"
[[record]]
name = "nas.home.example.net"
type = "A"
value = "192.0.2.10"
"#,
    );
    let tok = companion_token(&h, "xdr", &["companion:self", "block:write"]);
    for bad in [
        "pi-01.home.example.net",
        "home.example.net",
        "example.net",
        "nas.home.example.net",
        ".",
        "com",
        "co.uk",
        "github.io",
        "in-addr.arpa",
        "1.0.0.10.in-addr.arpa",
        "10.0.0.1",
        "*.example.org",
        "localhost",
    ] {
        let (s, v) = put(&h, &tok, "n1", &block_body(bad)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad}: {v}");
        assert_eq!(v["code"], "block_domain_refused", "{bad}");
    }
    assert_eq!(rules_of(&h, "xdr"), 0);
    // Siblings of those names are fine.
    assert_eq!(
        put(&h, &tok, "n1", &block_body("evil.example.org")).await.0,
        StatusCode::OK
    );
    assert_eq!(
        put(&h, &tok, "n2", &block_body("x.pi-02.home.example.net"))
            .await
            .0,
        StatusCode::OK
    );
    // The body: reason and life.
    let bad_bodies = [
        json!({"domain": "a.example.org"}),
        json!({"domain": "a.example.org", "reason": ""}),
        json!({"domain": "a.example.org", "reason": "x".repeat(201)}),
        json!({"domain": "a.example.org", "reason": "r", "expires_in": 59}),
        json!({"domain": "a.example.org", "reason": "r", "expires_in": 2_592_001}),
        json!({"domain": "a.example.org", "reason": "r", "action": "allow"}),
        json!({"domain": "a.example.org", "reason": "r", "groups": ["g"], "devices": ["d"]}),
    ];
    for b in bad_bodies {
        let (s, v) = put(&h, &tok, "n3", &b).await;
        assert!(s.is_client_error(), "{b}: {v}");
    }
    assert_eq!(rules_of(&h, "xdr"), 2);
}

// REQ: API-912 (T55.2 AC 4; ADR-1139 point 5) - at most 60 block writes a minute per companion.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_912_the_write_rate_is_limited() {
    let h = node("");
    let tok = companion_token(&h, "xdr", &["companion:self", "block:write"]);
    for _ in 0..60 {
        assert_eq!(del(&h, &tok, "nothing").await.0, StatusCode::NOT_FOUND);
    }
    let (s, v) = del(&h, &tok, "nothing").await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{v}");
    assert_eq!(v["code"], "rate_limited");
    let (s, _) = put(&h, &tok, "e1", &block_body("a.example.org")).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    // Reads are not writes; another companion has its own count.
    assert_eq!(list(&h, &tok).await.0, StatusCode::OK);
    let other = companion_token(&h, "other", &["companion:self", "block:write"]);
    assert_eq!(del(&h, &other, "nothing").await.0, StatusCode::NOT_FOUND);
}

// REQ: API-912 (T55.2 AC 5) - the audit shows each add, removal and expiry with the companion as
// the actor and the reason filled; the lapsed entry is swept by the node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_912_the_audit_shows_the_companion_and_the_reason() {
    let h = node("");
    let tok = companion_token(&h, "xdr", &["companion:self", "block:write"]);
    assert_eq!(
        put(&h, &tok, "a1", &block_body("a.example.org")).await.0,
        StatusCode::OK
    );
    assert_eq!(
        put(&h, &tok, "a2", &block_body("b.example.org")).await.0,
        StatusCode::OK
    );
    assert_eq!(del(&h, &tok, "a2").await.0, StatusCode::OK);
    // A lapsed entry, swept by the node's expiry pass.
    seed(
        &h,
        &[seeded_rule(
            "c-xdr-old",
            "companion:xdr",
            "old.example.org",
            &rfc(now() - 5),
            "stale detection",
        )],
    )
    .await;
    assert_eq!(
        quick(&h, "old.example.org", now()),
        None,
        "lapsed means not applied, before the sweep"
    );
    let backend = ApiBackend {
        src: std::sync::Arc::clone(&h.src),
    };
    crate::api_backend::sweep_rules_once(&backend, &h.auth).await;
    assert_eq!(
        rules_of(&h, "xdr"),
        1,
        "the sweep removed the lapsed entry only"
    );

    let log = h.auth.state().audit_page(None, 100, None, None).unwrap();
    let find = |action: &str, target: &str| {
        log.iter()
            .find(|e| e.action == action && e.target == target)
            .unwrap_or_else(|| panic!("no {action} for {target}: {log:?}"))
    };
    let add = find("companion.block.add", "c-xdr-a1");
    assert_eq!(add.actor, "companion:xdr");
    assert_eq!(add.actor_kind, "companion");
    assert_eq!(add.reason.as_deref(), Some("seen in a detection"));
    assert!(
        add.detail.contains("seen in a detection") && add.detail.contains("a.example.org"),
        "{}",
        add.detail
    );
    let rm = find("companion.block.remove", "c-xdr-a2");
    assert_eq!(rm.actor, "companion:xdr");
    assert!(rm.detail.contains("b.example.org"), "{}", rm.detail);
    let lapse = find("companion.block.expire", "c-xdr-old");
    assert_eq!(lapse.actor, "companion:xdr");
    assert_eq!(lapse.reason.as_deref(), Some("stale detection"));
    assert!(lapse.detail.contains("stale detection"), "{}", lapse.detail);
    assert!(
        !log.iter()
            .any(|e| e.action == "rule.expire" && e.target == "c-xdr-old")
    );
}

// REQ: API-912 (T55.2) - an administrator sees a companion's entries and removes one or all; the
// administrator is the actor of the audit entries.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_912_an_administrator_lists_and_removes_one_or_all() {
    let h = node("");
    let tok = companion_token(&h, "xdr", &["companion:self", "block:write"]);
    let other = companion_token(&h, "other", &["companion:self", "block:write"]);
    for e in ["a1", "a2", "a3"] {
        assert_eq!(
            put(&h, &tok, e, &block_body(&format!("{e}.example.org")))
                .await
                .0,
            StatusCode::OK
        );
    }
    assert_eq!(
        put(&h, &other, "a1", &block_body("o.example.org")).await.0,
        StatusCode::OK
    );
    let sess = admin_session(&h);
    // A token, even an administrator's, is not an interactive session.
    let (s, _) = send(
        &h,
        bearer(&h.bearer, "GET", "/api/v1/companions/xdr/blocks", None),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v) = send(
        &h,
        session_req(&sess, "GET", "/api/v1/companions/xdr/blocks", None),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"].as_array().unwrap().len(), 3);
    let (s, v) = send(
        &h,
        session_req(&sess, "DELETE", "/api/v1/companions/xdr/blocks/a1", None),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(rules_of(&h, "xdr"), 2);
    let (s, v) = send(
        &h,
        session_req(&sess, "DELETE", "/api/v1/companions/xdr/blocks", None),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["removed"], 2);
    assert_eq!(rules_of(&h, "xdr"), 0);
    assert_eq!(rules_of(&h, "other"), 1, "another companion's entries stay");
    let (_, v) = send(
        &h,
        session_req(&sess, "DELETE", "/api/v1/companions/xdr/blocks", None),
    )
    .await;
    assert_eq!(v["removed"], 0);
    assert_eq!(quick(&h, "a2.example.org", now()), None);
    let log = h.auth.state().audit_page(None, 100, None, None).unwrap();
    let removed: Vec<_> = log
        .iter()
        .filter(|e| e.action == "companion.block.remove")
        .collect();
    assert_eq!(removed.len(), 3);
    assert!(removed.iter().all(|e| e.actor == "alice"), "{removed:?}");
}

// REQ: API-912 (T55.2) - removing a companion removes its block entries with it, and no one
// else's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_912_removing_a_companion_removes_its_entries() {
    let h = node("");
    let comp: wrendns_config::CompanionConfig = serde_json::from_value(json!({
        "id": "xdr", "upstream": "https://xdr.home.example.net", "record": "own",
        "tls_pin": ["webpki"], "label": "XDR", "icon": "cmdb", "section": "Companions",
        "pages": [{"id": "home", "label": "Overview", "path": "/"}],
        "min_role": "viewer", "claims": ["name"],
        "scopes": ["companion:self", "block:write"], "enabled": true
    }))
    .unwrap();
    h.auth
        .state()
        .put_managed(
            crate::managed::COMPANION,
            "xdr",
            &serde_json::to_string(&comp).unwrap(),
            None,
            None,
            now(),
            "test",
        )
        .unwrap();
    let tok = companion_token(&h, "xdr", &["companion:self", "block:write"]);
    let other = companion_token(&h, "other", &["companion:self", "block:write"]);
    let (tx, rx) = tokio::sync::oneshot::channel();
    h.src.reload.send(tx).await.unwrap();
    assert!(rx.await.unwrap());
    assert_eq!(
        put(&h, &tok, "a1", &block_body("a.example.org")).await.0,
        StatusCode::OK
    );
    assert_eq!(
        put(&h, &other, "a1", &block_body("o.example.org")).await.0,
        StatusCode::OK
    );
    let backend = ApiBackend {
        src: std::sync::Arc::clone(&h.src),
    };
    backend
        .companion_delete("xdr".into(), false, "alice".into())
        .await
        .unwrap();
    assert_eq!(rules_of(&h, "xdr"), 0);
    assert_eq!(rules_of(&h, "other"), 1);
    assert_eq!(quick(&h, "a.example.org", now()), None);
    let log = h.auth.state().audit_page(None, 100, None, None).unwrap();
    assert!(
        log.iter()
            .any(|e| e.action == "companion.block.remove" && e.target == "c-xdr-a1")
    );
}

fn rule_write(name: &str, by: &str, role: auth::Role, body: Option<Value>) -> ManagedWrite {
    ManagedWrite {
        kind: ManagedKind::Rule,
        name: name.into(),
        body,
        dry_run: false,
        expect: None,
        by: by.into(),
        simulate: None,
        role: Some(role),
        role_name: None,
        agent: None,
        origin: None,
        node_view: None,
    }
}

// REQ: API-912 (T55.2; ADR-1139 point 4) - the node that stores a rule judges it again, whatever
// the entry node says (a write a replica forwards arrives with `companion:<id> via <node>`): a
// companion writes only its own space, with a block that expires; others never write there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn api_912_the_storing_node_judges_the_write_again() {
    let h = node("");
    let backend = ApiBackend {
        src: std::sync::Arc::clone(&h.src),
    };
    let ok = json!({"action": "block", "domain": "a.example.org", "expires": rfc(now() + 3600), "note": "why"});
    let forwarded = "companion:xdr via pi-b";
    // Its own space, a good body: stored, with the companion (not the node) as the author.
    backend
        .write_managed(rule_write(
            "c-xdr-e1",
            forwarded,
            auth::Role::Operator,
            Some(ok.clone()),
        ))
        .await
        .unwrap();
    let cfg = h.src.config.load();
    let r = cfg
        .rule
        .iter()
        .find(|r| r.id.as_str() == "c-xdr-e1")
        .unwrap();
    assert_eq!(r.created_by.as_deref(), Some("companion:xdr"));
    drop(cfg);
    let refuse = |name: &str, by: &str, role: auth::Role, body: Option<Value>| {
        let w = rule_write(name, by, role, body);
        let b = &backend;
        async move { b.write_managed(w).await.unwrap_err().code }
    };
    // Outside its space, in another's, and unprefixed: refused.
    assert_eq!(
        refuse(
            "c-other-e1",
            forwarded,
            auth::Role::Operator,
            Some(ok.clone())
        )
        .await,
        Code::Forbidden
    );
    assert_eq!(
        refuse("plain", forwarded, auth::Role::Operator, Some(ok.clone())).await,
        Code::Forbidden
    );
    assert_eq!(
        refuse("c-xdr-*", forwarded, auth::Role::Operator, None).await,
        Code::Forbidden
    );
    // Allow, no expiry, a long expiry, no reason, a protected or too-wide name: refused.
    let mut bad = ok.clone();
    bad["action"] = json!("allow");
    assert!(
        refuse("c-xdr-e2", forwarded, auth::Role::Operator, Some(bad))
            .await
            .status_is_client()
    );
    let mut bad = ok.clone();
    bad.as_object_mut().unwrap().remove("expires");
    assert!(
        refuse("c-xdr-e2", forwarded, auth::Role::Operator, Some(bad))
            .await
            .status_is_client()
    );
    let mut bad = ok.clone();
    bad["expires"] = json!(rfc(now() + 40 * DAY));
    assert!(
        refuse("c-xdr-e2", forwarded, auth::Role::Operator, Some(bad))
            .await
            .status_is_client()
    );
    let mut bad = ok.clone();
    bad["note"] = json!("");
    assert!(
        refuse("c-xdr-e2", forwarded, auth::Role::Operator, Some(bad))
            .await
            .status_is_client()
    );
    let mut bad = ok.clone();
    bad["domain"] = json!("co.uk");
    assert_eq!(
        refuse("c-xdr-e2", forwarded, auth::Role::Operator, Some(bad)).await,
        Code::BlockDomainRefused
    );
    // A person who is not an administrator, an agent and an unknown role never write the space.
    for (by, role) in [
        ("olive", auth::Role::Operator),
        ("olive", auth::Role::Viewer),
    ] {
        assert_eq!(
            refuse("c-xdr-e3", by, role, Some(ok.clone())).await,
            Code::Forbidden
        );
        assert_eq!(refuse("c-xdr-e1", by, role, None).await, Code::Forbidden);
    }
    let mut agent = rule_write(
        "c-xdr-e3",
        "agent:t (owner: root)",
        auth::Role::Admin,
        Some(ok.clone()),
    );
    agent.agent = Some("t".into());
    assert_eq!(
        backend.write_managed(agent).await.unwrap_err().code,
        Code::Forbidden
    );
    let mut norole = rule_write("c-xdr-e3", "root", auth::Role::Admin, Some(ok.clone()));
    norole.role = None;
    assert_eq!(
        backend.write_managed(norole).await.unwrap_err().code,
        Code::Forbidden
    );
    // The companion cannot overwrite a rule an administrator made in its space.
    backend
        .write_managed(rule_write(
            "c-xdr-adm",
            "root",
            auth::Role::Admin,
            Some(ok.clone()),
        ))
        .await
        .unwrap();
    assert_eq!(
        refuse(
            "c-xdr-adm",
            forwarded,
            auth::Role::Operator,
            Some(ok.clone())
        )
        .await,
        Code::BlockEntryTaken
    );
    assert_eq!(
        refuse("c-xdr-adm", forwarded, auth::Role::Operator, None).await,
        Code::NotFound
    );
    assert!(
        h.src
            .config
            .load()
            .rule
            .iter()
            .any(|r| r.id.as_str() == "c-xdr-adm")
    );
}

trait StatusIsClient {
    fn status_is_client(&self) -> bool;
}
impl StatusIsClient for wrendns_api::problem::Code {
    fn status_is_client(&self) -> bool {
        matches!(
            self,
            Code::InvalidParameter | Code::BlockDomainRefused | Code::Forbidden
        )
    }
}

// REQ: API-912 (T55.2 AC 1) - the entries are rows of the shared `rule` kind, which travels to
// every node in the signed configuration and in the node-managed blob exactly as other rules do:
// nothing new is replicated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_912_the_entries_replicate_as_rules_do() {
    assert!(crate::node_managed::SHARED_KINDS.contains(&crate::managed::RULE));
    let h = node("");
    let tok = companion_token(&h, "xdr", &["companion:self", "block:write"]);
    assert_eq!(
        put(&h, &tok, "e1", &block_body("a.example.org")).await.0,
        StatusCode::OK
    );
    let rows = h.auth.state().managed(crate::managed::RULE).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "c-xdr-e1");
    let stored: Value = serde_json::from_str(&rows[0].body).unwrap();
    assert_eq!(stored["created_by"], "companion:xdr");
    assert_eq!(stored["action"], "block");
    // What a replica merges from the primary's rows is the same rule.
    let merged = crate::managed::merge(
        &h.src.file_config.load(),
        &crate::managed::entries(h.auth.state()),
    )
    .unwrap();
    assert!(merged.rule.iter().any(|r| r.id.as_str() == "c-xdr-e1"));
    let blob = crate::node_managed::encode(&[(
        rows[0].kind.clone(),
        rows[0].name.clone(),
        rows[0].body.clone(),
    )]);
    assert!(String::from_utf8_lossy(&blob).contains("c-xdr-e1"));
}
