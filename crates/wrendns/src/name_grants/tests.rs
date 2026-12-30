// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917, CLU-003, CLU-010 (ADR-1237; design `docs/design/companion-own-names.md`) - name grants through
//! the API, as a companion and an administrator use them, on one node and on two.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde_json::{Value, json};
use wrendns_api::auth::routes::TlsConnection;
use wrendns_api::name_grants::proof::{self, CodeParts, SignedHeader};
use wrendns_api::problem::Code;
use wrendns_cluster::gate::own_features;

use super::store::{self, Row, Stopped};
use super::{cluster, upkeep};
use crate::credential_tests::{Harness, harness_in};
use crate::devices::{Lease, Leases};
use crate::identity_forward_tests::{
    PASSWORD, Session, Two, as_session, as_token, sign_in, signed_in_at,
};
use crate::secrets_api_tests::{GATE, pair, pair_both_features};

const HERE: &str = "10.20.0.80";
const THERE: &str = "10.20.0.81";
const MAC: &str = "02:00:5e:10:00:01";
const OTHER_MAC: &str = "02:00:5e:10:00:02";
const HOST: &str = "films.home.example.net";
const SETTINGS: &str = r#"
[local]
device_domain = "home.example.net"
[api.tls]
self_signed = true
[access]
allowed_networks = ["127.0.0.0/8", "10.20.0.0/16"]
"#;

/// Makes the node's certificate, and lets the home's network in.
fn ready(h: &Harness) {
    let cfg = h.src.config.load_full();
    crate::api_tls::setup(&cfg, cfg.api.tls.as_ref().unwrap()).unwrap();
    crate::server::follow_allowed(&h.src, &cfg);
}

async fn node(extra: &str) -> (Harness, Session) {
    let h = harness_in(&format!("{SETTINGS}{extra}"), None);
    ready(&h);
    cluster::refresh_members(&h.src, 1).await;
    let root = sign_in(&h, "root");
    (h, root)
}

fn ms() -> u64 {
    crate::pipeline::unix_now() * 1000
}

/// A companion, as the contract describes it.
struct App {
    id: &'static str,
    key: Ed25519KeyPair,
    /// Where its calls come from.
    address: IpAddr,
    /// Where it is reached, when that is another address (ADR-1243).
    reached: Option<IpAddr>,
    mac: Option<&'static str>,
    counter: u64,
    instance: String,
    issuer: String,
    /// What it asks to read.
    reads: Value,
}

impl App {
    fn new(seed: u8) -> Self {
        Self {
            id: "films-app",
            key: Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap(),
            address: HERE.parse().unwrap(),
            reached: None,
            mac: Some(MAC),
            counter: ms(),
            instance: format!("instance-{seed:03}-0001"),
            issuer: String::new(),
            reads: json!([]),
        }
    }

    /// What it states.
    fn stated(&self) -> IpAddr {
        self.reached.unwrap_or(self.address)
    }

    fn public(&self) -> String {
        proof::text(self.key.public_key().as_ref())
    }

    fn at(&self, req: axum::http::request::Builder, body: String) -> Request<Body> {
        req.header("content-type", "application/json")
            .extension(axum::extract::ConnectInfo(SocketAddr::new(
                self.address,
                40000,
            )))
            .extension(TlsConnection)
            .body(Body::from(body))
            .unwrap()
    }

    fn signed(&mut self, method: &str, path: &str, body: &str) -> Request<Body> {
        self.counter += 1;
        let mut h = SignedHeader {
            id: self.id.to_owned(),
            address: self.stated(),
            mac: self.mac.map(str::to_owned),
            counter: self.counter,
            instance: self.instance.clone(),
            signature: String::new(),
        };
        h.signature = proof::text(
            self.key
                .sign(&h.message(method, path, body.as_bytes(), &self.issuer))
                .as_ref(),
        );
        let mac = self.mac.map_or(String::new(), |m| format!("mac={m};"));
        let line = format!(
            "id={};address={};{mac}counter={};instance={};sig={}",
            h.id, h.address, h.counter, h.instance, h.signature
        );
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("x-wrendns-name-grant", line);
        self.at(req, body.to_owned())
    }

    async fn call(
        &mut self,
        h: &Harness,
        method: &str,
        path: &str,
        body: &Value,
    ) -> (StatusCode, Value) {
        let body = if body.is_null() {
            String::new()
        } else {
            body.to_string()
        };
        let req = self.signed(method, path, &body);
        send(h, req).await
    }

    fn asking(&self, nonce: &[u8; 32]) -> Value {
        let mut ask = json!({
            "publicKey": self.public(), "id": self.id, "label": "films",
            "displayName": "Films", "address": self.stated(), "mac": self.mac,
            "commit": proof::text(&proof::commit(nonce)), "reads": self.reads,
        });
        if self.reached.is_some() {
            ask["separateAddress"] = json!(true);
        }
        ask
    }

    async fn ask(&self, h: &Harness, nonce: &[u8; 32]) -> (StatusCode, Value) {
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/name-grants/requests");
        send(h, self.at(req, self.asking(nonce).to_string())).await
    }

    /// Asks and reveals; the request's ID, and the code that the companion shows.
    async fn code(&mut self, h: &Harness) -> (String, String) {
        let nonce = [9; 32];
        let (s, v) = self.ask(h, &nonce).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let id = v["requestId"].as_str().unwrap().to_owned();
        v["issuer"].as_str().unwrap().clone_into(&mut self.issuer);
        let nonce_n = proof::octets::<32>(v["nonceN"].as_str().unwrap()).unwrap();
        let req = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/name-grants/requests/{id}/reveal"));
        let body = json!({ "nonceC": proof::text(&nonce) }).to_string();
        let (s, v) = send(h, self.at(req, body)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let code = proof::code(&CodeParts {
            issuer: &self.issuer,
            // What the companion saw: the certificate of the node that it called.
            node_spki: &cluster::own_spki(&h.src.config.load()).unwrap(),
            public_key: self.key.public_key().as_ref().try_into().unwrap(),
            id: self.id,
            label: "films",
            address: self.stated(),
            nonce_c: &nonce,
            nonce_n: &nonce_n,
        });
        (id, format!("{}-{}", &code[..4], &code[4..]))
    }

    fn records(&self) -> Value {
        json!({ "addresses": [self.stated()], "tcp": { "ports": [443], "txt": ["path=/"] } })
    }

    async fn put(&mut self, h: &Harness) -> (StatusCode, Value) {
        let path = format!("/api/v1/name-grants/{}/records", self.id);
        let body = self.records();
        self.call(h, "PUT", &path, &body).await
    }

    /// Goes through the approval on `h`, a node that decides.
    async fn approved(&mut self, h: &Harness, root: &Session) {
        let v = ok(h, root, "POST", "/api/v1/name-grants/window", json!({})).await;
        assert_eq!(v["open"], true);
        let (_, code) = self.code(h).await;
        let mut body = json!({ "code": code, "label": "films", "replace": true, "sameApp": true });
        if self.reached.is_some() {
            body["separateAddress"] = json!(true);
        }
        ok(h, root, "POST", "/api/v1/name-grants/approve", body).await;
    }
}

async fn send(h: &Harness, req: Request<Body>) -> (StatusCode, Value) {
    let (s, _, t) = h.send(req).await;
    (s, serde_json::from_str(&t).unwrap_or(Value::String(t)))
}

async fn ok(h: &Harness, s: &Session, method: &str, uri: &str, body: Value) -> Value {
    let (st, v) = as_session(h, s, method, uri, body).await;
    assert!(st.is_success(), "{method} {uri}: {st} {v}");
    v
}

fn row(h: &Harness, id: &str) -> Option<Row> {
    store::rows(h.auth.state())
        .unwrap()
        .into_iter()
        .find(|(g, _)| g == id)
        .map(|(_, r)| r)
}

/// Whether the node answers `name` with `address` from the configuration in force.
fn answers(h: &Harness, name: &str, address: &str) -> bool {
    let cfg = h.src.config.load();
    let (data, _) = wrendns_policy::LocalData::from_config(&cfg);
    let name = wrendns_proto::NameBuf::from_presentation(name).unwrap();
    let qtype = if address.contains(':') {
        wrendns_proto::rtype::AAAA
    } else {
        wrendns_proto::rtype::A
    };
    data.holds(&name, qtype).1
        && cfg
            .name_grant
            .iter()
            .any(|g| g.addresses().any(|a| a.to_string() == address))
}

fn lease(ip: &str, mac: &str, name: &str) -> Leases {
    let ip = ip.parse().unwrap();
    let l = Lease {
        mac: mac.into(),
        ip,
        hostname: Some(name.into()),
        expires: 0,
        router: None,
        offline: false,
        ipv6: Vec::new(),
    };
    Leases::from([(ip, l)])
}

/// REQ: API-917, DNS-010 (section 2) - from the closed window to the answered names, with nothing secret sent.
#[tokio::test]
async fn api_917_a_companion_gets_its_names_by_a_code() {
    let (h, root) = node("").await;
    let mut app = App::new(1);
    let (s, v) = app.ask(&h, &[9; 32]).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "closed: {v}");

    ok(&h, &root, "POST", "/api/v1/name-grants/window", json!({})).await;
    let (request, code) = app.code(&h).await;
    let list = ok(&h, &root, "GET", "/api/v1/name-grants", Value::Null).await;
    assert_eq!(list["window"]["ready"], 1, "{list}");
    assert_eq!(list["passwordNeeded"], false);
    assert!(!list.to_string().contains(&code), "a code is never told");
    let result = format!("/api/v1/name-grants/requests/{request}");
    let (_, v) = app.call(&h, "GET", &result, &Value::Null).await;
    assert_eq!(v["state"], "waiting", "{v}");

    let v = ok(
        &h,
        &root,
        "POST",
        "/api/v1/name-grants/match",
        json!({ "code": code.to_lowercase() }),
    )
    .await;
    assert_eq!(v["address"], HERE);
    assert_eq!(v["mac"], MAC);
    assert_eq!(v["displayName"], "Films");
    assert_eq!(
        v["names"],
        json!([
            HOST,
            "_films-app._tcp.home.example.net",
            "_films-app._udp.home.example.net"
        ])
    );
    assert!(v.get("obstacles").is_none(), "{v}");
    assert!(row(&h, "films-app").is_none(), "a look changes nothing");

    let v = ok(
        &h,
        &root,
        "POST",
        "/api/v1/name-grants/approve",
        json!({ "code": code, "label": "films" }),
    )
    .await;
    assert_eq!(v["state"], "unused");
    let (_, v) = app.call(&h, "GET", &result, &Value::Null).await;
    assert_eq!(v["state"], "approved", "{v}");
    assert_eq!(v["names"][0], HOST);
    assert!(
        v["members"][0]["pins"][0]
            .as_str()
            .unwrap()
            .starts_with("spki_sha256:")
    );
    // The code is spent.
    let (s, _) = as_session(
        &h,
        &root,
        "POST",
        "/api/v1/name-grants/approve",
        json!({ "code": code, "label": "films" }),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let (s, v) = app.put(&h).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["state"], "active");
    assert!(answers(&h, HOST, HERE));
    // The same again is a sign of life: nothing is written, and once a minute is enough.
    let version = h.auth.state().config_version().unwrap();
    let (s, v) = app.put(&h).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = app.put(&h).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{v}");
    assert_eq!(h.auth.state().config_version().unwrap(), version);

    // Signed off: the names stay reserved, and it can come back.
    let path = "/api/v1/name-grants/films-app/records";
    let (s, v) = app.call(&h, "DELETE", path, &Value::Null).await;
    assert_eq!(
        (s, v["state"].as_str()),
        (StatusCode::OK, Some("signed_off"))
    );
    assert!(!answers(&h, HOST, HERE));
    assert!(wrendns_config::name_grant::holder(&h.src.config.load(), HOST).is_some());
    assert_eq!(app.put(&h).await.0, StatusCode::OK);
    assert!(answers(&h, HOST, HERE));

    let log = h.audit_text();
    for a in [
        "name_grant.window_open",
        "name_grant.request",
        "name_grant.approve",
        "name_grant.records",
        "name_grant.sign_off",
    ] {
        assert!(log.contains(a), "{a}: {log}");
    }
    assert!(!log.contains(&code) && !log.contains(&code.replace('-', "")));
}

/// REQ: API-917 (threats 1 and 5) - a call counts once, and one that was changed on its way counts never, and
/// doesn't cost the companion its grant.
#[tokio::test]
async fn api_917_a_call_can_be_neither_repeated_nor_changed() {
    let (h, root) = node("").await;
    let mut app = App::new(1);
    app.approved(&h, &root).await;
    let path = "/api/v1/name-grants/films-app/records";
    let body = app.records().to_string();
    let req = app.signed("PUT", path, &body);
    let line = req.headers()["x-wrendns-name-grant"].clone();
    let again = |method: &str, path: &str, body: &str| {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("x-wrendns-name-grant", line.clone());
        app.at(req, body.to_owned())
    };
    let changed = body.replace("443", "444");
    let (s, v) = send(&h, again("PUT", path, &changed)).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("unauthorized"))
    );
    let (s, v) = send(&h, again("DELETE", path, &body)).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("unauthorized"))
    );
    let (s, v) = send(&h, again("DELETE", "/api/v1/name-grants/films-app", "")).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("unauthorized"))
    );

    assert_eq!(send(&h, req).await.0, StatusCode::OK);
    let (s, v) = send(&h, again("PUT", path, &body)).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("name_counter_old"))
    );
    // The higher of the last counter and the node's time: the companion goes on from it.
    let from: u64 = v["reason"].as_str().unwrap().parse().unwrap();
    assert!(from >= app.counter && from < ms() + 60_000, "{v}");
    // A restart of the node forgets nothing of it.
    h.src.name_grants.reset();
    let (s, v) = send(&h, again("PUT", path, &body)).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("name_counter_old"))
    );
    // A clock that is wrong can't use the counter up.
    app.counter = ms() + 2 * 86_400_000;
    let (s, v) = app.put(&h).await;
    assert_eq!(
        (s, v["field"].as_str()),
        (StatusCode::BAD_REQUEST, Some("counter")),
        "{v}"
    );
    app.counter = ms() + 60_000;
    let (s, v) = app.put(&h).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // Another's key.
    let mut thief = App::new(2);
    thief.issuer.clone_from(&app.issuer);
    thief.counter = app.counter + 1000;
    let (s, v) = thief.put(&h).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("unauthorized"))
    );
}

/// REQ: API-917 (decision 3, threat 3) - the address is that of the call, seen by the node itself.
#[tokio::test]
async fn api_917_only_the_address_of_the_call_is_taken() {
    let (h, root) = node("").await;
    let mut app = App::new(1);
    app.approved(&h, &root).await;
    let path = "/api/v1/name-grants/films-app/records";
    let body = app.records().to_string();
    let refused = |v: &Value, why: &str| {
        assert_eq!(v["code"], "address_refused", "{v}");
        assert_eq!(v["reason"], why, "{v}");
    };

    // It states one address and calls from another.
    let mut req = app.signed("PUT", path, &body);
    let elsewhere = SocketAddr::new(THERE.parse().unwrap(), 40000);
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(elsewhere));
    let (s, v) = send(&h, req).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    refused(&v, "not_the_source");
    // Its set has another address than its own.
    let other = json!({ "addresses": [THERE] });
    let (_, v) = app.call(&h, "PUT", path, &other).await;
    refused(&v, "not_the_source");
    // Its own and one that no call came from: only its own is answered.
    let both = json!({ "addresses": [THERE, HERE] });
    let (s, v) = app.call(&h, "PUT", path, &both).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["unconfirmed"], json!([THERE]));
    assert!(answers(&h, HOST, HERE) && !answers(&h, HOST, THERE));

    // Through a proxy: what it says of the client doesn't count.
    let mut req = app.signed("PUT", path, &body);
    req.headers_mut()
        .insert("x-forwarded-for", HERE.parse().unwrap());
    refused(&send(&h, req).await.1, "proxied");
    h.auth
        .set_trusted_proxies(vec![(HERE.parse().unwrap(), 32)]);
    let req = app.signed("PUT", path, &body);
    refused(&send(&h, req).await.1, "proxied");
    let (_, v) = app.ask(&h, &[9; 32]).await;
    refused(&v, "proxied");
    h.auth.set_trusted_proxies(Vec::new());

    // Not over the node's own HTTPS.
    let mut req = app.signed("PUT", path, &body);
    req.extensions_mut().remove::<TlsConnection>();
    let (s, v) = send(&h, req).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("insecure_transport"))
    );
}

/// REQ: API-917 (section 3) - names and addresses of others, at the approval.
#[tokio::test]
async fn api_917_an_approval_shows_what_is_taken() {
    let (h, root) = node(
        r#"
[[record]]
name = "taken.home.example.net"
type = "A"
value = "10.20.0.9"
[[client]]
name = "Kitchen"
match = ["10.20.0.44"]
[[router]]
name = "gw"
type = "opnsense"
url = "https://10.20.0.1"
api_key_file = "/nonexistent/k"
api_secret_file = "/nonexistent/s"
"#,
    )
    .await;
    h.src
        .pipeline
        .router_leases
        .store(Arc::new(lease("10.20.0.50", OTHER_MAC, "Laptop")));
    ok(&h, &root, "POST", "/api/v1/name-grants/window", json!({})).await;
    let mut app = App::new(1);
    let (_, code) = app.code(&h).await;
    for (label, kind) in [
        ("taken", "name_taken"),
        ("kitchen", "name_taken"),
        ("laptop", "name_taken"),
        ("wpad", "label"),
        ("ns2", "label"),
        ("a.b", "label"),
    ] {
        let m = json!({ "code": code, "label": label });
        let v = ok(&h, &root, "POST", "/api/v1/name-grants/match", m.clone()).await;
        assert_eq!(v["obstacles"][0]["kind"], kind, "{label}: {v}");
        let (s, _) = as_session(&h, &root, "POST", "/api/v1/name-grants/approve", m).await;
        assert!(s.is_client_error(), "{label}: {s}");
    }
    assert!(row(&h, "films-app").is_none());

    // Addresses that no companion has, refused before a request is taken.
    h.src
        .pipeline
        .router_leases
        .store(Arc::new(lease(THERE, OTHER_MAC, "x")));
    for (address, why) in [("10.20.0.1", "router"), (THERE, "another_device")] {
        app.address = address.parse().unwrap();
        let (s, v) = app.ask(&h, &[9; 32]).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
        assert_eq!(v["reason"], why, "{v}");
    }
}

/// REQ: API-917 (section 3) - a record made in WrenDNS is taken over with just the same content, and never else.
#[tokio::test]
#[allow(clippy::many_single_char_names)] // a status and a body for each step
async fn api_917_an_existing_record_is_taken_over_only_when_it_matches() {
    let (h, root) = node("").await;
    let put = |name: &str, records: Value| {
        let uri = format!("/api/v1/records/{name}");
        let h = &h;
        async move {
            h.call("PUT", &uri, Some(&json!({ "records": records })))
                .await
        }
    };
    let srv = "_films-app._tcp.home.example.net";
    put(HOST, json!([{ "type": "A", "value": HERE }])).await;
    let (s, _, v) = put(
        srv,
        json!([{ "type": "SRV", "value": format!("0 5 8443 {HOST}") }]),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    ok(&h, &root, "POST", "/api/v1/name-grants/window", json!({})).await;
    let mut app = App::new(1);
    let (_, code) = app.code(&h).await;
    let m = json!({ "code": code });
    let v = ok(&h, &root, "POST", "/api/v1/name-grants/match", m).await;
    assert_eq!(v["existingRecords"], json!([HOST, srv]), "{v}");
    let a = json!({ "code": code, "label": "films" });
    ok(&h, &root, "POST", "/api/v1/name-grants/approve", a).await;
    let (s, v) = app.put(&h).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("name_taken"))
    );
    let path = "/api/v1/name-grants/films-app/records";
    let same = json!({ "addresses": [HERE], "tcp": { "ports": [8443] } });
    let (s, v) = app.call(&h, "PUT", path, &same).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(h.src.config.load().record.is_empty(), "taken over");
    assert!(answers(&h, HOST, HERE));

    // From here the names are the companion's.
    for name in [HOST, srv, "_films-app._udp.home.example.net"] {
        let (s, _, v) = put(name, json!([{ "type": "TXT", "value": "x" }])).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::CONFLICT, Some("managed_by_companion"))
        );
    }
    let uri = "/api/v1/name-grants/films-app";
    ok(&h, &root, "DELETE", uri, Value::Null).await;
    assert!(!answers(&h, HOST, HERE));
    let (s, _, _) = put(HOST, json!([{ "type": "A", "value": HERE }])).await;
    assert_eq!(s, StatusCode::OK, "free again");
    let (s, v) = app.put(&h).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("name_grant_removed"))
    );
}

/// REQ: API-917, API-004, AGT-001 (section 2: "never by a token, an agent or MCP") - a stolen token opens nothing.
#[tokio::test]
async fn api_917_a_token_never_approves() {
    let (h, root) = node("").await;
    for (method, uri) in [
        ("GET", "/api/v1/name-grants"),
        ("POST", "/api/v1/name-grants/window"),
        ("POST", "/api/v1/name-grants/match"),
        ("POST", "/api/v1/name-grants/approve"),
        ("POST", "/api/v1/name-grants/confirm"),
        ("PATCH", "/api/v1/name-grants/films-app"),
        ("DELETE", "/api/v1/name-grants/films-app"),
    ] {
        let body = json!({ "code": "K7QD-9MXA", "label": "films", "ids": [] });
        let (s, v) = as_token(&h, &h.bearer, method, uri, body.clone()).await;
        assert!(
            s == StatusCode::FORBIDDEN || s == StatusCode::UNPROCESSABLE_ENTITY,
            "{method} {uri}: {s} {v}"
        );
        // Nobody at all.
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .extension(axum::extract::ConnectInfo(SocketAddr::from((
                [127, 0, 0, 1],
                40000,
            ))))
            .body(Body::from(body.to_string()))
            .unwrap();
        let (s, _) = send(&h, req).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{method} {uri}");
    }
    let (_, v) = as_token(
        &h,
        &h.bearer,
        "POST",
        "/api/v1/name-grants/window",
        json!({}),
    )
    .await;
    assert_eq!(v["code"], "forbidden", "{v}");
    let list = ok(&h, &root, "GET", "/api/v1/name-grants", Value::Null).await;
    assert_eq!(list["window"]["open"], false);
    assert!(wrendns_api::auth::agent::never_for_agents(
        &axum::http::Method::GET,
        "/api/v1/name-grants"
    ));
}

/// REQ: API-917 (section 6) - a new key replaces the old one with its first call, and the old one is told.
#[tokio::test]
async fn api_917_a_key_is_changed_by_both_keys() {
    let (h, root) = node("").await;
    let mut app = App::new(1);
    app.approved(&h, &root).await;
    app.put(&h).await;
    let uri = "/api/v1/name-grants/films-app";
    let v = ok(&h, &root, "PATCH", uri, json!({ "newKey": true })).await;
    assert_eq!(v["newKeyWanted"], true);
    let mut new = App::new(3);
    new.issuer.clone_from(&app.issuer);
    new.instance.clone_from(&app.instance);
    let path = "/api/v1/name-grants/films-app/key";
    let proof_of = |app: &App, counter: u64| {
        let m = proof::new_key_message(&app.issuer, "films-app", &new.public(), counter);
        proof::text(new.key.sign(&m).as_ref())
    };
    let bad = json!({ "publicKey": new.public(), "proof": proof_of(&app, 1) });
    let (s, v) = app.call(&h, "POST", path, &bad).await;
    assert_eq!(
        (s, v["field"].as_str()),
        (StatusCode::BAD_REQUEST, Some("proof")),
        "{v}"
    );
    let good = json!({ "publicKey": new.public(), "proof": proof_of(&app, app.counter + 1) });
    let (s, v) = app.call(&h, "POST", path, &good).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["newKeyWanted"], true, "until the new one is used");
    // The old key still counts.
    let (s, v) = app.put(&h).await;
    assert!(
        s == StatusCode::OK || s == StatusCode::TOO_MANY_REQUESTS,
        "{v}"
    );

    new.counter = app.counter;
    let sets = json!({ "addresses": [HERE], "ttl": 120 });
    let records = "/api/v1/name-grants/films-app/records";
    let (s, v) = new.call(&h, "PUT", records, &sets).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v.get("newKeyWanted").is_none());
    app.counter = new.counter;
    let (s, v) = app.put(&h).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("name_grant_removed"))
    );
    let r = row(&h, "films-app").unwrap();
    assert_eq!(r.key, new.public());
    assert_eq!(r.findings[0].kind, "key_changed");
    let now = crate::pipeline::unix_now();
    assert!(
        upkeep::notices(&h.src, now)
            .iter()
            .any(|(c, _, t)| *c == upkeep::KEY_CHANGED && t.contains("new key"))
    );
    // REQ: API-917 (ADR-1237 point 18) - told without a rule, also when the finding was marked as seen.
    ok(&h, &root, "PATCH", uri, json!({ "seen": true })).await;
    let told = crate::alerts::recent_companion_keys(&h.auth, now);
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(
        told[0].1.contains("films-app") && told[0].1.contains(HERE),
        "{told:?}"
    );
    assert_eq!(
        crate::alerts::recent_companion_keys(&h.auth, now + 2 * 3600),
        []
    );

    // From another address and another start: no.
    let mut thief = App::new(3);
    thief.issuer.clone_from(&app.issuer);
    thief.counter = new.counter;
    thief.instance = "instance-thief-0001".into();
    thief.address = THERE.parse().unwrap();
    let (s, _) = thief.call(&h, "POST", path, &good).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

/// REQ: API-917 (sections 4 and 5) - a move with a new MAC is found; *Ask me first* keeps the old address.
#[tokio::test]
async fn api_917_a_new_address_counts_at_once_or_waits() {
    let (h, root) = node("").await;
    let mut app = App::new(1);
    app.approved(&h, &root).await;
    app.put(&h).await;
    app.address = THERE.parse().unwrap();
    let (s, v) = app.put(&h).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(answers(&h, HOST, THERE) && !answers(&h, HOST, HERE));
    assert!(
        row(&h, "films-app").unwrap().findings.is_empty(),
        "the MAC is the same"
    );

    app.address = HERE.parse().unwrap();
    app.mac = Some(OTHER_MAC);
    app.put(&h).await;
    assert!(answers(&h, HOST, HERE));
    assert_eq!(
        row(&h, "films-app").unwrap().findings[0].kind,
        "new_machine"
    );
    let uri = "/api/v1/name-grants/films-app";
    let v = ok(
        &h,
        &root,
        "PATCH",
        uri,
        json!({ "askFirst": true, "seen": true }),
    )
    .await;
    assert!(v.get("findings").is_none(), "{v}");

    app.address = THERE.parse().unwrap();
    let (s, v) = app.put(&h).await;
    assert_eq!(
        (s, v["state"].as_str()),
        (StatusCode::OK, Some("waiting_for_admin"))
    );
    assert!(answers(&h, HOST, HERE) && !answers(&h, HOST, THERE));
    let decide = "/api/v1/name-grants/films-app/address";
    let other = json!({ "addresses": [HERE], "accept": true });
    let (s, _) = as_session(&h, &root, "POST", decide, other).await;
    assert_eq!(s, StatusCode::CONFLICT, "not the one that waits");
    let this = json!({ "addresses": [THERE], "accept": true });
    ok(&h, &root, "POST", decide, this).await;
    assert!(answers(&h, HOST, THERE) && !answers(&h, HOST, HERE));
}

/// REQ: API-917 (section 5) - two copies with one key: the first keeps its records.
#[tokio::test]
async fn api_917_two_copies_are_told_apart() {
    let (h, root) = node("").await;
    let mut app = App::new(1);
    app.approved(&h, &root).await;
    app.put(&h).await;
    let mut copy = App::new(1);
    copy.issuer.clone_from(&app.issuer);
    copy.instance = "instance-copy-00001".into();
    copy.address = THERE.parse().unwrap();
    copy.counter = app.counter;
    assert_eq!(
        copy.put(&h).await.0,
        StatusCode::OK,
        "it looks like a restart"
    );
    app.counter = copy.counter;
    assert_eq!(app.put(&h).await.0, StatusCode::OK, "the first is back");
    copy.counter = app.counter;
    let (s, v) = copy.put(&h).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("name_grant_in_use"))
    );
    assert!(answers(&h, HOST, HERE));
    let list = ok(&h, &root, "GET", "/api/v1/name-grants", Value::Null).await;
    let c = &list["grants"][0]["conflict"];
    assert_eq!(
        (c["first"].as_str(), c["other"].as_str()),
        (Some(HERE), Some(THERE))
    );
    assert!(h.audit_text().contains("name_grant.conflict"));
}

/// REQ: API-917, API-007 (section 5, threat 9) - after a restore the records are answered and nothing is changed
/// until an administrator has confirmed the grant.
#[tokio::test]
async fn api_917_a_restored_grant_waits_for_an_administrator() {
    let (h, root) = node("").await;
    let mut app = App::new(1);
    app.approved(&h, &root).await;
    app.put(&h).await;
    let db = h.dir_path().join("state.db");
    assert_eq!(
        store::mark_restored(&db, crate::pipeline::unix_now()),
        Ok(1)
    );
    h.src.name_grants.reset();
    let (tx, rx) = tokio::sync::oneshot::channel();
    h.src.reload.send(tx).await.unwrap();
    assert!(rx.await.unwrap());

    assert!(answers(&h, HOST, HERE));
    let (s, v) = app.put(&h).await;
    assert_eq!(s, StatusCode::OK, "the same set is a sign of life: {v}");
    app.address = THERE.parse().unwrap();
    let held = Some("name_grant_on_hold");
    let (s, v) = app.put(&h).await;
    assert_eq!((s, v["code"].as_str()), (StatusCode::CONFLICT, held));
    for path in ["/records", ""] {
        let path = format!("/api/v1/name-grants/films-app{path}");
        let (_, v) = app.call(&h, "DELETE", &path, &Value::Null).await;
        assert_eq!(v["code"].as_str(), held);
    }
    assert!(answers(&h, HOST, HERE));
    let reasons = upkeep::health_reasons(&h.src, crate::pipeline::unix_now());
    assert_eq!(reasons[0].code, "companion_names_on_hold");
    let c = "/api/v1/name-grants/confirm";
    let (s, _) = as_session(&h, &root, "POST", c, json!({ "ids": ["films-app", "x"] })).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(row(&h, "films-app").unwrap().on_hold, "all or none");
    ok(&h, &root, "POST", c, json!({ "ids": ["films-app"] })).await;
    assert_eq!(app.put(&h).await.0, StatusCode::OK);
    assert!(answers(&h, HOST, THERE));
}

/// REQ: API-917 (section 5) - silence, through the store: the address went to somebody else.
#[tokio::test]
async fn api_917_a_silent_companions_address_is_not_a_strangers() {
    let (h, root) = node("").await;
    let mut app = App::new(1);
    app.approved(&h, &root).await;
    app.put(&h).await;
    let now = crate::pipeline::unix_now();
    let stranger = lease(HERE, OTHER_MAC, "phone");
    h.src.pipeline.router_leases.store(Arc::new(stranger));
    upkeep::pass(&h.src, now + 60).await.unwrap();
    assert!(answers(&h, HOST, HERE), "not silent yet");
    upkeep::pass(&h.src, now + 21 * 60).await.unwrap();
    assert!(!answers(&h, HOST, HERE));
    let r = row(&h, "films-app").unwrap();
    assert_eq!(r.stopped, Some(Stopped::AddressLost));
    assert!(wrendns_config::name_grant::holder(&h.src.config.load(), HOST).is_some());
    // It comes back on another address.
    app.address = THERE.parse().unwrap();
    assert_eq!(app.put(&h).await.0, StatusCode::OK);
    assert!(answers(&h, HOST, THERE));
    upkeep::pass(&h.src, now + 91 * 86_400).await.unwrap();
    assert!(row(&h, "films-app").is_none(), "ended after 90 days");
    assert!(h.audit_text().contains("name_grant.expired"));
}

/// REQ: API-917 (section 2) - an ID that is in use: a replacement, and a registered companion whose managed record
/// ends with the approval.
#[tokio::test]
#[allow(clippy::many_single_char_names)] // a status and a body for each step
async fn api_917_an_id_in_use_has_to_be_confirmed() {
    let (h, root) = node("").await;
    let entry = json!({
        "id": "films-app", "upstream": format!("https://{HOST}"), "address": [HERE],
        "record": "managed", "label": "Films", "link": true,
    });
    h.auth
        .state()
        .put_managed(
            crate::managed::COMPANION,
            "films-app",
            &entry.to_string(),
            None,
            None,
            1,
            "t",
        )
        .unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    h.src.reload.send(tx).await.unwrap();
    assert!(rx.await.unwrap());
    assert_eq!(h.src.config.load().companion.len(), 1);

    ok(&h, &root, "POST", "/api/v1/name-grants/window", json!({})).await;
    let mut app = App::new(1);
    let (_, code) = app.code(&h).await;
    let m = json!({ "code": code });
    let v = ok(&h, &root, "POST", "/api/v1/name-grants/match", m).await;
    assert_eq!(v["companion"], true, "{v}");
    assert_eq!(v["managedRecordEnds"], true, "{v}");
    let uri = "/api/v1/name-grants/approve";
    let mut a = json!({ "code": code, "label": "films" });
    let (s, v) = as_session(&h, &root, "POST", uri, a.clone()).await;
    assert_eq!(
        (s, v["reason"].as_str()),
        (StatusCode::CONFLICT, Some("same_app"))
    );
    a["sameApp"] = true.into();
    ok(&h, &root, "POST", uri, a).await;
    let c = h.src.config.load().companion[0].clone();
    assert_eq!(c.record, wrendns_config::CompanionRecord::Own);
    app.put(&h).await;
    assert!(answers(&h, HOST, HERE));

    // The same ID again, with another key.
    // Its clock is behind the first one's last call: its key has a counter of its own.
    let mut again = App::new(2);
    again.counter = app.counter - 60_000;
    let (_, code) = again.code(&h).await;
    let mut a = json!({ "code": code, "label": "films", "sameApp": true });
    let (s, v) = as_session(&h, &root, "POST", uri, a.clone()).await;
    assert_eq!(
        (s, v["reason"].as_str()),
        (StatusCode::CONFLICT, Some("replaces"))
    );
    a["replace"] = true.into();
    ok(&h, &root, "POST", uri, a).await;
    let (s, v) = app.put(&h).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("name_grant_removed"))
    );
    let (s, v) = again.put(&h).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// REQ: API-917 (ADR-1237 point 21) - a call that comes late counts nowhere, also not at a node that doesn't know the
/// last counter: a new primary, or one that was restored. The answer tells the time.
#[tokio::test]
async fn api_917_a_late_call_counts_nowhere() {
    let (h, root) = node("").await;
    let mut app = App::new(1);
    app.approved(&h, &root).await;
    app.put(&h).await;
    let path = "/api/v1/name-grants/films-app/records";
    let same = app.records().to_string();
    let replay = |app: &App, req: &Request<Body>, body: &str| {
        let r = Request::builder().method("PUT").uri(path).header(
            "x-wrendns-name-grant",
            req.headers()["x-wrendns-name-grant"].clone(),
        );
        app.at(r, body.to_owned())
    };
    // The sign of life that somebody kept.
    let kept = app.signed("PUT", path, &same);
    assert_eq!(send(&h, replay(&app, &kept, &same)).await.0, StatusCode::OK);
    let refused = |v: &(StatusCode, Value)| {
        assert_eq!(
            (v.0, v.1["code"].as_str()),
            (StatusCode::CONFLICT, Some("name_counter_old")),
            "{}",
            v.1
        );
    };
    refused(&send(&h, replay(&app, &kept, &same)).await);
    // After a restart the note has it.
    h.src.name_grants.reset();
    refused(&send(&h, replay(&app, &kept, &same)).await);
    // A new primary has only the row. For 5 minutes the call would be a sign of life there and change nothing;
    // an older one is refused.
    let before = row(&h, "films-app").unwrap();
    let forget = || {
        h.src.name_grants.reset();
        store::forget_all_heard(h.auth.state());
    };
    forget();
    send(&h, replay(&app, &kept, &same)).await;
    assert_eq!(row(&h, "films-app").unwrap(), before);
    let mut stale = App::new(1);
    stale.issuer.clone_from(&app.issuer);
    let set = |c: u64| {
        let mut r = row(&h, "films-app").unwrap();
        r.counter = c;
        store::save(h.auth.state(), &[("films-app".into(), r)], &[], 1, "t").unwrap();
    };
    set(1);
    forget();
    stale.counter = ms() - super::calls::NEAR_MS - 2_000;
    let late = stale.put(&h).await;
    refused(&late);
    let from: u64 = late.1["reason"].as_str().unwrap().parse().unwrap();
    assert!(from + 2_000 > ms(), "the node's time: {}", late.1);
    // With it a companion whose clock is wrong goes on.
    stale.counter = from;
    assert_eq!(stale.put(&h).await.0, StatusCode::OK);
    // A restore keeps the counter that the node knew.
    let db = h.dir_path().join("state.db");
    let kept = stale.signed("PUT", path, &same);
    send(&h, replay(&stale, &kept, &same)).await;
    assert_eq!(
        store::mark_restored(&db, crate::pipeline::unix_now()),
        Ok(1)
    );
    h.src.name_grants.reset();
    refused(&send(&h, replay(&stale, &kept, &same)).await);
}

/// REQ: API-917, CLU-003 (ADR-1237 point 21) - the row says every 6 hours when the companion was heard, so that a
/// change of primary doesn't start the 7 and 90 days again.
#[tokio::test]
async fn api_917_a_change_of_primary_keeps_the_silence() {
    let (h, root) = node("").await;
    let mut app = App::new(1);
    app.approved(&h, &root).await;
    app.put(&h).await;
    let now = crate::pipeline::unix_now();
    let seen = |at: u64| {
        let mut r = row(&h, "films-app").unwrap();
        r.seen = at;
        store::save(h.auth.state(), &[("films-app".into(), r)], &[], 1, "t").unwrap();
    };
    seen(now - 600);
    upkeep::pass(&h.src, now).await.unwrap();
    assert_eq!(row(&h, "films-app").unwrap().seen, now - 600, "not yet");
    seen(now - store::KEEP - 60);
    upkeep::pass(&h.src, now).await.unwrap();
    let r = row(&h, "films-app").unwrap();
    assert!(r.seen + 60 > now && r.counter >= app.counter - 1, "{r:?}");
    // The new primary: 8 days silent is silent there too.
    seen(now - 8 * 86_400);
    h.src.name_grants.reset();
    store::forget_all_heard(h.auth.state());
    upkeep::pass(&h.src, now).await.unwrap();
    assert_eq!(row(&h, "films-app").unwrap().stopped, Some(Stopped::Silent));
}

/// REQ: API-917 (ADR-1237 point 21) - without a stated MAC, records that stopped don't come back by a call from an
/// address that another device has by now.
#[tokio::test]
async fn api_917_a_strangers_address_waits_for_an_administrator() {
    let (h, root) = node("").await;
    let mut app = App::new(1);
    app.mac = None;
    let leases = |mac: &str| {
        let l = Arc::new(lease(HERE, mac, "x"));
        h.src.pipeline.router_leases.store(l);
    };
    leases(MAC);
    app.approved(&h, &root).await;
    app.put(&h).await;
    let now = crate::pipeline::unix_now();
    leases(OTHER_MAC);
    upkeep::pass(&h.src, now + 21 * 60).await.unwrap();
    assert_eq!(
        row(&h, "films-app").unwrap().stopped,
        Some(Stopped::AddressLost)
    );
    for _ in 0..2 {
        let (s, v) = app.put(&h).await;
        assert_eq!(
            (s, v["state"].as_str()),
            (StatusCode::OK, Some("waiting_for_admin")),
            "{v}"
        );
        assert!(!answers(&h, HOST, HERE));
        h.src.name_grants.reset();
    }
    let decide = "/api/v1/name-grants/films-app/address";
    let yes = json!({ "addresses": [HERE], "accept": true });
    ok(&h, &root, "POST", decide, yes).await;
    assert!(answers(&h, HOST, HERE));
    // Its own MAC is back: the call is enough.
    leases(MAC);
    upkeep::pass(&h.src, now + 21 * 60).await.unwrap();
    assert_eq!(
        row(&h, "films-app").unwrap().stopped,
        Some(Stopped::AddressLost)
    );
    leases(OTHER_MAC);
    let (_, v) = app.put(&h).await;
    assert_eq!(v["state"], "active", "{v}");
}

/// REQ: API-917, DNS-010 (ADR-1237 point 25) - a row that doesn't read frees no name, is told to no companion as an
/// end, and can be removed.
#[tokio::test]
async fn api_917_a_row_that_does_not_read_frees_nothing() {
    let (h, root) = node("").await;
    let mut app = App::new(1);
    app.approved(&h, &root).await;
    app.put(&h).await;
    let now = crate::pipeline::unix_now();
    upkeep::pass(&h.src, now).await.unwrap();
    let state = h.auth.state();
    let damage = |body: &str| {
        state
            .put_managed(store::KIND, "films-app", body, None, None, 1, "t")
            .unwrap();
    };
    let reload = || async {
        let (tx, rx) = tokio::sync::oneshot::channel();
        h.src.reload.send(tx).await.unwrap();
        assert!(rx.await.unwrap());
    };
    // Damaged as a whole, and one that a later build wrote.
    let mut later: Value = serde_json::from_str(&row(&h, "films-app").unwrap().body()).unwrap();
    later["counter"] = json!({ "a": "later form" });
    for body in ["{}".to_owned(), later.to_string()] {
        damage(&body);
        reload().await;
        assert!(answers(&h, HOST, HERE), "{body}");
        assert!(wrendns_config::name_grant::holder(&h.src.config.load(), HOST).is_some());
        let (s, v) = app.put(&h).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
        upkeep::pass(&h.src, now).await.unwrap();
    }
    let published = store::export_rows(state);
    assert!(published[0].2.contains(HERE), "{published:?}");
    let entry = crate::node_managed::Entry {
        kind: store::KIND.to_owned(),
        name: "films-app".to_owned(),
        body: later,
    };
    let there = store::grants_of_entries(&[entry]);
    assert_eq!(there[0].addresses().count(), 1, "a member of this build");
    let reasons = upkeep::health_reasons(&h.src, now);
    assert_eq!(reasons[0].code, "companion_names_unreadable");
    let list = ok(&h, &root, "GET", "/api/v1/name-grants", Value::Null).await;
    assert_eq!(list["unreadable"], json!(["films-app"]), "{list}");

    let uri = "/api/v1/name-grants/films-app";
    ok(&h, &root, "DELETE", uri, Value::Null).await;
    assert!(!answers(&h, HOST, HERE));
    let (s, v) = app.put(&h).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("name_grant_removed")),
        "now it is gone"
    );
    upkeep::pass(&h.src, now).await.unwrap();
    assert_eq!(
        state.meta_keys("name_grants.good.").unwrap(),
        Vec::<String>::new()
    );
}

/// REQ: API-917 (ADR-1237 point 20) - another MAC at the same address is found, and signing off before the first set
/// doesn't get round the rule about a device's name.
#[tokio::test]
async fn api_917_a_new_mac_is_found_and_a_sign_off_skips_no_rule() {
    let (h, root) = node("").await;
    let mut app = App::new(1);
    app.approved(&h, &root).await;
    let path = "/api/v1/name-grants/films-app/records";
    let (s, _) = app.call(&h, "DELETE", path, &Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    let phone = lease("10.20.0.9", OTHER_MAC, "films");
    h.src.pipeline.router_leases.store(Arc::new(phone));
    let (s, v) = app.put(&h).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("name_taken")),
        "{v}"
    );
    h.src.pipeline.router_leases.store(Arc::default());
    app.put(&h).await;
    assert_eq!(row(&h, "films-app").unwrap().findings, []);
    app.mac = Some(OTHER_MAC);
    app.put(&h).await;
    let f = row(&h, "films-app").unwrap().findings;
    assert_eq!((f.len(), f[0].kind.as_str()), (1, "new_machine"));
}

// ---- the reads

const DEVICES: &str = "/api/v1/name-grants/films-app/devices";
const HA: &str = "/api/v1/name-grants/films-app/home-assistant";
const TV: &str = "10.20.0.31";
const TV_MAC: &str = "02:00:5e:10:00:31";
const HOUSE: &str = r#"
[[client]]
name = "Living room TV"
match = ["02:00:5e:10:00:31"]
[[router]]
name = "house"
type = "home_assistant"
url = "http://someone@10.20.0.9:8123/x"
api_key_file = "/nonexistent/ha-key"
[[router]]
name = "gw"
type = "opnsense"
url = "https://10.20.0.1"
api_key_file = "/nonexistent/k"
api_secret_file = "/nonexistent/s"
"#;

/// Approves `app` with the reads `given`, and lets it set its records.
#[allow(clippy::many_single_char_names)] // a status and a body for each step
async fn reader(h: &Harness, root: &Session, app: &mut App, given: Value) -> Value {
    ok(h, root, "POST", "/api/v1/name-grants/window", json!({})).await;
    app.reads = json!(["devices", "home_assistant", "a_later_one"]);
    let (request, code) = app.code(h).await;
    let m = json!({ "code": code });
    let v = ok(h, root, "POST", "/api/v1/name-grants/match", m).await;
    assert_eq!(v["reads"], json!(["devices", "home_assistant"]), "{v}");
    let mut a = json!({ "code": code, "label": "films", "replace": true });
    if !given.is_null() {
        a["reads"] = given;
    }
    let v = ok(h, root, "POST", "/api/v1/name-grants/approve", a).await;
    let result = format!("/api/v1/name-grants/requests/{request}");
    let (_, told) = app.call(h, "GET", &result, &Value::Null).await;
    assert_eq!(told.get("reads"), v.get("reads"), "{told}");
    let (s, set) = app.put(h).await;
    assert_eq!(s, StatusCode::OK, "{set}");
    assert_eq!(set.get("reads"), v.get("reads"), "{set}");
    v
}

/// REQ: API-917 (ADR-1237 point 17) - each read is given apart, by the administrator only, and can be taken away; the
/// names go on without it.
#[tokio::test]
async fn api_917_a_read_is_given_and_taken_apart_from_the_names() {
    let (h, root) = node(HOUSE).await;
    let mut app = App::new(1);
    let refused = |v: &(StatusCode, Value)| {
        assert_eq!(
            (v.0, v.1["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("name_read_not_granted")),
            "{}",
            v.1
        );
    };
    // An approval that names no read gives none.
    let v = reader(&h, &root, &mut app, Value::Null).await;
    assert!(v.get("reads").is_none(), "{v}");
    let tv = json!({ "addresses": [TV] });
    refused(&app.call(&h, "POST", DEVICES, &tv).await);
    refused(&app.call(&h, "GET", HA, &Value::Null).await);

    let uri = "/api/v1/name-grants/films-app";
    let v = ok(
        &h,
        &root,
        "PATCH",
        uri,
        json!({ "reads": ["home_assistant"] }),
    )
    .await;
    assert_eq!(v["reads"], json!(["home_assistant"]));
    refused(&app.call(&h, "POST", DEVICES, &tv).await);
    let (s, v) = app.call(&h, "GET", HA, &Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Neither the router beside it, nor a user or a credential.
    assert_eq!(
        v,
        json!({ "homeAssistant": [{ "name": "house", "url": "http://10.20.0.9:8123" }] })
    );
    let (s, v) = as_session(&h, &root, "PATCH", uri, json!({ "reads": ["queries"] })).await;
    assert_eq!(
        (s, v["field"].as_str()),
        (StatusCode::BAD_REQUEST, Some("reads"))
    );
    ok(&h, &root, "PATCH", uri, json!({ "reads": [] })).await;
    refused(&app.call(&h, "GET", HA, &Value::Null).await);
    assert!(answers(&h, HOST, HERE), "the names go on");

    // A new approval gives what was ticked for it, whatever the old grant had.
    ok(
        &h,
        &root,
        "PATCH",
        uri,
        json!({ "reads": ["home_assistant"] }),
    )
    .await;
    let mut again = App::new(2);
    reader(&h, &root, &mut again, json!(["devices"])).await;
    refused(&again.call(&h, "GET", HA, &Value::Null).await);
    let log = h.audit_text();
    assert!(log.contains("name_grant.reads"), "{log}");
    assert!(!log.contains(TV), "a lookup isn't recorded: {log}");
    // What the companion didn't ask for can't be ticked.
    app.reads = json!(["devices"]);
    ok(&h, &root, "POST", "/api/v1/name-grants/window", json!({})).await;
    let (_, code) = app.code(&h).await;
    let a = json!({ "code": code, "label": "films", "replace": true, "reads": ["home_assistant"] });
    let (s, v) = as_session(&h, &root, "POST", "/api/v1/name-grants/approve", a).await;
    assert_eq!(
        (s, v["field"].as_str()),
        (StatusCode::BAD_REQUEST, Some("reads"))
    );
}

/// REQ: API-917, ADR-102 (ADR-1237 point 17) - the devices of single addresses, never a list; the privacy level counts.
#[tokio::test]
async fn api_917_the_devices_behind_named_addresses() {
    let (h, root) = node(HOUSE).await;
    let cfg = h.src.config.load_full();
    let router = Arc::clone(&h.src.pipeline.current().router);
    let (router, policy) = crate::server::build_dynamic(&cfg, Some(router)).unwrap();
    h.src.pipeline.reload(router, policy);
    let mut all = lease(TV, TV_MAC, "tv-lan");
    all.extend(lease("10.20.0.32", OTHER_MAC, "phone"));
    h.src.pipeline.router_leases.store(Arc::new(all));
    let mut app = App::new(1);
    reader(&h, &root, &mut app, json!(["devices"])).await;
    // An address of nobody, and one that isn't the home's, are left out the same way.
    let ask = json!({ "addresses": [TV, "10.20.0.32", "10.20.0.99", "203.0.113.7", "127.0.0.1"] });
    let (s, v) = app.call(&h, "POST", DEVICES, &ask).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v,
        json!({ "devices": [
            { "address": TV, "name": "Living room TV", "mac": TV_MAC },
            { "address": "10.20.0.32", "name": "phone", "mac": OTHER_MAC },
        ] })
    );

    // With the CMDB on this node, its ID too.
    let dir = tempfile::tempdir().unwrap();
    let db = crate::cmdb::device_ids::seed(dir.path(), "dev_tv", Some("nic_tv"), TV_MAC);
    h.src.cmdb.seed_test_ci(&db, "dev_x", "device", None, None);
    let tv = json!({ "addresses": [TV, "10.20.0.32"] });
    let (_, v) = app.call(&h, "POST", DEVICES, &tv).await;
    assert_eq!(v["devices"][0]["cmdbId"], "dev_tv", "{v}");
    assert!(v["devices"][1].get("cmdbId").is_none(), "{v}");

    for (level, name) in [(1, true), (2, false)] {
        let mut cfg = (*h.src.config.load_full()).clone();
        cfg.telemetry.qlog.privacy_level = level;
        h.src.config.store(Arc::new(cfg));
        let (s, v) = app.call(&h, "POST", DEVICES, &tv).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert!(!v.to_string().contains("Living"), "{level}: {v}");
        assert_eq!(v["devices"][0]["name"].is_string(), name, "{level}: {v}");
        assert_eq!(v["devices"].as_array().unwrap().is_empty(), !name, "{v}");
    }

    // 64 different ones an hour, over all calls.
    let more = |from: u8| -> Value {
        let a: Vec<String> = (from..from + 30).map(|i| format!("10.20.1.{i}")).collect();
        json!({ "addresses": a })
    };
    assert_eq!(
        app.call(&h, "POST", DEVICES, &more(1)).await.0,
        StatusCode::OK
    );
    let (s, v) = app.call(&h, "POST", DEVICES, &more(101)).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{v}");
    assert_eq!(app.call(&h, "POST", DEVICES, &tv).await.0, StatusCode::OK);
}

/// REQ: API-917 (threats 1 and 9) - a copied key on another machine reads nothing before it has moved the names, which
/// is told; and a grant of a backup reads nothing before an administrator has confirmed it.
#[tokio::test]
async fn api_917_a_read_needs_the_registered_address_and_no_hold() {
    let (h, root) = node(HOUSE).await;
    let mut app = App::new(1);
    let v = reader(&h, &root, &mut app, json!(["devices", "home_assistant"])).await;
    assert_eq!(v["reads"], json!(["devices", "home_assistant"]));
    ok(
        &h,
        &root,
        "PATCH",
        "/api/v1/name-grants/films-app",
        json!({ "askFirst": true }),
    )
    .await;
    app.address = THERE.parse().unwrap();
    for _ in 0..2 {
        let (s, v) = app.call(&h, "GET", HA, &Value::Null).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
        assert_eq!(v["reason"], "not_registered", "{v}");
        // Its new address waits for the administrator, so it still reads nothing.
        let (_, v) = app.put(&h).await;
        assert_eq!(v["state"], "waiting_for_admin", "{v}");
        app.counter += 61_000;
    }
    app.address = HERE.parse().unwrap();
    assert_eq!(
        app.call(&h, "GET", HA, &Value::Null).await.0,
        StatusCode::OK
    );

    let db = h.dir_path().join("state.db");
    assert_eq!(
        store::mark_restored(&db, crate::pipeline::unix_now()),
        Ok(1)
    );
    h.src.name_grants.reset();
    let (s, v) = app.call(&h, "GET", HA, &Value::Null).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("name_grant_on_hold"))
    );
    ok(
        &h,
        &root,
        "POST",
        "/api/v1/name-grants/confirm",
        json!({ "ids": ["films-app"] }),
    )
    .await;
    assert_eq!(
        app.call(&h, "GET", HA, &Value::Null).await.0,
        StatusCode::OK
    );
}

/// REQ: API-917, CLU-010 (ADR-1237 point 17) - a row that a build without reads wrote again gives none, and one with
/// a read of a later build still keeps its names here.
#[test]
fn api_917_a_row_without_reads_gives_none() {
    let text = |reads: Value| {
        let mut r = json!({
            "key": "k", "issuer": "i", "label": "films", "name": "Films", "created": 1, "by": "root",
        });
        if !reads.is_null() {
            r["reads"] = reads;
        }
        r
    };
    let old: Row = serde_json::from_value(text(Value::Null)).unwrap();
    assert!(!old.may_read("devices") && !old.may_read("home_assistant"));
    let new: Row = serde_json::from_value(text(json!(["devices", "a_later_one"]))).unwrap();
    assert!(new.may_read("devices"));
    assert!(
        new.body().contains("a_later_one"),
        "kept for a build that knows it"
    );
}

// ---- two nodes

async fn two(replica_features: Option<Vec<String>>) -> Two {
    let nodes = match replica_features {
        None => pair("1.2.0", "1.2.0").await,
        f => pair_both_features("1.2.0", "1.1.0", None, f).await,
    };
    let t = Two::with(nodes, SETTINGS, true, Duration::from_secs(20));
    ready(&t.primary);
    ready(&t.replica);
    crate::http::serve_peers(&t.replica.src);
    cluster::refresh_members(&t.primary.src, 1).await;
    t
}

fn password() -> String {
    base64::engine::general_purpose::STANDARD.encode(PASSWORD)
}

/// The administrator's change on the replica, with the password.
async fn confirmed(t: &Two, method: &str, uri: &str, body: &Value) -> (StatusCode, Value) {
    let mut req = crate::identity_forward_tests::session_request(&t.root, method, uri, body);
    req.headers_mut()
        .insert("x-wrendns-password", password().parse().unwrap());
    send(&t.replica, req).await
}

/// REQ: API-917, CLU-003 (section 2, threat 5) - the companion and the administrator both use a replica. What
/// gives something needs the password there, and the primary makes the grant.
#[tokio::test]
async fn api_917_everything_works_from_a_replica() {
    let _turn = GATE.lock().await;
    let t = two(None).await;
    let window = "/api/v1/name-grants/window";
    for (uri, body) in [
        (window, json!({})),
        ("/api/v1/name-grants/match", json!({ "code": "K7QD-9MXA" })),
        (
            "/api/v1/name-grants/approve",
            json!({ "code": "K7QD-9MXA", "label": "films" }),
        ),
        ("/api/v1/name-grants/confirm", json!({ "ids": [] })),
    ] {
        let (s, v) = t.ask("POST", uri, body).await;
        assert_eq!(
            (s, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("password_required"))
        );
    }
    let (s, v) = confirmed(&t, "POST", window, &json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut app = App::new(1);
    let (request, code) = app.code(&t.replica).await;
    let list = t.ok("GET", "/api/v1/name-grants", Value::Null).await;
    assert_eq!(list["window"]["ready"], 1, "{list}");
    assert_eq!(list["passwordNeeded"], true);
    let a = json!({ "code": code, "label": "films" });
    let (s, v) = confirmed(&t, "POST", "/api/v1/name-grants/approve", &a).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let result = format!("/api/v1/name-grants/requests/{request}");
    let (_, v) = app.call(&t.replica, "GET", &result, &Value::Null).await;
    assert_eq!(v["state"], "approved", "{v}");
    assert_eq!(v["members"].as_array().unwrap().len(), 2, "{v}");

    let (s, v) = app.put(&t.replica).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(answers(&t.primary, HOST, HERE));
    assert!(
        row(&t.replica, "films-app").is_none(),
        "nothing is kept on the way"
    );
    // The replica answers from the blob that the primary publishes.
    let blob = crate::node_managed::export(t.primary.auth.state());
    let mut cfg = (*t.replica.src.config.load_full()).clone();
    crate::node_managed::overlay_blob(&mut cfg, &blob);
    t.replica.src.config.store(Arc::new(cfg));
    assert!(answers(&t.replica, HOST, HERE));

    // REQ: API-917 (ADR-1237 point 17) - a read goes the same way, and giving one needs the password.
    let grant = "/api/v1/name-grants/films-app";
    let give = json!({ "reads": ["devices"] });
    let (s, v) = t.ask("PATCH", grant, give.clone()).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("password_required"))
    );
    let (s, v) = confirmed(&t, "PATCH", grant, &give).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let tv = lease(TV, TV_MAC, "tv");
    t.primary.src.pipeline.router_leases.store(Arc::new(tv));
    let ask = json!({ "addresses": [TV] });
    let (s, v) = app.call(&t.replica, "POST", DEVICES, &ask).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["devices"][0]["name"], "tv", "{v}");

    // The same call at the other node: it is spent.
    app.counter -= 1;
    let (s, v) = app.put(&t.primary).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("name_counter_old"))
    );
    // Taking away needs no password.
    let uri = "/api/v1/name-grants/films-app";
    let (s, v) = t.ask("DELETE", uri, Value::Null).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    assert!(row(&t.primary, "films-app").is_none());
    let log = t.primary.audit_text();
    assert!(log.contains("passwordChecked"), "{log}");
    t.stop();
}

/// REQ: API-917 (threats 3 and 5) - a member can't lend its name to another certificate, and can't change the
/// address of a call. A member's own address is no companion's.
#[tokio::test]
async fn api_917_the_primary_doubts_what_a_member_passes_on() {
    let _turn = GATE.lock().await;
    let t = two(None).await;
    let (s, _) = confirmed(&t, "POST", "/api/v1/name-grants/window", &json!({})).await;
    assert_eq!(s, StatusCode::OK);
    let member = &t.nodes.replica;
    let primary = member.reachable_primary().unwrap();
    let app = App::new(1);
    let pass = |spki: [u8; 32], source: &str, interfaces: Value| {
        let body = json!({
            "call": { "source": source, "op": { "op": "ask", "ask": app.asking(&[9; 32]) } },
            "spki": proof::text(&spki), "interfaces": interfaces,
        });
        let primary = primary.clone();
        async move {
            let b = member
                .call(
                    &primary,
                    cluster::KIND_CALL,
                    body.to_string().into_bytes(),
                    Duration::from_secs(10),
                )
                .await
                .unwrap();
            serde_json::from_slice::<Value>(&b).unwrap()
        }
    };
    let own = cluster::own_spki(&t.replica.src.config.load()).unwrap();
    let v = pass([7; 32], HERE, json!([])).await;
    assert_eq!(v["refused"]["code"], "unavailable", "{v}");
    let v = pass(own, HERE, json!([[HERE, 24]])).await;
    assert_eq!(
        v["refused"]["code"], "address_refused",
        "the member's own: {v}"
    );
    let v = pass(own, HERE, json!([])).await;
    assert!(v["reply"]["answer"]["requestId"].is_string(), "{v}");

    // REQ: API-917 (threat 5) - a signed call with another source than the companion's: with the header as it was
    // signed, and with one that was changed to fit.
    let root = sign_in(&t.primary, "root");
    let mut app = App::new(1);
    app.approved(&t.primary, &root).await;
    let path = "/api/v1/name-grants/films-app/records";
    let body = json!({ "addresses": [THERE] }).to_string();
    let req = app.signed("PUT", path, &body);
    let line = req.headers()["x-wrendns-name-grant"].to_str().unwrap();
    for (line, code) in [
        (line.to_owned(), "address_refused"),
        (line.replace(HERE, THERE), "unauthorized"),
    ] {
        let passed = json!({
            "call": { "source": THERE, "op": { "op": "records", "id": "films-app", "call": {
                "header": SignedHeader::parse(&line).unwrap(),
                "method": "PUT", "path": path, "body": body,
            } } },
            "spki": proof::text(&own), "interfaces": [],
        });
        let b = member
            .call(
                &primary,
                cluster::KIND_CALL,
                passed.to_string().into_bytes(),
                Duration::from_secs(10),
            )
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["refused"]["code"], code, "{v}");
    }
    assert!(row(&t.primary, "films-app").unwrap().set.is_none());
    t.stop();
}

/// REQ: API-917, CLU-010 (section 6) - while a member doesn't know name grants, nobody is approved.
#[tokio::test]
async fn api_917_an_older_member_holds_the_window_closed() {
    let _turn = GATE.lock().await;
    let mut old = own_features();
    old.retain(|f| f != "companion_names");
    let t = two(Some(old)).await;
    let root = sign_in(&t.primary, "root");
    let uri = "/api/v1/name-grants/window";
    let (s, v) = as_session(&t.primary, &root, "POST", uri, json!({})).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("upgrade_required"))
    );
    let list = ok(&t.primary, &root, "GET", "/api/v1/name-grants", Value::Null).await;
    assert_eq!(list["blocked"], "upgrade_required", "{list}");
    // REQ: API-917 (ADR-1237 point 26) - one that joined after an approval is told.
    let now = crate::pipeline::unix_now();
    assert!(upkeep::notices(&t.primary.src, now).is_empty(), "no grant");
    let r: Row = serde_json::from_value(json!({
        "key": "k", "issuer": "i", "label": "films", "name": "Films", "created": now, "by": "root",
    }))
    .unwrap();
    store::save(
        t.primary.auth.state(),
        &[("films-app".into(), r)],
        &[],
        1,
        "t",
    )
    .unwrap();
    let reasons = upkeep::health_reasons(&t.primary.src, now);
    assert_eq!(reasons[0].code, "companion_names_member", "{reasons:?}");
    t.stop();
}

/// REQ: API-917, CLU-004 (section 4) - without a regular primary nothing changes, on any node.
#[tokio::test]
async fn api_917_without_a_primary_the_last_records_stay() {
    let _turn = GATE.lock().await;
    let t = two(None).await;
    let mut app = App::new(1);
    let root = sign_in(&t.primary, "root");
    app.approved(&t.primary, &root).await;
    app.put(&t.primary).await;
    let (_, epoch) = t.nodes.primary.role();
    t.nodes
        .primary
        .set_role(wrendns_cluster::node::Role::Emergency, epoch)
        .unwrap();
    app.address = THERE.parse().unwrap();
    let (s, v) = app.put(&t.primary).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    let uri = "/api/v1/name-grants/window";
    let (s, _) = as_session(&t.primary, &root, "POST", uri, json!({})).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert!(answers(&t.primary, HOST, HERE));
    t.stop();
}

/// REQ: API-917, API-906 (section 2) - a paired companion with the scope `names:own` gets the grant for its own ID
/// and host with its token; without the scope, or with a managed record, it doesn't.
#[tokio::test]
#[allow(clippy::many_single_char_names)] // a status and a body for each step
async fn api_917_a_paired_companion_needs_no_code() {
    let (h, _root) = node("").await;
    cluster::refresh_members(&h.src, 1).await;
    let entry = |scopes: Value, record: &str| {
        json!({
            "id": "films-app", "upstream": format!("https://{HOST}"), "address": [HERE],
            "record": record, "label": "Films", "scopes": scopes,
            "tls_pin": ["webpki"],
        })
    };
    let set = |e: Value| {
        let h = &h;
        async move {
            h.auth
                .state()
                .put_managed(
                    crate::managed::COMPANION,
                    "films-app",
                    &e.to_string(),
                    None,
                    None,
                    1,
                    "t",
                )
                .unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel();
            h.src.reload.send(tx).await.unwrap();
            assert!(rx.await.unwrap());
            assert_eq!(h.src.config.load().companion.len(), 1);
        }
    };
    let app = App::new(1);
    let pair = || crate::name_grants::admin::pair(&h.src, "films-app".into(), app.public());
    set(entry(json!(["companion:self"]), "own")).await;
    assert_eq!(pair().await.unwrap_err().code, Code::CompanionTokenRefused);
    set(entry(json!(["companion:self", "names:own"]), "managed")).await;
    assert_eq!(pair().await.unwrap_err().code, Code::Conflict);
    set(entry(json!(["companion:self", "names:own"]), "own")).await;
    let p = pair().await.unwrap();
    assert_eq!(p.names[0], HOST);
    let mut app = App::new(1);
    app.issuer = p.issuer;
    let (s, v) = app.put(&h).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(answers(&h, HOST, HERE));
    // Asking again with the same key changes nothing.
    let before = row(&h, "films-app").unwrap();
    pair().await.unwrap();
    assert_eq!(row(&h, "films-app").unwrap(), before);
    // With another key: told like any change of the key, and without the reads that an administrator gave.
    let mut r = before;
    r.reads = vec!["devices".to_owned()];
    store::save(h.auth.state(), &[("films-app".into(), r)], &[], 1, "t").unwrap();
    let key = App::new(2).public();
    crate::name_grants::admin::pair(&h.src, "films-app".into(), key)
        .await
        .unwrap();
    let r = row(&h, "films-app").unwrap();
    assert_eq!(r.findings[0].kind, "key_changed");
    assert_eq!(r.reads, Vec::<String>::new());
    let told = crate::alerts::recent_companion_keys(&h.auth, crate::pipeline::unix_now());
    assert_eq!(told.len(), 1, "{told:?}");
}

// ---- certificates for companions

const CERTIFICATE: &str = "/api/v1/name-grants/films-app/certificate";
const PROVIDER: &str = r#"
[[dns_provider]]
name = "main"
kind = "cloudflare"
zone = "example.net"
credential_ref = "cf"
"#;

/// The three signed calls, each with a body of its form.
fn certificate_calls() -> [(&'static str, Value); 3] {
    [
        ("PUT", json!({ "csr": "MIHv", "port": 443 })),
        ("GET", Value::Null),
        ("DELETE", Value::Null),
    ]
}

/// REQ: API-918, CLU-010 (design section 1) - `_companions` waits for every member's build, whatever
/// other entries there are, and a start-up hold takes only it out.
#[tokio::test]
async fn api_918_name_grants_older_members_wait_for_the_companions_entry() {
    use wrendns_cluster::gate::Feature;
    let _turn = GATE.lock().await;
    let entry = |name: &str, more: &str| {
        format!(
            "[[certificate]]\nname = \"{name}\"\nprovider = \"main\"\nagree_terms = true\n{more}\n"
        )
    };
    let cluster_entry = entry("cluster", "names = [\"dns.example.net\"]");
    let before = crate::credential_tests::config(&format!("{PROVIDER}{cluster_entry}"));
    let companions = entry("_companions", "staging = false");
    let after = crate::credential_tests::config(&format!("{PROVIDER}{cluster_entry}{companions}"));
    let mut old = own_features();
    old.retain(|f| f != "companion_certificates");
    let t = two(Some(old)).await;
    let c = Some(t.nodes.primary.as_ref());
    let why = crate::upgrade_gate::enforce_certificates(c, &before, &after).unwrap_err();
    assert!(why.contains("certificates for companions"), "{why}");
    crate::upgrade_gate::enforce_certificates(c, &after, &after).unwrap();
    let mut off = after.clone();
    off.certificate[1].enabled = false;
    assert!(
        crate::upgrade_gate::enforce_certificates(c, &after, &off).is_err(),
        "a change"
    );
    crate::upgrade_gate::enforce_certificates(c, &after, &before).unwrap();
    crate::upgrade_gate::forget_held();

    let mut held = after.clone();
    let gate_hold = crate::upgrade_gate::Hold::new();
    assert!(gate_hold.at_start_for(
        &mut held,
        true,
        &[Feature::Certificates, Feature::DnsProviders]
    ));
    assert_eq!(gate_hold.held_features(), [Feature::CompanionCertificates]);
    assert_eq!(
        held.certificate, before.certificate,
        "the cluster's own stays"
    );

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = before.clone();
    cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
    let kept = wrendns_cluster::node::dir_of(dir.path());
    std::fs::create_dir_all(&kept).unwrap();
    for (entries, has) in [(&before.certificate, false), (&after.certificate, true)] {
        std::fs::write(
            kept.join("published-config.json"),
            serde_json::to_vec(&json!({ "certificate": entries })).unwrap(),
        )
        .unwrap();
        let published = crate::replication::published_features(&cfg);
        assert_eq!(published.contains(&Feature::CompanionCertificates), has);
    }
    t.stop();
}

/// REQ: API-918, CLU-010 (design section 2) - a call to a primary that doesn't know certificates gives
/// 503 at the member; so does a call to this build, which doesn't handle them yet. The companion keeps
/// what it has either way.
#[tokio::test]
async fn api_918_name_grants_a_call_to_an_older_primary_is_503() {
    let _turn = GATE.lock().await;
    let mut old = own_features();
    old.retain(|f| f != "companion_certificates");
    for (primary, says) in [
        (Some(old), "runs a version"),
        (None, "aren't handled by this node yet"),
    ] {
        let nodes = pair_both_features("1.2.0", "1.2.0", primary, None).await;
        let t = Two::with(nodes, SETTINGS, true, Duration::from_secs(20));
        ready(&t.primary);
        ready(&t.replica);
        crate::http::serve_peers(&t.replica.src);
        cluster::refresh_members(&t.primary.src, 1).await;
        let root = sign_in(&t.primary, "root");
        let mut app = App::new(1);
        app.approved(&t.primary, &root).await;
        for (method, body) in certificate_calls() {
            let (s, v) = app.call(&t.replica, method, CERTIFICATE, &body).await;
            assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{method}: {v}");
            assert!(
                v["detail"].as_str().unwrap().contains(says),
                "{method}: {v}"
            );
        }
        // The administrator's change on a member needs the password, as every change of a grant. A
        // primary that doesn't know the route gets nothing: the change is made there.
        let order = json!({ "action": "order" });
        let (s, v) = t.ask("POST", CERTIFICATE, order).await;
        let expected = if says == "runs a version" {
            (StatusCode::CONFLICT, Some("conflict"))
        } else {
            (StatusCode::FORBIDDEN, Some("password_required"))
        };
        assert_eq!((s, v["code"].as_str()), expected, "{v}");
        t.stop();
    }
}

/// REQ: API-918, CLD-903 (design sections 1, 2, 10) - nothing of the right is given or ordered before the
/// grants handle it: an approval without the field works as before, one with it is refused whole, and the
/// entry `_companions` is only on or off.
#[tokio::test]
async fn api_918_name_grants_no_right_is_given_yet() {
    let (h, root) = node(PROVIDER).await;
    ok(&h, &root, "POST", "/api/v1/name-grants/window", json!({})).await;
    let mut app = App::new(1);
    let (_, code) = app.code(&h).await;
    let mut approval =
        json!({ "code": code, "label": "films", "certificate": { "allowed": true } });
    let approve = "/api/v1/name-grants/approve";
    let (s, v) = as_session(&h, &root, "POST", approve, approval.clone()).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(row(&h, "films-app").is_none());
    approval.as_object_mut().unwrap().remove("certificate");
    ok(&h, &root, "POST", approve, approval).await;
    let (s, v) = app.put(&h).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v.get("certificate").is_none(), "{v}");

    for (method, body) in certificate_calls() {
        let (s, v) = app.call(&h, method, CERTIFICATE, &body).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{method}: {v}");
    }
    // Without the companion's signature these are nobody's calls.
    let req = Request::builder().method("GET").uri(CERTIFICATE);
    let (s, v) = send(&h, app.at(req, String::new())).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{v}");

    let give = json!({ "certificate": { "allowed": true } });
    let grant = "/api/v1/name-grants/films-app";
    let (s, v) = as_session(&h, &root, "PATCH", grant, give).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    for action in [
        json!({ "action": "order" }),
        json!({ "action": "allow_key", "key": "spki_sha256:x" }),
        json!({ "action": "refuse_key", "key": "spki_sha256:x" }),
        json!({ "action": "confirm_name", "name": HOST }),
    ] {
        let (s, v) = as_session(&h, &root, "POST", CERTIFICATE, action).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    }
    let revoke = "/api/v1/certificates/_companions/revoke";
    let (s, v) = as_session(&h, &root, "POST", revoke, json!({ "name": HOST })).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");

    // REQ: API-918 - never a token.
    for (uri, body) in [
        (CERTIFICATE, json!({ "action": "order" })),
        (revoke, json!({ "name": HOST })),
    ] {
        let (s, v) = as_token(&h, &h.bearer, "POST", uri, body).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{uri}: {v}");
    }

    // The entry: `staging = false` is written, and "renew now" is for the entries with names.
    let entry = "/api/v1/certificates/_companions";
    let mut body = json!({ "provider": "main", "agree_terms": true });
    let (s, v) = as_session(&h, &root, "PUT", entry, body.clone()).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(v.to_string().contains("staging = false"), "{v}");
    body["staging"] = json!(false);
    let v = ok(&h, &root, "PUT", entry, body).await;
    assert!(
        v["impact"]
            .as_str()
            .unwrap()
            .contains("approved companions only"),
        "{v}"
    );
    let v = ok(&h, &root, "GET", "/api/v1/certificates", Value::Null).await;
    assert_eq!(v["items"][0]["state"]["state"], "on", "{v}");
    let renew = "/api/v1/certificates/_companions/renew";
    let (s, v) = as_session(&h, &root, "POST", renew, Value::Null).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(v.to_string().contains("Order now"), "{v}");
}

const REVOKE: &str = "/api/v1/certificates/_companions/revoke";

/// REQ: API-918, CLU-003 (design section 10) - revoking has the rules of a change of a grant: a sign-in of
/// the last 10 minutes and, on a replica, the password. A member's word is not enough, and only the primary
/// has to know the route.
#[tokio::test]
async fn api_918_name_grants_a_revocation_has_the_rules_of_a_change() {
    let _turn = GATE.lock().await;
    let body = json!({ "name": HOST });
    let (alone, _) = node(PROVIDER).await;
    let old = signed_in_at(&alone, "root", crate::pipeline::unix_now() - 3600);
    let (s, v) = as_session(&alone, &old, "POST", REVOKE, body.clone()).await;
    assert_eq!(v["code"], "reauth_required", "{s}: {v}");

    let t = two(None).await;
    let (s, v) = t.ask("POST", REVOKE, body.clone()).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("password_required"))
    );
    let (s, v) = confirmed(&t, "POST", REVOKE, &body).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    let relayed = wrendns_api::CertificateOp {
        action: wrendns_api::CertificateAction::Revoke {
            name: HOST.to_owned(),
            dry_run: false,
        },
        by: "root".to_owned(),
        remote: None,
        reason: None,
    };
    let primary = t.nodes.replica.reachable_primary();
    let e = crate::forward::certificate_op(Arc::clone(&t.nodes.replica), primary, relayed)
        .await
        .unwrap_err();
    assert_eq!(e.code, Code::Forbidden, "{e:?}");
    t.stop();

    // A primary without certificates for companions: nothing is sent to it.
    let mut features = own_features();
    features.retain(|f| f != "companion_certificates");
    let nodes = pair_both_features("1.2.0", "1.2.0", Some(features), None).await;
    let t = Two::with(nodes, SETTINGS, true, Duration::from_secs(20));
    ready(&t.primary);
    ready(&t.replica);
    cluster::refresh_members(&t.primary.src, 1).await;
    for (uri, body) in [(REVOKE, body), (CERTIFICATE, json!({ "action": "order" }))] {
        let (s, v) = confirmed(&t, "POST", uri, &body).await;
        assert_eq!(s, StatusCode::CONFLICT, "{uri}: {v}");
    }
    t.stop();
}

/// REQ: API-918, CLU-010 (design section 1) - a replica sends `_companions` only to a cluster that knows
/// it, and says which member is too old.
#[tokio::test]
async fn api_918_name_grants_a_replica_names_the_member_that_is_too_old() {
    let _turn = GATE.lock().await;
    let mut old = own_features();
    old.retain(|f| f != "companion_certificates");
    let nodes = pair_both_features("1.2.0", "1.2.0", Some(old), None).await;
    let t = Two::with(
        nodes,
        &format!("{SETTINGS}{PROVIDER}"),
        true,
        Duration::from_secs(20),
    );
    ready(&t.primary);
    ready(&t.replica);
    let body = json!({ "provider": "main", "agree_terms": true, "staging": false });
    let entry = "/api/v1/certificates/_companions";
    let (s, v) = t.ask("PUT", entry, body).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("upgrade_required")),
        "{v}"
    );
    assert!(v.to_string().contains("certificates for companions"), "{v}");
    crate::upgrade_gate::forget_held();
    t.stop();
}

/// REQ: API-918, CLU-010 (design section 1) - while `_companions` is held, the cluster's own entries are
/// still changed and removed, and the entry says why it is off.
#[tokio::test]
async fn api_918_name_grants_a_held_entry_leaves_the_others_changeable() {
    use wrendns_cluster::gate::Feature;
    let _turn = GATE.lock().await;
    let mut old = own_features();
    old.retain(|f| f != "companion_certificates");
    let nodes = pair_both_features("1.2.0", "1.1.0", None, Some(old)).await;
    let t = Two::with(
        nodes,
        &format!("{SETTINGS}{PROVIDER}"),
        true,
        Duration::from_secs(20),
    );
    ready(&t.primary);
    let state = t.primary.auth.state();
    for (name, more) in [
        ("cluster", r#","names":["dns.example.net"]"#),
        ("_companions", r#","staging":false"#),
    ] {
        state
            .put_managed(
                "certificate",
                name,
                &format!(r#"{{"name":"{name}","provider":"main","agree_terms":true{more}}}"#),
                None,
                None,
                crate::pipeline::unix_now(),
                "test",
            )
            .unwrap();
    }
    let src = &t.primary.src;
    let full =
        crate::managed::merge(&src.file_config.load(), &crate::managed::entries(state)).unwrap();
    src.unheld.store(Some(Arc::new(full.clone())));
    crate::upgrade_gate::HOLD.begin_with(&[Feature::CompanionCertificates]);
    let mut served = full;
    crate::upgrade_gate::HOLD.apply(&mut served);
    src.config.store(Arc::new(served));

    let root = sign_in(&t.primary, "root");
    let v = ok(
        &t.primary,
        &root,
        "GET",
        "/api/v1/certificates",
        Value::Null,
    )
    .await;
    let companions = (v["items"].as_array().unwrap().iter())
        .find(|e| e["name"] == "_companions")
        .unwrap();
    assert_eq!(companions["state"]["state"], "off", "{v}");
    assert!(companions["state"]["reason"].is_string(), "{v}");

    let uri = "/api/v1/certificates/cluster";
    let body = json!({ "provider": "main", "agree_terms": true, "enabled": false,
        "names": ["dns.example.net"] });
    let put = as_session(&t.primary, &root, "PUT", uri, body).await;
    let delete = as_session(&t.primary, &root, "DELETE", uri, Value::Null).await;
    crate::upgrade_gate::HOLD.clear();
    crate::upgrade_gate::forget_held();
    assert_eq!(put.0, StatusCode::OK, "{}", put.1);
    assert_eq!(delete.0, StatusCode::OK, "{}", delete.1);
    t.stop();
}

/// REQ: API-918, CLU-010 (design section 1) - when both entries are new and only `_companions` is refused,
/// the cluster's own are applied; both refusals are recorded together.
#[tokio::test]
async fn api_918_name_grants_only_companions_stays_held() {
    use wrendns_cluster::gate::Feature;
    let _turn = GATE.lock().await;
    let entries = "[[certificate]]\nname = \"cluster\"\nprovider = \"main\"\nagree_terms = true\nnames = [\"dns.example.net\"]\n\
        [[certificate]]\nname = \"_companions\"\nprovider = \"main\"\nagree_terms = true\nstaging = false\n";
    let full = crate::credential_tests::config(&format!("{PROVIDER}{entries}"));
    let mut old = own_features();
    old.retain(|f| f != "companion_certificates");
    let t = two(Some(old)).await;
    let primary = Some(t.nodes.primary.as_ref());

    let hold = crate::upgrade_gate::Hold::new();
    let mut served = full.clone();
    assert!(hold.at_start_for(&mut served, true, &[]));
    assert_eq!(served.certificate.len(), 0);
    assert!(hold.release(primary, "x"), "the cluster's own can go");
    let mut applied = full.clone();
    hold.apply(&mut applied);
    assert_eq!(applied.certificate.len(), 1);
    assert_eq!(applied.certificate[0].name.as_str(), "cluster");
    hold.finish();
    assert_eq!(hold.held_features(), [Feature::CompanionCertificates]);
    assert!(!hold.release(primary, "x"), "it waits");
    t.stop();

    let mut older = own_features();
    older.retain(|f| f != "companion_certificates" && f != "certificates");
    let t = two(Some(older)).await;
    let mut before = full.clone();
    before.certificate.clear();
    let why =
        crate::upgrade_gate::enforce_certificates(Some(t.nodes.primary.as_ref()), &before, &full)
            .unwrap_err();
    assert!(why.contains("certificates for companions"), "{why}");
    assert_eq!(why.matches("upgrade it first").count(), 2, "{why}");
    crate::upgrade_gate::forget_held();
    t.stop();
}

#[path = "separate_tests.rs"]
mod separate_address;
