// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-918, CLD-903, CLU-015 (design `companion-certificates`, section 12) - a companion's certificate from the
//! approval to the revocation: the signed calls and the administrator's through the API, and the worker
//! against a fake authority and an in-memory DNS provider. Nothing here reaches Let's Encrypt or a DNS host.

#![allow(clippy::many_single_char_names)] // a home, a status and a body for each step

use wrendns_api::auth::Actor;

use super::*;
use crate::acme::Worker;
use crate::acme::fake_ca::{self, FakeCa};
use crate::dns_provider::fake::{self, FakeProvider};
use crate::dns_provider::{ProviderError, ProviderErrorKind, RecordSet, RecordType};
use crate::dns_provider_engine_tests::store_secret;
use crate::name_grants::issued::{self, ByName};
use crate::name_grants::{certificate, certificate_ops};

const HOUR: i64 = 3600;
const DAY: i64 = 86_400;
const GRANT: &str = "/api/v1/name-grants/films-app";
const APPROVE: &str = "/api/v1/name-grants/approve";
/// [`HOST`] after the home's domain changed.
const NEW: &str = "films.new.example.net";
const PROOF: &str = "_acme-challenge.films.home.example.net";

/// The node's settings with the DNS provider `fake-<slug>` and the entry `_companions`.
fn toml(slug: &str) -> String {
    format!(
        r#"
[[dns_provider]]
name = "fake-{slug}"
kind = "cloudflare"
zone = "example.net"
credential_ref = "cf"
dry_run = false
max_writes_per_minute = 60
max_writes_per_hour = 1000
[[certificate]]
name = "_companions"
provider = "fake-{slug}"
agree_terms = true
staging = false
"#
    )
}

struct Home {
    h: Harness,
    root: Session,
    w: Worker,
    ca: Arc<FakeCa>,
    fake: Arc<FakeProvider>,
    t0: i64,
}

async fn home_with(slug: &str, more: &str) -> Home {
    let (h, root) = node(&format!("{}{more}", toml(slug))).await;
    home_of(slug, h, root).await
}

async fn home_of(slug: &str, h: Harness, root: Session) -> Home {
    store_secret(&h).await;
    let provider = format!("fake-{slug}");
    Home {
        root,
        w: Worker::default(),
        ca: fake_ca::start(&provider, "example.net").await,
        fake: fake::for_entry(&provider, "example.net"),
        t0: i64::try_from(crate::pipeline::unix_now()).unwrap(),
        h,
    }
}

async fn home(slug: &str) -> Home {
    home_with(slug, "").await
}

/// A home whose node is the primary of a cluster.
async fn clustered(slug: &str) -> (Home, Arc<wrendns_cluster::net::Cluster>, tempfile::TempDir) {
    let (c, dir) = crate::secrets_api_tests::lone_primary("api");
    let h = harness_in(&format!("{SETTINGS}{}", toml(slug)), Some(Arc::clone(&c)));
    ready(&h);
    cluster::refresh_members(&h.src, 1).await;
    let root = sign_in(&h, "root");
    (home_of(slug, h, root).await, c, dir)
}

/// A certificate key of the companion's.
struct Key(rcgen::KeyPair);

impl Key {
    fn new() -> Self {
        Self(rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap())
    }

    fn der(&self, name: &str) -> Vec<u8> {
        let mut p = rcgen::CertificateParams::default();
        p.distinguished_name = rcgen::DistinguishedName::new();
        let len = u8::try_from(name.len()).unwrap();
        let names = [&[0x30, len + 2, 0x82, len], name.as_bytes()].concat();
        p.custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[2, 5, 29, 17],
                names,
            ));
        p.serialize_request(&self.0).unwrap().der().to_vec()
    }

    fn csr(&self, name: &str) -> String {
        proof::text(&self.der(name))
    }

    fn name(&self) -> String {
        crate::acme::csr::check(&self.der(HOST), HOST)
            .unwrap()
            .key()
    }
}

fn path_of(app: &App) -> String {
    format!("/api/v1/name-grants/{}/certificate", app.id)
}

impl Home {
    /// The worker's looks at `secs` after the start, until it has nothing to do.
    async fn at(&self, secs: i64) {
        self.ca.set(|k| k.now = self.t0 + secs);
        for _ in 0..4 {
            self.w.tick(&self.h.src, self.t0 + secs).await;
        }
    }

    /// One look.
    async fn once(&self, secs: i64) {
        self.ca.set(|k| k.now = self.t0 + secs);
        self.w.tick(&self.h.src, self.t0 + secs).await;
    }

    /// The companion's change limit starts again: the tests make more changes in a minute than a
    /// companion does.
    fn rest(&self) {
        self.h.src.name_grants.reset();
    }

    /// Approves `app` by its code; with a `port` it asks for a certificate, and `give` allows it.
    async fn approve(&self, app: &mut App, give: bool) -> Value {
        let window = "/api/v1/name-grants/window";
        ok(&self.h, &self.root, "POST", window, json!({})).await;
        let (_, code) = app.code(&self.h).await;
        let mut body =
            json!({ "code": code, "label": app.label, "replace": true, "sameApp": true });
        if app.reached.is_some() {
            body["separateAddress"] = json!(true);
        }
        if give {
            body["certificate"] = json!({ "allowed": true });
        }
        let v = ok(&self.h, &self.root, "POST", APPROVE, body).await;
        let (s, set) = app.put(&self.h).await;
        assert_eq!(s, StatusCode::OK, "{set}");
        v
    }

    /// An approved companion with the right.
    async fn films(&self) -> App {
        let mut app = App::new(1);
        app.port = Some(443);
        self.approve(&mut app, true).await;
        app
    }

    async fn send_key(&self, app: &mut App, key: &Key) -> (StatusCode, Value) {
        self.rest();
        let name = format!("{}.home.example.net", app.label);
        let body = json!({ "csr": key.csr(&name), "port": 443 });
        app.call(&self.h, "PUT", &path_of(app), &body).await
    }

    async fn asks(&self, app: &mut App, key: &Key) -> Value {
        let (s, v) = self.send_key(app, key).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v
    }

    async fn get(&self, app: &mut App) -> Value {
        let (s, v) = app.call(&self.h, "GET", &path_of(app), &Value::Null).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v
    }

    /// What the records answer says of the certificate.
    async fn told(&self, app: &mut App) -> Value {
        self.rest();
        let (s, v) = app.put(&self.h).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v["certificate"].clone()
    }

    async fn page(&self) -> Value {
        let v = ok(
            &self.h,
            &self.root,
            "GET",
            "/api/v1/name-grants",
            Value::Null,
        )
        .await;
        v["grants"][0]["certificate"].clone()
    }

    async fn act(&self, action: Value) -> (StatusCode, Value) {
        as_session(&self.h, &self.root, "POST", CERTIFICATE, action).await
    }

    async fn patch(&self, body: Value) -> (StatusCode, Value) {
        as_session(&self.h, &self.root, "PATCH", GRANT, body).await
    }

    async fn revoke(&self, name: &str) -> (StatusCode, Value) {
        as_session(&self.h, &self.root, "POST", REVOKE, json!({ "name": name })).await
    }

    /// The card's part about the companions.
    async fn card(&self) -> Value {
        ok(
            &self.h,
            &self.root,
            "GET",
            "/api/v1/certificates",
            Value::Null,
        )
        .await["companions"]
            .clone()
    }

    fn kept(&self) -> ByName {
        issued::of(self.h.auth.state(), HOST).unwrap()
    }

    fn change(&self, f: impl FnOnce(&mut ByName)) {
        issued::edit(self.h.auth.state(), HOST, self.t0, f).unwrap();
    }

    /// Changes the grant's row as it is stored.
    fn change_row(&self, f: impl FnOnce(&mut Row)) {
        let mut r = row(&self.h, "films-app").unwrap();
        f(&mut r);
        store::save(
            self.h.auth.state(),
            &[("films-app".to_owned(), r)],
            &[],
            1,
            "t",
        )
        .unwrap();
    }

    fn cert(&self) -> certificate::Certificate {
        row(&self.h, "films-app").unwrap().certificate.unwrap()
    }

    fn proof(&self) -> Option<RecordSet> {
        self.fake.get(PROOF, RecordType::Txt)
    }

    fn health(&self, secs: i64) -> Vec<(&'static str, String)> {
        let held = store::rows(self.h.auth.state()).unwrap();
        certificate::notices(&self.h.src, &held, self.t0 + secs)
            .into_iter()
            .map(|(code, _, text)| (code, text))
            .collect()
    }

    /// Changes the configuration in force and in the file, as an edit of the file does.
    async fn config(&self, f: impl Fn(&mut wrendns_config::Config)) {
        let mut c = (*self.h.src.file_config.load_full()).clone();
        f(&mut c);
        self.h.src.file_config.store(Arc::new(c));
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.h.src.reload.send(tx).await.unwrap();
        assert!(rx.await.unwrap());
    }

    fn leases(&self, at: &str, mac: &str) {
        let l = lease(at, mac, "box");
        self.h.src.pipeline.router_leases.store(Arc::new(l));
    }

    fn asked(&self) -> usize {
        let mut n = 0;
        self.ca.set(|k| n = k.asked);
        n
    }

    /// Runs one look and `f` beside it, once the first write (the trial) has arrived.
    async fn during<F: Future<Output = ()>>(&self, secs: i64, f: F) {
        let f = Box::pin(f);
        self.fake.set_latency(Duration::from_millis(60));
        let before = self.fake.writes();
        tokio::join!(Box::pin(self.once(secs)), async {
            while self.fake.writes() == before {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            f.await;
        });
        self.fake.set_latency(Duration::ZERO);
    }
}

/// `blob` as a primary of a build without certificates for companions publishes it.
fn as_an_older_build(blob: &[u8]) -> Vec<u8> {
    let none = crate::node_managed::encode(&[]);
    crate::node_managed::with_those_of(blob, &none, |e| e.kind == issued::KIND)
}

fn rows_in(blob: &[u8]) -> Vec<(String, ByName)> {
    issued::of_entries(&crate::node_managed::parse(blob).unwrap())
}

/// What a test breaks.
type Break = fn(&Home);

fn domain(d: &str) -> wrendns_config::SafeString {
    wrendns_config::SafeString::new(d).unwrap()
}

fn no() -> ProviderError {
    ProviderError::new(ProviderErrorKind::Forbidden, "secret words".to_owned())
}

/// The whole way: the box, the request, the order with the companion's own request, the fetch, and the
/// renewal with the same request. The same request again orders nothing, and no key is stored.
#[tokio::test]
async fn api_918_a_companion_gets_and_renews_its_certificate() {
    let r = home("cc-way").await;
    let mut app = App::new(1);
    app.port = Some(8443);
    let window = "/api/v1/name-grants/window";
    ok(&r.h, &r.root, "POST", window, json!({})).await;
    let (_, code) = app.code(&r.h).await;
    let m = json!({ "code": code });
    let v = ok(&r.h, &r.root, "POST", "/api/v1/name-grants/match", m).await;
    assert_eq!(
        v["certificate"],
        json!({ "name": HOST, "port": 8443, "setUp": true, "providers": ["fake-cc-way"] }),
        "{v}"
    );
    let a = json!({ "code": code, "label": "films", "certificate": { "allowed": true } });
    let v = ok(&r.h, &r.root, "POST", APPROVE, a).await;
    assert_eq!(v["certificate"]["allowed"], true, "{v}");
    assert_eq!(v["certificate"]["state"], "request_needed", "{v}");
    let (_, v) = app.put(&r.h).await;
    assert_eq!(
        v["certificate"],
        json!({ "state": "request_needed", "name": HOST })
    );

    let key = Key::new();
    let v = r.asks(&mut app, &key).await;
    assert_eq!(
        (&v["state"], &v["reason"]),
        (&json!("waiting"), &json!("queued"))
    );
    assert_eq!(v["askAgain"], 30);
    assert_eq!(v["requestKey"], json!(key.name()));
    // ECDSA signatures are random: the same request in other bytes.
    r.asks(&mut app, &key).await;
    let sent = r.cert().csr.unwrap().der;
    r.at(0).await;
    assert_eq!(r.ca.faults(), Vec::<String>::new());
    assert_eq!(r.ca.orders().len(), 1);
    assert_eq!(proof::text(&r.ca.requests()[0]), sent, "unchanged");
    assert_eq!(r.proof(), None, "the proof is taken away");
    let v = r.told(&mut app).await;
    assert_eq!(v["state"], "ready", "{v}");
    let leaf = v["leaf"].clone();
    assert_eq!(r.page().await["fetched"], Value::Null);
    let v = r.get(&mut app).await;
    assert_eq!((&v["leaf"], &v["chainKey"]), (&leaf, &json!(key.name())));
    assert_eq!(leaf, json!(issued::leaf_name(&r.ca.signed()[0])));
    assert!(v["chain"].as_str().unwrap().starts_with("-----BEGIN"));
    assert!(v.get("askAgain").is_none(), "{v}");
    let page = r.page().await;
    assert!(page["fetched"].is_string(), "{page}");
    assert_eq!(page["revocable"], true);
    r.asks(&mut app, &key).await;
    r.at(60).await;
    assert_eq!(r.ca.orders().len(), 1, "the same request orders nothing");
    let names: Vec<_> = r.h.src.secrets.status().secrets;
    assert!(names.iter().all(|s| !s.name.starts_with("cert.")), "no key");

    // Renewed with the stored request, and nobody had to be awake.
    r.at(61 * DAY).await;
    assert_eq!(r.ca.orders().len(), 2);
    assert_eq!(r.ca.requests()[0], r.ca.requests()[1]);
    assert_ne!(r.get(&mut app).await["leaf"], leaf);
    let card = r.card().await;
    assert_eq!(card["names"][0]["name"], HOST, "{card}");
    assert_eq!(card["names"][0]["grant"], "films-app");
    assert_eq!(card["names"][0]["state"], "valid");
    assert_eq!(card["maxOrders"], 20);
    assert!(
        card["account"].as_str().unwrap().contains("/acct/"),
        "{card}"
    );
    let log = r.h.audit_text();
    for a in [
        "name_grant.certificate films-app",
        "certificate_request",
        "certificate_issued",
    ] {
        assert!(log.contains(a), "{a}: {log}");
    }
}

/// Only the call's own word gives the right. A grant without it gets 403, and its page then offers the box;
/// giving it needs findings that were seen, and taking it ends everything but the names.
#[tokio::test]
async fn api_918_only_an_administrators_word_gives_the_right() {
    let r = home("cc-word").await;
    let mut app = App::new(1);
    // It didn't ask, so there is no box and nothing to give.
    let v = r.approve(&mut app, false).await;
    assert!(v.get("certificate").is_none(), "{v}");
    let (s, v) = r.patch(json!({ "certificate": { "allowed": true } })).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let key = Key::new();
    let (s, v) = r.send_key(&mut app, &key).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("name_certificate_not_granted"))
    );
    assert_eq!(v["reason"], Value::Null, "{v}");
    let page = r.page().await;
    assert_eq!(
        (&page["state"], &page["port"]),
        (&json!("off"), &json!(443))
    );
    assert_eq!(page["offer"]["name"], HOST, "{page}");
    assert!(app.put(&r.h).await.1.get("certificate").is_none());

    r.change_row(|w| w.find("new_machine", 1, "another MAC".to_owned()));
    let give = json!({ "certificate": { "allowed": true } });
    let (s, v) = r.patch(give).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(!r.cert().allowed);
    let (s, v) = r
        .patch(json!({ "certificate": { "allowed": true }, "seen": true }))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    r.asks(&mut app, &key).await;
    r.at(0).await;
    assert_eq!(r.get(&mut app).await["state"], "ready");

    let (s, v) = r
        .patch(json!({ "certificate": { "allowed": false } }))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["certificate"]["state"], "off", "{v}");
    assert_eq!(r.cert(), certificate::Certificate::asked(443));
    let (s, _) = app.call(&r.h, "GET", CERTIFICATE, &Value::Null).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(r.told(&mut app).await.is_null());
    assert!(answers(&r.h, HOST, HERE), "the names go on");
    r.at(70 * DAY).await;
    assert_eq!(r.ca.orders().len(), 1, "no renewal");
    assert!(r.ca.revoked().is_empty(), "it stays valid until its end");

    // Ticked for a companion that didn't ask: refused, and nothing is made.
    let mut other = App::new(2);
    let window = "/api/v1/name-grants/window";
    ok(&r.h, &r.root, "POST", window, json!({})).await;
    let (_, code) = other.code(&r.h).await;
    let a = json!({ "code": code, "label": "films", "replace": true, "certificate": { "allowed": true } });
    let (s, v) = as_session(&r.h, &r.root, "POST", APPROVE, a).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(app.put(&r.h).await.0, StatusCode::TOO_MANY_REQUESTS);
}

/// The box is off when the domain can't be public or no DNS provider covers it, and the API refuses too.
#[tokio::test]
async fn api_918_the_box_says_why_it_is_off() {
    let r = home("cc-off").await;
    let mut app = App::new(1);
    app.port = Some(443);
    r.approve(&mut app, false).await;
    for (zone, why) in [
        ("home.arpa", "domain_not_public"),
        ("films.lan", "domain_not_public"),
        ("home.example.org", "no_provider"),
    ] {
        r.config(|c| c.local.device_domain = Some(domain(zone)))
            .await;
        let page = r.page().await;
        assert_eq!(page["offer"]["blocked"], why, "{zone}: {page}");
        let (s, v) = r.patch(json!({ "certificate": { "allowed": true } })).await;
        assert_eq!((s, v["reason"].as_str()), (StatusCode::CONFLICT, Some(why)));
    }
    // Without the entry the right can be given: the request is kept, and the order follows.
    r.config(|c| {
        c.local.device_domain = Some(domain("home.example.net"));
        c.certificate[0].enabled = false;
    })
    .await;
    assert_eq!(r.page().await["offer"]["setUp"], false);
    let (s, _) = r.patch(json!({ "certificate": { "allowed": true } })).await;
    assert_eq!(s, StatusCode::OK);
    let v = r.asks(&mut app, &Key::new()).await;
    assert_eq!(
        (&v["reason"], &v["askAgain"]),
        (&json!("not_set_up"), &json!(3600))
    );
    r.at(0).await;
    assert_eq!(r.asked(), 0);
    let (s, v) = r.act(json!({ "action": "order" })).await;
    assert_eq!(
        (s, v["reason"].as_str()),
        (StatusCode::CONFLICT, Some("not_set_up"))
    );
    r.config(|c| c.certificate[0].enabled = true).await;
    r.at(0).await;
    assert_eq!(r.get(&mut app).await["state"], "ready");
}

/// Each refusal of a request has its reason, and leaves what is there.
#[tokio::test]
async fn api_918_a_request_that_breaks_a_rule_is_refused() {
    let r = home("cc-csr").await;
    let mut app = r.films().await;
    let key = Key::new();
    let mut wrong = key.der(HOST);
    let last = wrong.len() - 1;
    wrong[last] ^= 1;
    for (csr, reason) in [
        (key.csr("other.home.example.net"), "csr_form"),
        ("***".to_owned(), "csr_form"),
        (proof::text(&[0; 1100]), "csr_form"),
        (proof::text(&wrong), "csr_signature"),
    ] {
        let body = json!({ "csr": csr, "port": 443 });
        let (s, v) = app.call(&r.h, "PUT", CERTIFICATE, &body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!((&v["field"], &v["reason"]), (&json!("csr"), &json!(reason)));
    }
    r.change(|k| k.remember(&key.name()));
    let (_, v) = r.send_key(&mut app, &key).await;
    assert_eq!(v["reason"], "csr_key_revoked", "{v}");
    assert!(r.cert().csr.is_none());

    // The limit for changes is the one that the records have.
    r.rest();
    for n in 0..7 {
        let body = json!({ "csr": Key::new().csr(HOST), "port": 443 });
        let (s, v) = app.call(&r.h, "PUT", CERTIFICATE, &body).await;
        let limited = s == StatusCode::TOO_MANY_REQUESTS;
        assert_eq!(limited, n == 6, "{n}: {v}");
    }
}

/// REQ: section 11, threat 1 - a thief with the approval key moves the records and sends a request before the
/// companion calls again: it waits, whatever MAC it claims. So does one with another MAC at the confirmed
/// address, and one after a finding. The certificate in use is renewed meanwhile.
#[tokio::test]
async fn api_918_a_new_key_needs_the_confirmed_address() {
    for (n, mac) in [Some(MAC), None].into_iter().enumerate() {
        let r = home(&format!("cc-thief{n}")).await;
        let mut app = r.films().await;
        app.address = THERE.parse().unwrap();
        app.mac = mac;
        assert_eq!(app.put(&r.h).await.0, StatusCode::OK);
        let key = Key::new();
        let v = r.asks(&mut app, &key).await;
        assert_eq!(
            (&v["state"], &v["reason"]),
            (&json!("waiting"), &json!("admin"))
        );
        assert_eq!(v["waitingKey"], json!(key.name()));
        r.at(0).await;
        assert_eq!(r.asked(), 0);
        let page = r.page().await;
        assert_eq!(page["waitingKey"]["address"], THERE, "{page}");
        assert_eq!(r.health(0)[0].0, "companion_certificate_waiting");
        // It can't drop the companion's either.
        let (s, v) = app.call(&r.h, "DELETE", CERTIFICATE, &Value::Null).await;
        assert_eq!(
            (s, v["reason"].as_str()),
            (StatusCode::UNPROCESSABLE_ENTITY, Some("not_confirmed"))
        );
        // The companion is back at the approved address: its own key goes on without a question.
        app.address = HERE.parse().unwrap();
        app.mac = Some(MAC);
        r.rest();
        app.put(&r.h).await;
        r.change_row(|w| w.findings.clear());
        let own = Key::new();
        let v = r.asks(&mut app, &own).await;
        assert_eq!(v["reason"], "queued", "{v}");
        r.at(0).await;
        assert_eq!(r.get(&mut app).await["chainKey"], json!(own.name()));
    }

    let r = home("cc-mac").await;
    r.leases(HERE, MAC);
    let mut app = r.films().await;
    let first = Key::new();
    r.asks(&mut app, &first).await;
    r.at(0).await;
    app.mac = None;
    r.change_row(|w| w.mac = None);
    r.leases(HERE, OTHER_MAC);
    let second = Key::new();
    let v = r.asks(&mut app, &second).await;
    assert_eq!(v["state"], "ready", "the one in use goes on: {v}");
    assert_eq!(v["waitingKey"], json!(second.name()));
    // A key that has a certificate is never asked about.
    r.at(61 * DAY).await;
    assert_eq!(r.ca.orders().len(), 2);
    assert_eq!(r.cert().waiting.unwrap().key, second.name());

    // Allow names the key that the administrator saw.
    let third = Key::new();
    r.asks(&mut app, &third).await;
    let allow = |k: &Key| json!({ "action": "allow_key", "key": k.name() });
    let (s, v) = r.act(allow(&second)).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let (s, v) = r
        .act(json!({ "action": "refuse_key", "key": third.name() }))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = r.send_key(&mut app, &third).await;
    assert_eq!(v["reason"], "csr_key_refused", "{v}");
    let fourth = Key::new();
    r.asks(&mut app, &fourth).await;
    r.change_row(|w| w.find("in_use", 1, "two copies".to_owned()));
    let (s, v) = r.act(allow(&fourth)).await;
    assert_eq!(
        (s, v["reason"].as_str()),
        (StatusCode::CONFLICT, Some("findings"))
    );
    let (s, v) = r.patch(json!({ "seen": true })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = r.act(allow(&fourth)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    r.at(61 * DAY + 60).await;
    assert_eq!(r.cert().chain.unwrap().key, fourth.name());
    // The address with its MAC of now is confirmed from here.
    let v = r.asks(&mut app, &Key::new()).await;
    assert!(v.get("waitingKey").is_none(), "{v}");
}

/// A companion that moved with its data keeps its key: it is renewed and never asked. DELETE from the
/// approved address ends the certificate, and the right stays.
#[tokio::test]
async fn api_918_a_moved_companion_is_renewed_and_a_dropped_one_is_not() {
    let r = home("cc-moved").await;
    let mut app = r.films().await;
    let key = Key::new();
    r.asks(&mut app, &key).await;
    r.at(0).await;
    app.address = THERE.parse().unwrap();
    r.rest();
    assert_eq!(app.put(&r.h).await.0, StatusCode::OK);
    r.change_row(|w| w.find("new_machine", 1, "x".to_owned()));
    r.at(61 * DAY).await;
    assert_eq!(r.ca.orders().len(), 2);
    assert!(r.cert().waiting.is_none());

    app.address = HERE.parse().unwrap();
    r.rest();
    app.put(&r.h).await;
    let (s, v) = app.call(&r.h, "DELETE", CERTIFICATE, &Value::Null).await;
    assert_eq!(
        (s, v["state"].as_str()),
        (StatusCode::OK, Some("request_needed"))
    );
    assert!(v.get("chain").is_none(), "{v}");
    r.at(130 * DAY).await;
    assert_eq!(r.ca.orders().len(), 2, "no renewal");
    assert_eq!(r.ca.revoked(), []);
    assert!(r.h.audit_text().contains("certificate_dropped"));
}

/// REQ: API-917 (ADR-1243) - behind a container bridge the confirmed address is the confirmed pair.
#[tokio::test]
async fn api_918_a_companion_behind_a_bridge_has_a_confirmed_pair() {
    let r = home("cc-pair").await;
    let mut app = App::new(1);
    app.port = Some(443);
    app.reached = Some("10.20.0.41".parse().unwrap());
    app.mac = None;
    r.approve(&mut app, true).await;
    let key = Key::new();
    let v = r.asks(&mut app, &key).await;
    assert_eq!(v["reason"], "queued", "{v}");
    r.at(0).await;
    assert_eq!(r.get(&mut app).await["state"], "ready");
    // Another pair is no caller of these calls at all.
    app.address = THERE.parse().unwrap();
    let (s, v) = r.send_key(&mut app, &Key::new()).await;
    assert_eq!(
        (s, v["reason"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("not_the_pair"))
    );
    // Accepted by the administrator, it is the confirmed one.
    let (s, v) = app.put(&r.h).await;
    assert_eq!(
        (s, v["state"].as_str()),
        (StatusCode::OK, Some("waiting_for_admin"))
    );
    let a = json!({ "accept": true, "addresses": ["10.20.0.41"], "callsFrom": THERE });
    let uri = format!("{GRANT}/address");
    ok(&r.h, &r.root, "POST", &uri, a).await;
    let new = Key::new();
    let v = r.asks(&mut app, &new).await;
    assert_eq!(v["reason"], "queued", "{v}");
    r.at(60).await;
    assert_eq!(r.cert().chain.unwrap().key, new.name());
}

/// Whatever ends the wish before the request is sent: nothing is signed, and nothing stays in the zone.
#[tokio::test]
async fn api_918_what_changes_before_the_request_is_sent_signs_nothing() {
    for what in ["removed", "taken", "found", "changed", "dropped", "off"] {
        let r = home(&format!("cc-b-{what}")).await;
        let mut app = r.films().await;
        let (key, other) = (Key::new(), Key::new());
        r.asks(&mut app, &key).await;
        let mut again = App::new(1);
        again.issuer.clone_from(&app.issuer);
        again.instance.clone_from(&app.instance);
        again.counter = app.counter + 10;
        r.during(0, async {
            match what {
                "removed" => {
                    ok(&r.h, &r.root, "DELETE", GRANT, Value::Null).await;
                }
                "taken" => {
                    let off = json!({ "certificate": { "allowed": false } });
                    assert_eq!(r.patch(off).await.0, StatusCode::OK);
                }
                "found" => r.change_row(|w| w.find("in_use", 1, "x".to_owned())),
                "changed" => {
                    r.asks(&mut again, &other).await;
                }
                "dropped" => {
                    let (s, _) = again.call(&r.h, "DELETE", CERTIFICATE, &Value::Null).await;
                    assert_eq!(s, StatusCode::OK);
                }
                _ => r.config(|c| c.certificate[0].enabled = false).await,
            }
        })
        .await;
        assert_eq!(r.ca.signed().len(), 0, "{what}");
        assert_eq!(r.proof(), None, "{what}");
        assert!(r.kept().issued.is_empty(), "{what}");
        if what == "found" {
            assert_eq!(r.cert().waiting.unwrap().key, key.name());
            assert!(r.cert().csr.is_none());
        }
    }
}

/// After the request was sent the certificate is noted, and revoked when it isn't wanted any more.
#[tokio::test]
async fn api_918_what_changes_after_the_request_was_sent_is_revoked() {
    for what in ["removed", "taken", "found", "revoked"] {
        let r = home(&format!("cc-a-{what}")).await;
        let mut app = r.films().await;
        let key = Key::new();
        r.asks(&mut app, &key).await;
        r.ca.set(|k| k.processing = usize::MAX);
        tokio::join!(r.once(0), async {
            while r.ca.signed().is_empty() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            match what {
                "removed" => {
                    ok(&r.h, &r.root, "DELETE", GRANT, Value::Null).await;
                }
                "taken" => {
                    let off = json!({ "certificate": { "allowed": false } });
                    assert_eq!(r.patch(off).await.0, StatusCode::OK);
                }
                "found" => r.change_row(|w| w.find("in_use", 1, "x".to_owned())),
                _ => assert_eq!(r.revoke(HOST).await.0, StatusCode::OK),
            }
            r.ca.finish();
        });
        let signed = r.ca.signed()[0].clone();
        let kept = r.kept();
        assert_eq!(kept.issued[0].leaf, issued::leaf_name(&signed), "{what}");
        assert!(kept.issued[0].pending(), "{what}: {kept:?}");
        r.once(1).await;
        // 5: cessation of operation; 1: the key is a stolen one.
        let reason = if what == "revoked" { 1 } else { 5 };
        assert_eq!(r.ca.revoked(), [(signed, reason)], "{what}");
        assert_eq!(r.kept().sent, []);
        if let Some(w) = row(&r.h, "films-app") {
            assert!(w.certificate.unwrap().chain.is_none(), "{what}");
        }
    }
}

/// A chain that isn't what was asked for is not stored: it is revoked, and the next try waits a day.
#[tokio::test]
async fn api_918_a_chain_that_does_not_fit_is_revoked() {
    for what in ["key", "root"] {
        let r = home(&format!("cc-bad-{what}")).await;
        let mut app = r.films().await;
        r.asks(&mut app, &Key::new()).await;
        r.ca.set(|k| (k.other_key, k.untrusted) = (what == "key", what == "root"));
        r.once(0).await;
        assert!(r.cert().chain.is_none());
        let v = r.get(&mut app).await;
        assert_eq!(
            (&v["state"], &v["reason"]),
            (&json!("waiting"), &json!("failed"))
        );
        assert!(v["nextTry"].is_string(), "{v}");
        let said = v["detail"].as_str().unwrap();
        assert!(
            !said.contains("another key") && !said.contains("root"),
            "{said}"
        );
        assert!(
            r.page().await["detail"]
                .as_str()
                .unwrap()
                .contains("certificate")
        );
        r.at(60).await;
        assert_eq!(r.ca.revoked().len(), 1, "{what}");
        r.ca.set(|k| (k.other_key, k.untrusted) = (false, false));
        assert_eq!(r.ca.orders().len(), 1, "it waits");
        r.at(DAY + HOUR).await;
        assert_eq!(r.get(&mut app).await["state"], "ready");
    }
}

/// A certificate that was signed although the answer was lost is found again, also by a new primary, and
/// goes to the companion without a second order.
#[tokio::test]
async fn api_918_a_certificate_whose_answer_was_lost_is_found() {
    let r = home("cc-late").await;
    let mut app = r.films().await;
    let key = Key::new();
    r.asks(&mut app, &key).await;
    r.ca.set(|k| (k.lost_answer, k.processing) = (true, usize::MAX));
    r.once(0).await;
    assert_eq!(r.ca.signed().len(), 1);
    assert_eq!(r.kept().sent.len(), 1);
    assert_eq!(r.get(&mut app).await["reason"], "failed");
    r.ca.set(|k| (k.lost_answer, k.processing) = (false, 0));
    r.ca.finish();
    let mut r = r;
    r.w = Worker::default();
    r.at(600).await;
    let v = r.get(&mut app).await;
    assert_eq!(
        (&v["state"], &v["chainKey"]),
        (&json!("ready"), &json!(key.name()))
    );
    assert_eq!(r.ca.orders().len(), 1);
    assert!(r.kept().sent.is_empty() && r.kept().issued[0].kept);

    // The companion was removed meanwhile: it is revoked.
    let r = home("cc-late2").await;
    let mut app = r.films().await;
    r.asks(&mut app, &Key::new()).await;
    r.ca.set(|k| k.no_chain = true);
    r.once(0).await;
    ok(&r.h, &r.root, "DELETE", GRANT, Value::Null).await;
    r.ca.set(|k| k.no_chain = false);
    r.at(600).await;
    assert_eq!(r.ca.revoked().len(), 1);
}

/// REQ: section 4 - with a refused trial write nothing reaches the authority and nothing is counted. The
/// administrator reads the steps, the companion only that it waits.
#[tokio::test]
async fn api_918_a_refused_trial_write_orders_nothing() {
    let r = home("cc-dns").await;
    let mut app = r.films().await;
    r.asks(&mut app, &Key::new()).await;
    r.fake.fail_next_write(no());
    r.once(0).await;
    let refused = |r: &Home| (r.asked(), r.ca.accounts(), r.kept().orders.len());
    assert_eq!(refused(&r), (0, 0, 0));
    assert_eq!(r.proof(), None);
    let v = r.get(&mut app).await;
    assert_eq!(
        (&v["reason"], &v["askAgain"]),
        (&json!("dns"), &json!(3600))
    );
    for t in [&v.to_string(), &r.told(&mut app).await.to_string()] {
        assert!(
            !t.contains("_acme-challenge") && !t.contains("secret words"),
            "{t}"
        );
    }
    let page = r.page().await;
    let says = page["detail"].as_str().unwrap();
    assert!(
        says.contains("Nothing was ordered") && says.contains(PROOF),
        "{says}"
    );
    let h = r.health(0);
    assert_eq!(h[0].0, "companion_certificate_dns", "{h:?}");
    r.at(HOUR).await;
    assert_eq!(r.asked(), 0, "a day");
    // *Order now* skips the wait.
    let (s, v) = r.act(json!({ "action": "order" })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    r.at(HOUR).await;
    assert_eq!(r.get(&mut app).await["state"], "ready");
    assert_eq!(r.health(HOUR), []);

    // Each line of the table: when it is tried again, and whose health reason it is.
    let fails = |r: &Home, kind| {
        r.fake
            .fail_next_write(ProviderError::new(kind, "no".to_owned()));
    };
    let lines: [(&str, Break, i64, bool); 4] = [
        (
            "owned",
            |r| {
                r.fake.seed(RecordSet {
                    name: PROOF.to_owned(),
                    rtype: RecordType::Txt,
                    ttl: 60,
                    values: vec!["someone else's".to_owned()],
                });
            },
            DAY,
            true,
        ),
        (
            "auth",
            |r| {
                r.fake.fail_next(fake::unauthorized_quoting("x"));
            },
            HOUR,
            false,
        ),
        (
            "silent",
            |r| {
                let e = ProviderErrorKind::Unavailable;
                r.fake.fail_next(ProviderError::new(e, "no".to_owned()));
            },
            900,
            false,
        ),
        ("rejected", |_| (), DAY, true),
    ];
    for (what, breaks, wait, ours) in lines {
        let r = home(&format!("cc-t-{what}")).await;
        let mut app = r.films().await;
        r.asks(&mut app, &Key::new()).await;
        breaks(&r);
        if what == "rejected" {
            fails(&r, ProviderErrorKind::Rejected);
        }
        r.once(0).await;
        assert_eq!(refused(&r), (0, 0, 0), "{what}");
        assert_eq!(r.get(&mut app).await["reason"], "dns", "{what}");
        let n = issued::note(r.h.auth.state(), HOST);
        let late = n.next_try - r.t0 - wait;
        assert!((0..30).contains(&late), "{what}: {late}");
        assert_eq!(r.health(1).len(), usize::from(ours), "{what}");
        if what == "silent" {
            breaks(&r);
            r.once(1000).await;
            let n = issued::note(r.h.auth.state(), HOST);
            assert!(n.next_try - r.t0 - 1000 >= 1800, "it doubles");
        }
    }
}

/// A provider in dry run says to test it first, and one that asks to slow down only queues the order.
#[tokio::test]
async fn api_918_a_dry_run_and_a_limit_are_no_refusals() {
    let r = home("cc-dry").await;
    let mut app = r.films().await;
    r.asks(&mut app, &Key::new()).await;
    r.config(|c| c.dns_provider[0].dry_run = true).await;
    r.once(0).await;
    let page = r.page().await;
    assert_eq!(page["reason"], "dns", "{page}");
    assert!(
        page["detail"]
            .as_str()
            .unwrap()
            .contains("Test the DNS provider"),
        "{page}"
    );
    assert_eq!((r.fake.writes(), r.asked()), (0, 0));
    r.config(|c| c.dns_provider[0].dry_run = false).await;
    r.at(HOUR + 60).await;
    assert_eq!(r.get(&mut app).await["state"], "ready");

    let r = home("cc-slow").await;
    let mut app = r.films().await;
    r.asks(&mut app, &Key::new()).await;
    let e = ProviderErrorKind::RateLimited;
    r.fake
        .fail_next_write(ProviderError::new(e, "slow".to_owned()));
    r.once(0).await;
    assert_eq!(r.get(&mut app).await["reason"], "queued");
    assert_eq!(r.health(0), []);
    assert_eq!((r.asked(), r.kept().orders.len()), (0, 0));
    crate::dns_provider::engine::engine().advance(Duration::from_secs(60));
    r.at(120).await;
    assert_eq!(r.get(&mut app).await["state"], "ready");
}

/// A replaced grant passes nothing on: the new approval decides again. A change of the approval key that the
/// old key signed keeps the right.
#[tokio::test]
async fn api_918_a_new_approval_decides_again() {
    let r = home("cc-again").await;
    let mut app = r.films().await;
    r.asks(&mut app, &Key::new()).await;
    r.at(0).await;
    let mut new = App::new(3);
    new.issuer.clone_from(&app.issuer);
    new.instance.clone_from(&app.instance);
    let m = proof::new_key_message(&app.issuer, "films-app", &new.public(), app.counter + 1);
    let body =
        json!({ "publicKey": new.public(), "proof": proof::text(new.key.sign(&m).as_ref()) });
    let (s, v) = app.call(&r.h, "POST", &format!("{GRANT}/key"), &body).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    new.counter = app.counter;
    assert_eq!(r.get(&mut new).await["state"], "ready");
    // A changed key is something to look at before another request goes on.
    let v = r.asks(&mut new, &Key::new()).await;
    assert!(v["waitingKey"].is_string(), "{v}");

    let mut again = App::new(2);
    again.port = Some(8443);
    r.rest();
    r.approve(&mut again, false).await;
    assert_eq!(r.cert(), certificate::Certificate::asked(8443));
    r.at(61 * DAY).await;
    assert_eq!(r.ca.orders().len(), 1);
    // The old certificate is known by its name all the same.
    assert_eq!(r.page().await["revocable"], true);
}

/// The trial value never stays: not when the authority refuses the order, and not when the DNS provider's
/// answer to the proof was lost.
#[tokio::test]
async fn api_918_nothing_stays_in_the_zone() {
    let r = home("cc-stay").await;
    let mut app = r.films().await;
    r.asks(&mut app, &Key::new()).await;
    r.ca.set(|k| k.refuse.push_back((429, "rateLimited", "no".into())));
    r.once(0).await;
    assert_eq!((r.asked(), r.kept().orders.len()), (1, 1), "counted before");
    assert_eq!(r.proof(), None);
    assert_eq!(r.get(&mut app).await["reason"], "failed");

    // The proof was written, and its answer was lost: the trial's answer comes first.
    let r = home("cc-lost").await;
    let mut app = r.films().await;
    r.asks(&mut app, &Key::new()).await;
    let gone = || ProviderError::new(ProviderErrorKind::Timeout, "no answer".to_owned());
    r.during(0, async {
        while r.proof().is_none() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        r.fake.lose_next_answer(gone());
    })
    .await;
    assert_eq!(r.get(&mut app).await["state"], "ready");
    assert_eq!(r.proof(), None);

    // The trial's own answer is lost, and the companion is removed: it is taken away all the same.
    let r = home("cc-lost2").await;
    let mut app = r.films().await;
    r.asks(&mut app, &Key::new()).await;
    r.fake.lose_next_answer(gone());
    r.once(0).await;
    assert!(r.proof().is_some(), "for now");
    ok(&r.h, &r.root, "DELETE", GRANT, Value::Null).await;
    r.at(60).await;
    assert_eq!(r.proof(), None);
}

/// *Order now* during an order changes no record and starts no second one.
#[tokio::test]
async fn api_918_order_now_during_an_order_changes_nothing() {
    let r = home("cc-now").await;
    let mut app = r.films().await;
    r.asks(&mut app, &Key::new()).await;
    r.during(0, async {
        assert_eq!(r.page().await["state"], "ordering");
        let (s, v) = r.act(json!({ "action": "order" })).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["certificate"]["state"], "ordering", "{v}");
    })
    .await;
    // The trial, the proof, and the end of it.
    assert_eq!(r.fake.writes(), 3);
    r.at(1).await;
    assert_eq!(r.ca.orders().len(), 1);
    // It skips the wait, not the limits.
    for t in [2, 3] {
        let (s, v) = r.act(json!({ "action": "order" })).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        r.at(t).await;
    }
    assert_eq!(r.ca.orders().len(), 3);
    let (s, v) = r.act(json!({ "action": "order" })).await;
    assert_eq!(
        (s, v["reason"].as_str()),
        (StatusCode::CONFLICT, Some("limit"))
    );
}

/// The 4th order for a name waits, also after a removal and a new approval with another ID.
#[tokio::test]
async fn api_918_the_count_belongs_to_the_name() {
    let r = home("cc-count").await;
    let mut app = r.films().await;
    for t in 0..3 {
        r.asks(&mut app, &Key::new()).await;
        r.at(t).await;
    }
    assert_eq!(r.ca.orders().len(), 3);
    ok(&r.h, &r.root, "DELETE", GRANT, Value::Null).await;
    let mut other = App::new(2);
    other.id = "films-two";
    other.port = Some(443);
    r.rest();
    r.approve(&mut other, true).await;
    let v = r.asks(&mut other, &Key::new()).await;
    assert_eq!(
        (&v["state"], &v["reason"]),
        (&json!("waiting"), &json!("limit"))
    );
    r.at(10).await;
    assert_eq!(r.asked(), 3);
    r.at(8 * DAY).await;
    assert_eq!(r.ca.orders().len(), 4);

    // With 8 valid certificates nothing is ordered, whatever the week says.
    r.change(|k| {
        k.orders.clear();
        let one = k.issued[0].clone();
        for n in k.issued.len()..8 {
            let leaf = format!("sha256:{n}");
            k.issued.push(issued::Issued {
                leaf,
                ..one.clone()
            });
        }
    });
    let v = r.asks(&mut other, &Key::new()).await;
    assert_eq!(v["reason"], "limit", "{v}");
    r.at(9 * DAY).await;
    assert_eq!(r.ca.orders().len(), 4);
}

/// The cluster's entries go first and have their own count: with 20 orders for companions the 21st waits,
/// and the cluster's own is still ordered. Renewals go before new requests.
#[tokio::test]
async fn api_918_the_queue_and_the_limit_for_all() {
    let more = "[[certificate]]\nname = \"cluster\"\nnames = [\"dns.example.net\"]\nprovider = \"fake-cc-queue\"\nagree_terms = true\nstaging = false\n";
    let r = home_with("cc-queue", more).await;
    let mut app = r.films().await;
    r.asks(&mut app, &Key::new()).await;
    r.once(0).await;
    let names = || -> Vec<String> { r.ca.orders().into_iter().map(|o| o.0[0].clone()).collect() };
    assert_eq!(names(), ["dns.example.net", HOST]);

    let mut two = App::new(2);
    (two.id, two.label) = ("music-app", "music");
    two.address = THERE.parse().unwrap();
    two.port = Some(443);
    r.approve(&mut two, true).await;
    r.asks(&mut two, &Key::new()).await;
    // One companion at a look, and the renewal before the new request.
    r.config(|c| c.certificate[1].enabled = false).await;
    r.once(61 * DAY).await;
    assert_eq!(names()[2..], [HOST.to_owned()]);
    r.once(61 * DAY).await;
    assert_eq!(names()[3..], ["music.home.example.net".to_owned()]);

    let state = r.h.auth.state();
    let now = r.t0 + 61 * DAY;
    let full = json!({ "orders": vec![now; 20] }).to_string();
    let kind = crate::acme::orders::KIND;
    state
        .put_managed(kind, "_companions", &full, None, None, 1, "t")
        .unwrap();
    r.config(|c| c.certificate[1].enabled = true).await;
    r.asks(&mut two, &Key::new()).await;
    r.at(61 * DAY + 60).await;
    assert_eq!(names()[4..], ["dns.example.net".to_owned()]);
    // What the companion and the card read goes by the clock of now.
    let full = json!({ "orders": vec![r.t0; 20] }).to_string();
    state
        .put_managed(kind, "_companions", &full, None, None, 1, "t")
        .unwrap();
    let v = r.asks(&mut two, &Key::new()).await;
    assert_eq!(v["reason"], "limit", "{v}");
    assert_eq!(r.card().await["orders"], 20);
}

/// A new key's certificate takes the place of the old one, which is revoked a day after the companion
/// fetched the new one, without a question.
#[tokio::test]
async fn api_918_an_earlier_keys_certificate_is_revoked_a_day_after_the_fetch() {
    let r = home("cc-newkey").await;
    let mut app = r.films().await;
    let (old, new) = (Key::new(), Key::new());
    r.asks(&mut app, &old).await;
    r.at(0).await;
    r.get(&mut app).await;
    let v = r.asks(&mut app, &new).await;
    assert_eq!(v["state"], "waiting", "{v}");
    assert_eq!(
        v["chainKey"],
        json!(old.name()),
        "the old one stays available"
    );
    r.at(60).await;
    r.at(2 * DAY).await;
    assert!(r.ca.revoked().is_empty(), "not fetched yet");
    assert_eq!(r.get(&mut app).await["chainKey"], json!(new.name()));
    r.at(DAY / 2).await;
    assert_eq!(r.ca.revoked(), []);
    r.at(DAY + HOUR).await;
    assert_eq!(r.ca.revoked(), [(r.ca.signed()[0].clone(), 4)]);
    let (_, v) = r.send_key(&mut app, &old).await;
    assert_eq!(v["reason"], "csr_key_revoked", "{v}");
    assert_eq!(r.get(&mut app).await["state"], "ready");
}

/// *Revoke* is by name: every certificate, at once and until the authority has accepted, also after the
/// companion was removed. The companion reads `revoked` and makes a new key by itself.
#[tokio::test]
async fn api_918_revoke_takes_every_certificate_of_the_name() {
    let r = home("cc-revoke").await;
    assert_eq!(r.revoke(HOST).await.0, StatusCode::NOT_FOUND);
    let mut app = r.films().await;
    let key = Key::new();
    r.asks(&mut app, &key).await;
    r.at(0).await;
    r.act(json!({ "action": "order" })).await;
    r.at(1).await;
    assert_eq!(r.ca.signed().len(), 2);
    let dry = format!("{REVOKE}?dryRun=true");
    let v = ok(&r.h, &r.root, "POST", &dry, json!({ "name": HOST })).await;
    assert_eq!(
        (&v["certificates"], &v["dryRun"]),
        (&json!(2), &json!(true))
    );
    assert!(r.cert().chain.is_some());
    let (s, v) = r.revoke(HOST).await;
    assert_eq!((s, &v["certificates"]), (StatusCode::OK, &json!(2)));
    assert_eq!(r.page().await["beingRevoked"], true);
    assert_eq!(r.card().await["names"][0]["state"], "being_revoked");
    let v = r.told(&mut app).await;
    assert_eq!(v, json!({ "state": "revoked", "name": HOST }));
    r.at(2).await;
    let reasons: Vec<u64> = r.ca.revoked().iter().map(|r| r.1).collect();
    assert_eq!(reasons, [1, 1]);
    assert_eq!(r.card().await["names"][0]["state"], "revoked");
    let (_, v) = r.send_key(&mut app, &key).await;
    assert_eq!(v["reason"], "csr_key_revoked", "{v}");
    let v = r.asks(&mut app, &Key::new()).await;
    assert_eq!(v["state"], "waiting", "{v}");
    r.at(3).await;
    assert_eq!(r.get(&mut app).await["state"], "ready");

    // With the right taken away the reason stays, so that the companion stops using the key.
    r.revoke(HOST).await;
    r.patch(json!({ "certificate": { "allowed": false } }))
        .await;
    let (s, v) = app.call(&r.h, "GET", CERTIFICATE, &Value::Null).await;
    assert_eq!(
        (s, v["reason"].as_str()),
        (StatusCode::FORBIDDEN, Some("revoked"))
    );

    // Removed first, revoked later.
    let r = home("cc-revoke2").await;
    let mut app = r.films().await;
    r.asks(&mut app, &Key::new()).await;
    r.at(0).await;
    ok(&r.h, &r.root, "DELETE", GRANT, Value::Null).await;
    let card = r.card().await;
    assert_eq!(card["names"][0]["state"], "valid", "{card}");
    assert!(card["names"][0].get("grant").is_none(), "{card}");
    assert_eq!(r.revoke(HOST).await.0, StatusCode::OK);
    // The entry is gone too: the authority is asked until it answers, and health says when it is late.
    r.config(|c| c.certificate.clear()).await;
    assert!(certificate::View::of(&r.h.src).any());
    r.at(1).await;
    assert_eq!(
        r.ca.revoked().len(),
        0,
        "no authority without the entry in a test"
    );
    assert_eq!(r.health(2 * DAY)[0].0, "companion_certificate_overdue");
    r.config(|c| c.certificate = crate::credential_tests::config(&toml("cc-revoke2")).certificate)
        .await;
    r.at(HOUR + 10).await;
    assert_eq!(r.ca.revoked().len(), 1);
}

/// The home's domain changes: nothing is ordered for the old or the new name until an administrator allows
/// the new one, and then with a new key.
#[tokio::test]
async fn api_918_another_name_needs_an_administrator() {
    let r = home("cc-name").await;
    let mut app = r.films().await;
    r.asks(&mut app, &Key::new()).await;
    r.at(0).await;
    r.config(|c| c.local.device_domain = Some(domain("new.example.net")))
        .await;
    r.at(61 * DAY).await;
    assert_eq!(r.ca.orders().len(), 1);
    assert_eq!(r.page().await["newName"], NEW);
    let h = r.health(0);
    assert!(
        h.iter()
            .any(|(c, t)| *c == "companion_certificate_waiting" && t.contains(NEW))
    );
    let confirm = |n: &str| json!({ "action": "confirm_name", "name": n });
    assert_eq!(r.act(confirm(HOST)).await.0, StatusCode::CONFLICT);
    let (s, v) = r.act(confirm(NEW)).await;
    assert_eq!(
        (s, v["certificate"]["name"].as_str()),
        (StatusCode::OK, Some(NEW))
    );
    let v = r.told(&mut app).await;
    assert_eq!(v, json!({ "state": "request_needed", "name": NEW }));
    let key = Key::new();
    let body = json!({ "csr": key.csr(NEW), "port": 443 });
    let (s, v) = app.call(&r.h, "PUT", CERTIFICATE, &body).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    r.at(61 * DAY).await;
    assert_eq!(r.ca.orders()[1].0, [NEW.to_owned()]);
    assert!(r.h.audit_text().contains("certificate_name"));
}

/// 7 days of silence: no renewal, and the request and the chain stay. Its first call puts it in the queue.
#[tokio::test]
async fn api_918_a_silent_companion_is_not_renewed() {
    let r = home("cc-silent").await;
    let mut app = r.films().await;
    r.asks(&mut app, &Key::new()).await;
    r.at(0).await;
    r.change_row(|w| w.stopped = Some(Stopped::Silent));
    r.at(61 * DAY).await;
    assert_eq!(r.ca.orders().len(), 1);
    assert!(r.health(85 * DAY).is_empty(), "no fault");
    assert!(r.cert().chain.is_some());
    app.put(&r.h).await;
    r.at(61 * DAY).await;
    assert_eq!(r.ca.orders().len(), 2);
}

/// What health says of a renewal that fails, and of a chain that nobody fetches.
#[tokio::test]
async fn api_918_health_tells_what_is_late() {
    let r = home("cc-health").await;
    let mut app = r.films().await;
    r.asks(&mut app, &Key::new()).await;
    r.at(0).await;
    let codes = |secs| -> Vec<&str> { r.health(secs).into_iter().map(|h| h.0).collect() };
    assert_eq!(codes(2 * DAY), Vec::<&str>::new());
    assert_eq!(codes(3 * DAY + HOUR), ["companion_certificate_not_fetched"]);
    assert_eq!(r.page().await["notFetched"], Value::Null);
    r.get(&mut app).await;
    assert_eq!(codes(3 * DAY + HOUR), Vec::<&str>::new());
    r.ca.set(|k| {
        k.refuse
            .extend((0..9).map(|_| (403, "unauthorized", "not now".to_owned())));
    });
    r.at(60 * DAY).await;
    assert_eq!(codes(62 * DAY), ["companion_certificate_overdue"]);
    let last = r.health(84 * DAY);
    assert_eq!(last[0].0, "companion_certificate_expiring");
    assert!(last[0].1.contains("not now"), "{last:?}");
    let now = u64::try_from(r.t0 + 84 * DAY).unwrap();
    let reasons = upkeep::health_reasons(&r.h.src, now);
    let severe = (reasons.iter()).find(|h| h.code == "companion_certificate_expiring");
    assert_eq!(severe.unwrap().level, crate::health::SEVERE);
    assert!(r.h.audit_text().contains("certificate_failed"));
}

/// CLU-015 - a promoted node renews with the stored request and counts on; it finds an order that the former
/// primary couldn't finish. A pin forgets no revoked key.
#[tokio::test]
async fn api_918_a_new_primary_goes_on() {
    let old = home("cc-fail").await;
    let mut app = old.films().await;
    let key = Key::new();
    old.asks(&mut app, &key).await;
    old.at(0).await;
    old.act(json!({ "action": "order" })).await;
    old.at(1).await;
    let blob = crate::node_managed::export(old.h.auth.state());
    let text = String::from_utf8(blob.clone()).unwrap();
    assert!(!text.contains("PRIVATE"));

    let new = home("cc-fail").await;
    // The authority of before, which knows the certificates; the account key is a stored secret.
    let new = Home {
        ca: Arc::clone(&old.ca),
        t0: old.t0,
        ..new
    };
    fake_ca::also("fake-cc-fail", &old.ca);
    let pem = old.h.src.secrets.get_pem("acme.account").unwrap();
    let pem = zeroize::Zeroizing::new(pem.expose().to_owned());
    crate::acme::store::put_for_test(&new.h.src, pem).await;
    let dir = wrendns_cluster::node::dir_of(new.h.dir_path());
    std::fs::create_dir_all(&dir).unwrap();
    let state = new.h.dir_path().join("state.db");
    assert!(crate::node_managed::seed_once(&state, &dir, "x", &blob));
    new.config(|_| ()).await;
    assert_eq!(new.kept(), old.kept());
    new.at(2).await;
    assert_eq!(new.ca.orders().len(), 2, "nothing is due");
    new.at(61 * DAY).await;
    assert_eq!(new.ca.orders().len(), 3);
    assert_eq!(new.ca.accounts(), 1);
    assert_eq!(new.cert().chain.unwrap().key, key.name());

    // The row of a build without the feature: the right is gone, the names stay.
    let mut v = serde_json::to_value(row(&new.h, "films-app").unwrap()).unwrap();
    v.as_object_mut().unwrap().remove("certificate");
    assert!(
        serde_json::from_value::<Row>(v)
            .unwrap()
            .certificate
            .is_none()
    );

    // A pinned version keeps the rows of now.
    old.change(|k| k.remember("spki_sha256:gone"));
    let what = issued::For::Certificate;
    issued::count(old.h.auth.state(), "music.home.example.net", old.t0, what).unwrap();
    let now = crate::node_managed::export(old.h.auth.state());
    let pinned = crate::node_managed::with_rows_of_now(Some(blob), &now).unwrap();
    let rows = issued::of_entries(&crate::node_managed::parse(&pinned).unwrap());
    assert!(rows[0].1.revoked("spki_sha256:gone"));
    let counted = |blob: &[u8]| {
        let all = crate::node_managed::parse(blob).unwrap();
        let of_all = |e: &&crate::node_managed::Entry| e.name == "_companions";
        let row = all.iter().find(of_all).unwrap();
        (
            row.kind.clone(),
            row.body["orders"].as_array().unwrap().len(),
        )
    };
    let kind = crate::acme::orders::KIND.to_owned();
    assert_eq!(counted(&pinned), (kind, 3), "and the count for all");
}

/// A restore takes the right, the request and the chain. After the confirmation the box is offered again,
/// and the right leads to a new key. The new account names no certificate of the old one, and revokes one
/// only after it proved the name.
#[tokio::test]
async fn api_918_a_restored_node_begins_anew() {
    let r = home("cc-back").await;
    r.ca.set(|k| k.window = Some((r.t0 + 60 * DAY, r.t0 + 60 * DAY)));
    let mut app = r.films().await;
    let key = Key::new();
    r.asks(&mut app, &key).await;
    r.at(0).await;
    let db = r.h.dir_path().join("state.db");
    assert_eq!(
        store::mark_restored(&db, crate::pipeline::unix_now()),
        Ok(1)
    );
    crate::acme::restored::mark(r.h.dir_path()).unwrap();
    // A backup holds no account key.
    crate::acme::store::drop_account_for_test(&r.h.src).await;
    r.rest();
    assert_eq!(r.cert(), certificate::Certificate::asked(443));
    let give = json!({ "certificate": { "allowed": true } });
    assert_eq!(
        r.patch(give.clone()).await.0,
        StatusCode::CONFLICT,
        "on hold"
    );
    let c = "/api/v1/name-grants/confirm";
    ok(&r.h, &r.root, "POST", c, json!({ "ids": ["films-app"] })).await;
    assert_eq!(r.page().await["offer"]["name"], HOST);
    let (s, v) = r.patch(give).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let v = r.asks(&mut app, &Key::new()).await;
    assert_eq!(v["reason"], "restored", "{v}");
    r.at(10).await;
    assert_eq!(r.ca.orders().len(), 1);
    // *Revoke* is an administrator's yes too. The new account has to prove the name for it.
    assert_eq!(r.revoke(HOST).await.0, StatusCode::OK);
    r.at(20).await;
    assert_eq!(r.ca.accounts(), 2);
    assert_eq!(r.ca.revoked(), [(r.ca.signed()[0].clone(), 5)]);
    assert_eq!(r.ca.orders().len(), 2, "one order more, for the proof");
    assert_eq!(r.ca.signed().len(), 1, "and nothing was signed in it");
    assert_eq!(r.kept().orders.len(), 2, "it is counted");
    let v = r.asks(&mut app, &Key::new()).await;
    assert_eq!(v["reason"], "queued", "{v}");
    r.at(30).await;
    assert_eq!(
        r.ca.orders()[2].1,
        None,
        "nothing of the old account is named"
    );
    assert_eq!(r.get(&mut app).await["state"], "ready");
    assert_eq!(r.proof(), None);
    assert_eq!(r.ca.faults(), Vec::<String>::new());
}

/// REQ: CLD-919 - *Test* of the DNS provider knows that companions use it: a right for TXT records only is then
/// the right one.
#[tokio::test]
async fn api_918_test_of_a_provider_knows_the_companions() {
    let r = home("cc-test").await;
    let scope = crate::dns_provider::Scope {
        zone: "example.net".to_owned(),
        summary: "TXT records only".to_owned(),
        record_types: vec![RecordType::Txt],
        record_sets: None,
        broader_than_needed: true,
        notes: vec!["more than the node needs".to_owned()],
        txt_only: true,
    };
    r.fake.set_scope(scope);
    let test = "/api/v1/dns-providers/fake-cc-test/test";
    let see = async || {
        let v = ok(&r.h, &r.root, "POST", test, Value::Null).await;
        assert_eq!(v["ok"], true, "{v}");
        v["scope"].clone()
    };
    let v = see().await;
    assert_eq!(v["broaderThanNeeded"], false, "{v}");
    assert!(
        v["notes"][0].as_str().unwrap().contains("companions"),
        "{v}"
    );
    r.config(|c| c.certificate.clear()).await;
    let v = see().await;
    assert_eq!(v["broaderThanNeeded"], true, "{v}");
}

/// Without the authority's word the actions ask for a sign-in of the last 10 minutes, as every change of a
/// grant does.
#[tokio::test]
async fn api_918_the_actions_need_a_recent_sign_in() {
    let r = home("cc-reauth").await;
    let mut app = r.films().await;
    r.asks(&mut app, &Key::new()).await;
    let old = signed_in_at(&r.h, "root", crate::pipeline::unix_now() - 3600);
    for (method, uri, body) in [
        ("POST", CERTIFICATE, json!({ "action": "order" })),
        (
            "PATCH",
            GRANT,
            json!({ "certificate": { "allowed": true } }),
        ),
        ("POST", REVOKE, json!({ "name": HOST })),
    ] {
        let (s, v) = as_session(&r.h, &old, method, uri, body).await;
        assert_eq!(v["code"], "reauth_required", "{method} {uri}: {s} {v}");
    }
    let e = certificate_ops::revoke(&r.h.src, "x.example.net", false, &Actor::system("t")).await;
    assert_eq!(e.unwrap_err().code, Code::NotFound);
}

/// REQ: section 11, threat 11 - a key that was revoked after the backup was made comes back as one that the
/// companion used. After the restore it is judged as a new one: from an address that nobody confirmed it
/// waits. What another companion got says nothing either.
#[tokio::test]
async fn api_918_a_restore_brings_no_revoked_key_back() {
    let r = home("cc-stolen").await;
    let mut app = r.films().await;
    let key = Key::new();
    r.asks(&mut app, &key).await;
    r.at(0).await;
    assert!(r.kept().has_for("films-app", &key.name()));
    assert!(!r.kept().has_for("films-two", &key.name()));
    let db = r.h.dir_path().join("state.db");
    store::mark_restored(&db, crate::pipeline::unix_now()).unwrap();
    assert!(!r.kept().has_for("films-app", &key.name()));
    assert_eq!(r.kept().valid(r.t0).count(), 1, "it can still be revoked");
    r.rest();
    let c = "/api/v1/name-grants/confirm";
    ok(&r.h, &r.root, "POST", c, json!({ "ids": ["films-app"] })).await;
    let (s, v) = r.patch(json!({ "certificate": { "allowed": true } })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // The copied data volume has the approval key and the certificate's.
    app.address = THERE.parse().unwrap();
    assert_eq!(app.put(&r.h).await.0, StatusCode::OK);
    let v = r.asks(&mut app, &key).await;
    assert_eq!(
        (&v["state"], &v["reason"], &v["waitingKey"]),
        (&json!("waiting"), &json!("admin"), &json!(key.name()))
    );
    r.at(60).await;
    assert_eq!(r.ca.orders().len(), 1);
    // From the confirmed address it is ordered, and is the companion's own again.
    app.address = HERE.parse().unwrap();
    r.rest();
    app.put(&r.h).await;
    r.change_row(|w| {
        w.findings.clear();
        w.certificate.as_mut().unwrap().waiting = None;
    });
    let v = r.asks(&mut app, &key).await;
    assert_eq!(v["reason"], "queued", "{v}");
    r.at(120).await;
    assert_eq!(r.ca.orders().len(), 2);
    assert!(r.kept().has_for("films-app", &key.name()));
}

/// CLU-010, CLU-015 - a primary of an older build publishes no rows by host name. The next one of this build
/// brings back what it knew: what is to be revoked, and which keys were.
#[tokio::test]
async fn api_918_an_older_primary_makes_nobody_forget() {
    let old = home("cc-older").await;
    let mut app = old.films().await;
    let key = Key::new();
    old.asks(&mut app, &key).await;
    old.at(0).await;
    let used = crate::node_managed::export(old.h.auth.state());
    assert_eq!(old.revoke(HOST).await.0, StatusCode::OK);
    let marked = crate::node_managed::export(old.h.auth.state());

    let new = home("cc-older").await;
    let new = Home {
        ca: Arc::clone(&old.ca),
        t0: old.t0,
        ..new
    };
    fake_ca::also("fake-cc-older", &old.ca);
    let pem = old.h.src.secrets.get_pem("acme.account").unwrap();
    let pem = zeroize::Zeroizing::new(pem.expose().to_owned());
    crate::acme::store::put_for_test(&new.h.src, pem).await;
    let state = Arc::clone(new.h.auth.state());
    // A replica sees both versions, and then the older primary's.
    for blob in [&used, &marked, &as_an_older_build(&marked)] {
        issued::learn(&state, &rows_in(blob), new.t0).unwrap();
    }
    assert!(new.kept().issued.is_empty(), "a replica has no rows");
    let dir = wrendns_cluster::node::dir_of(new.h.dir_path());
    std::fs::create_dir_all(&dir).unwrap();
    let db = new.h.dir_path().join("state.db");
    let blob = as_an_older_build(&marked);
    assert_eq!(rows_in(&blob), []);
    assert!(crate::node_managed::seed_once(&db, &dir, "x", &blob));
    new.config(|_| ()).await;
    let kept = new.kept();
    assert!(kept.issued[0].pending() && kept.revoked(&key.name()));
    assert_eq!(kept.orders, old.kept().orders);
    new.at(1).await;
    assert_eq!(new.ca.revoked(), [(new.ca.signed()[0].clone(), 1)]);
    app.instance = "instance-001-0002".to_owned();
    let (_, v) = new.send_key(&mut app, &key).await;
    assert_eq!(v["reason"], "csr_key_revoked", "{v}");

    // A former primary keeps its own rows in the same way, and what it did meanwhile counts.
    crate::node_managed::clear_stale(&db, &dir);
    assert_eq!(new.kept().issued, []);
    assert!(crate::node_managed::seed_once(&db, &dir, "y", &blob));
    assert!(!new.kept().issued[0].pending(), "it is revoked");
    assert!(new.kept().revoked(&key.name()));

    // A node that knew nothing finds the certificate in use by its chain, so that it can be revoked.
    let third = home("cc-older").await;
    let third = Home {
        ca: Arc::clone(&old.ca),
        t0: old.t0,
        ..third
    };
    fake_ca::also("fake-cc-older", &old.ca);
    let dir = wrendns_cluster::node::dir_of(third.h.dir_path());
    std::fs::create_dir_all(&dir).unwrap();
    let db = third.h.dir_path().join("state.db");
    let blob = as_an_older_build(&used);
    assert!(crate::node_managed::seed_once(&db, &dir, "x", &blob));
    third.config(|_| ()).await;
    third.once(2).await;
    let kept = third.kept();
    assert_eq!(
        (kept.issued[0].leaf.as_str(), kept.issued[0].unsure),
        (third.cert().chain.unwrap().leaf.as_str(), true)
    );
    assert_eq!(third.page().await["revocable"], true);
}

/// Step 5 - when a signed certificate can't be noted its order stays, so it is found again.
#[tokio::test]
async fn api_918_a_certificate_that_cannot_be_noted_is_read_again() {
    let r = home("cc-unnoted").await;
    let mut app = r.films().await;
    let key = Key::new();
    r.asks(&mut app, &key).await;
    r.ca.set(|k| k.processing = usize::MAX);
    let state = Arc::clone(r.h.auth.state());
    let put = |body: &str| {
        state
            .put_managed(issued::KIND, HOST, body, None, None, 1, "t")
            .unwrap();
    };
    let mut good = String::new();
    tokio::join!(r.once(0), async {
        while r.ca.signed().is_empty() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        good = state.managed(issued::KIND).unwrap()[0].body.clone();
        put("damaged");
        r.ca.finish();
    });
    assert!(r.cert().chain.is_none());
    put(&good);
    assert_eq!((r.kept().sent.len(), r.kept().issued.len()), (1, 0));
    r.at(600).await;
    assert_eq!(r.get(&mut app).await["state"], "ready");
    assert_eq!(r.ca.orders().len(), 1);
    assert!(r.kept().sent.is_empty() && r.kept().issued[0].kept);
}

/// REQ: section 11, threat 1 - a caller at an address that nobody confirmed neither starts the day after which
/// the earlier key's certificate is revoked, nor hides that one was revoked.
#[tokio::test]
async fn api_918_a_thief_ends_and_hides_nothing() {
    let r = home("cc-hide").await;
    let mut app = r.films().await;
    let (old, new) = (Key::new(), Key::new());
    r.asks(&mut app, &old).await;
    r.at(0).await;
    r.asks(&mut app, &new).await;
    r.at(60).await;
    let move_to = async |app: &mut App, at: &str| {
        app.address = at.parse().unwrap();
        r.rest();
        assert_eq!(app.put(&r.h).await.0, StatusCode::OK);
    };
    move_to(&mut app, THERE).await;
    assert_eq!(r.get(&mut app).await["chainKey"], json!(new.name()));
    r.at(2 * DAY).await;
    assert_eq!(r.ca.revoked(), [], "the companion hasn't fetched it");
    move_to(&mut app, HERE).await;
    r.get(&mut app).await;
    r.at(2 * DAY + 60).await;
    assert_eq!(r.ca.revoked().len(), 1);

    r.revoke(HOST).await;
    move_to(&mut app, THERE).await;
    let v = r.asks(&mut app, &Key::new()).await;
    assert_eq!(v["state"], "waiting", "{v}");
    move_to(&mut app, HERE).await;
    assert_eq!(r.told(&mut app).await["state"], "revoked");
    assert_eq!(r.page().await["state"], "waiting", "for the administrator");
    // Its own new key goes on, and ends that.
    r.change_row(|w| w.findings.clear());
    let own = Key::new();
    let v = r.asks(&mut app, &own).await;
    assert_eq!(
        (&v["state"], &v["requestKey"]),
        (&json!("waiting"), &json!(own.name()))
    );
    assert!(!r.cert().is_revoked());
}

/// A companion whose first key was refused doesn't read that it should make another one. One at another
/// address isn't meant, and the refusal ends with the administrator's next yes.
#[tokio::test]
async fn api_918_a_refused_first_key_makes_no_other_one() {
    let r = home("cc-refuse").await;
    let mut app = r.films().await;
    app.address = THERE.parse().unwrap();
    app.put(&r.h).await;
    let key = Key::new();
    r.asks(&mut app, &key).await;
    let refuse = json!({ "action": "refuse_key", "key": key.name() });
    let (s, v) = r.act(refuse).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let v = &v["certificate"];
    assert_eq!(
        (&v["state"], &v["reason"]),
        (&json!("waiting"), &json!("admin"))
    );
    assert!(v["detail"].as_str().unwrap().contains("refused"), "{v}");
    let v = r.get(&mut app).await;
    assert_eq!(
        (&v["state"], &v["reason"]),
        (&json!("waiting"), &json!("admin"))
    );
    assert_eq!(r.told(&mut app).await["state"], "waiting");
    let (_, v) = r.send_key(&mut app, &key).await;
    assert_eq!(v["reason"], "csr_key_refused", "{v}");
    // The companion at the confirmed address.
    app.address = HERE.parse().unwrap();
    assert_eq!(r.told(&mut app).await["state"], "request_needed");
    // Its own administrator asks for another one, and this one is allowed.
    app.address = THERE.parse().unwrap();
    r.told(&mut app).await;
    r.change_row(|w| w.findings.clear());
    let other = Key::new();
    let v = r.asks(&mut app, &other).await;
    assert_eq!(v["waitingKey"], json!(other.name()), "{v}");
    let allow = json!({ "action": "allow_key", "key": other.name() });
    assert_eq!(r.act(allow).await.0, StatusCode::OK);
    let c = r.cert();
    assert_eq!((c.refused, c.refused_from), (None, None));
    r.at(0).await;
    assert_eq!(r.get(&mut app).await["state"], "ready");
}

/// REQ: section 4 - the card shows the address of the account whose key is stored now: not that of the backup,
/// and on a node that has only the key it is asked for, without an order.
#[tokio::test]
async fn api_918_the_accounts_address_is_the_one_of_now() {
    let more = "[[certificate]]\nname = \"cluster\"\nnames = [\"dns.example.net\"]\nprovider = \"fake-cc-acct\"\nagree_terms = true\nstaging = false\n";
    let r = home_with("cc-acct", more).await;
    r.at(0).await;
    let first = r.card().await["account"].clone();
    assert!(first.as_str().unwrap().contains("/acct/"), "{first}");
    // An upgraded node, or one that was a replica: the key is there, and no address.
    issued::forget_account(r.h.auth.state());
    assert_eq!(r.card().await["account"], Value::Null);
    r.once(HOUR).await;
    assert_eq!(r.card().await["account"], first);

    let db = r.h.dir_path().join("state.db");
    store::mark_restored(&db, crate::pipeline::unix_now()).unwrap();
    crate::acme::store::drop_account_for_test(&r.h.src).await;
    assert_eq!(r.card().await["account"], Value::Null);
    // The renewal window of the cluster's own certificate is asked for: with a new account.
    r.once(7 * HOUR).await;
    assert_eq!((r.ca.accounts(), r.ca.orders().len()), (2, 1));
    let second = r.card().await["account"].clone();
    assert!(second.is_string() && second != first, "{second}");
}

/// CLU-004 - a node that stops ordering in the middle of an order had no failure. A former primary keeps no
/// note of it, also when the order ends after its notes were cleared.
#[tokio::test]
async fn api_918_a_lost_role_is_no_failure() {
    use wrendns_cluster::node::Role;
    for what in ["write", "announce", "signed"] {
        for back in [true, false] {
            let (r, c, _dir) = clustered(&format!("cc-role-{what}-{back}")).await;
            let mut app = r.films().await;
            r.asks(&mut app, &Key::new()).await;
            let state = r.h.auth.state();
            let lose = || {
                c.set_role(Role::Replica, c.role().1).unwrap();
                issued::forget_notes(state);
            };
            match what {
                "write" => r.during(0, async { lose() }).await,
                "announce" => {
                    r.ca.set(|k| k.hidden = true);
                    r.during(0, async {
                        while r.ca.orders().is_empty() {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                        lose();
                        r.ca.set(|k| k.hidden = false);
                    })
                    .await;
                }
                _ => {
                    r.ca.set(|k| k.processing = usize::MAX);
                    tokio::join!(r.once(0), async {
                        while r.ca.signed().is_empty() {
                            tokio::time::sleep(Duration::from_millis(2)).await;
                        }
                        lose();
                        r.ca.finish();
                    });
                }
            }
            assert_eq!(r.ca.signed().len(), usize::from(what == "signed"), "{what}");
            assert_eq!(issued::noted(state), Vec::<String>::new(), "{what}");
            let log = r.h.audit_text();
            assert!(!log.contains("certificate_failed"), "{what}: {log}");
            if back {
                c.set_role(Role::Primary, c.role().1 + 1).unwrap();
                r.at(120).await;
                assert!(r.cert().chain.is_some(), "{what}");
                let n = issued::note(state, HOST);
                assert_eq!((n.failures, n.error), (0, None), "{what}");
                let orders = if what == "signed" { 1 } else { 2 };
                assert!(r.ca.orders().len() <= orders, "{what}");
            }
        }
    }
}

/// REQ: section 6 - with 8 valid certificates of an account that is gone, *Revoke* still proves the name: the
/// limit is for certificates, and that order gives none.
#[tokio::test]
async fn api_918_eight_certificates_of_another_account_can_be_revoked() {
    let r = home("cc-eight").await;
    let mut app = r.films().await;
    r.asks(&mut app, &Key::new()).await;
    r.at(0).await;
    r.change(|k| {
        let one = k.issued[0].clone();
        for n in 1..issued::VALID {
            let leaf = format!("sha256:{n}");
            k.issued.push(issued::Issued {
                leaf,
                ..one.clone()
            });
        }
    });
    crate::acme::store::drop_account_for_test(&r.h.src).await;
    assert_eq!(r.revoke(HOST).await.0, StatusCode::OK);
    r.at(10).await;
    assert_eq!(r.kept().valid(r.t0 + 10).count(), 0, "{:?}", r.kept());
    assert_eq!(r.ca.revoked().len(), 1);
    assert_eq!((r.ca.orders().len(), r.ca.signed().len()), (2, 1));
    // The other limits are for this order too.
    let state = r.h.auth.state();
    r.change(|k| k.orders = vec![r.t0; issued::PER_NAME]);
    let may = |what| issued::may(state, HOST, r.t0, what);
    assert!(may(issued::For::Proof).is_err() && may(issued::For::Certificate).is_err());
}

/// REQ: section 12 - the trial's answer was lost, the next trial only had to wait, and then the companion was
/// removed: the first value is taken away all the same.
#[tokio::test]
async fn api_918_a_trial_that_only_waits_forgets_no_value() {
    let r = home("cc-lost3").await;
    let mut app = r.films().await;
    r.asks(&mut app, &Key::new()).await;
    let e = |kind| ProviderError::new(kind, "no".to_owned());
    r.fake.lose_next_answer(e(ProviderErrorKind::Timeout));
    r.once(0).await;
    assert!(r.proof().is_some());
    r.fake.fail_next_write(e(ProviderErrorKind::RateLimited));
    r.once(1000).await;
    assert_eq!(r.asked(), 0);
    assert!(r.proof().is_some(), "for now");
    ok(&r.h, &r.root, "DELETE", GRANT, Value::Null).await;
    crate::dns_provider::engine::engine().advance(Duration::from_secs(60));
    r.at(1100).await;
    assert_eq!(r.proof(), None);
}
