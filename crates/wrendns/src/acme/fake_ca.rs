// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-903 (T36.10d) - a certificate authority on the loopback address, for tests: no test ever talks
//! to Let's Encrypt.
//!
//! It is strict where a real one is (RFC 8555, RFC 9773): every request is signed with the account's
//! key over its own URL, a nonce is good once, the proof has to be in the zone when the client says
//! it is, and the request for the certificate names exactly what was ordered. Only the account that a
//! certificate was ordered with may name it as replaced, and only that one or one that has proved
//! every name of it may revoke it. What it finds wrong is refused and kept in [`FakeCa::faults`]. It signs through an intermediate, from two roots: one that
//! the test calls public, and one for the staging service that nothing trusts.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse as _, Response};
use base64::prelude::{BASE64_URL_SAFE_NO_PAD as B64, Engine as _};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, IsCa, Issuer, KeyPair,
    SanType,
};
use rustls::RootCertStore;
use rustls::pki_types::CertificateSigningRequestDer;
use serde_json::{Value, json};
use wrendns_config::CertificateConfig;
use wrendns_config::certificate::Challenge;

use super::Ca;
use crate::dns_provider::RecordType;
use crate::dns_provider::fake::{self, FakeProvider};

const DAY: i64 = 86_400;

/// What a test can change of the authority's answers.
#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)] // independent switches, one for each fault
pub(crate) struct Knobs {
    /// The authority's clock (Unix seconds); 0 is the real one.
    pub(crate) now: i64,
    /// The next orders are refused with this (status, ACME error type, words).
    pub(crate) refuse: VecDeque<(u16, &'static str, String)>,
    /// The next nonces it gives are already used.
    pub(crate) stale_nonces: usize,
    /// How often an order says `processing` before the certificate is there.
    pub(crate) processing: usize,
    /// The renewal window it suggests; none: it has no renewal information.
    pub(crate) window: Option<(i64, i64)>,
    /// It signs for another key, for one name less, or with an end in the past.
    pub(crate) other_key: bool,
    pub(crate) fewer_names: bool,
    pub(crate) ended: bool,
    /// It signs from the root that nothing trusts, whatever was asked.
    pub(crate) untrusted: bool,
    /// Its certificates start at the moment they are signed, not an hour before.
    pub(crate) no_backdate: bool,
    /// How many days its certificates live; 0 is 90.
    pub(crate) days: i64,
    /// How many orders were asked for, refused ones included.
    pub(crate) asked: usize,
    /// How often it was told that a proof is ready.
    pub(crate) told: usize,
    /// The zone's name servers don't show the proof (the authority would see the same).
    pub(crate) hidden: bool,
    /// Names whose proof is a CNAME: where it leads.
    pub(crate) cname: HashMap<String, String>,
    /// The place it names for the end of an order, instead of its own.
    pub(crate) finalize_at: Option<String>,
    /// Asks for a proof of this name instead of the first one ordered.
    pub(crate) asks_about: Option<String>,
    /// An order takes over a proof that the account gave before, as Let's Encrypt does for a while.
    pub(crate) reuse: bool,
    /// It signs, and its answer to the request is lost.
    pub(crate) lost_answer: bool,
    /// The chain can't be downloaded.
    pub(crate) no_chain: bool,
}

#[derive(Debug, Clone)]
struct Authz {
    account: usize,
    domain: String,
    wildcard: bool,
    token: String,
    status: &'static str,
    error: Option<Value>,
}

#[derive(Debug, Clone)]
struct Order {
    account: usize,
    public: bool,
    names: Vec<String>,
    replaces: Option<String>,
    authz: Vec<usize>,
    status: &'static str,
    chain: String,
    left: usize,
}

/// A certificate it signed.
#[derive(Debug)]
struct Issued {
    account: usize,
    leaf: Vec<u8>,
    /// Its name in renewal information (RFC 9773).
    id: String,
    names: Vec<String>,
}

#[derive(Debug, Default)]
struct Inner {
    knobs: Knobs,
    nonces: HashSet<String>,
    made: u64,
    /// Account keys by number: the public point.
    accounts: Vec<Vec<u8>>,
    authz: Vec<Authz>,
    orders: Vec<Order>,
    issued: Vec<Issued>,
    /// The requests for a certificate as they came (DER).
    requests: Vec<Vec<u8>>,
    /// What was revoked: the certificate, the reason and the account that asked.
    revoked: Vec<(Vec<u8>, u64, usize)>,
    faults: Vec<String>,
}

struct Signer {
    root: rustls::pki_types::CertificateDer<'static>,
    middle: Issuer<'static, KeyPair>,
    middle_pem: String,
}

/// The authority.
pub(crate) struct FakeCa {
    addr: SocketAddr,
    zone: Arc<FakeProvider>,
    public: Signer,
    staging: Signer,
    inner: Mutex<Inner>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn signer(name: &str) -> Signer {
    let ca = |cn: &str| {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.distinguished_name.push(rcgen::DnType::CommonName, cn);
        p
    };
    let (root_key, middle_key) = (KeyPair::generate().unwrap(), KeyPair::generate().unwrap());
    let root = ca(&format!("{name} root"));
    let root_cert = root.self_signed(&root_key).unwrap();
    let root = Issuer::new(root, root_key);
    let middle = ca(&format!("{name} intermediate"));
    let middle_cert = middle.signed_by(&middle_key, &root).unwrap();
    Signer {
        root: root_cert.der().clone(),
        middle_pem: middle_cert.pem(),
        middle: Issuer::new(middle, middle_key),
    }
}

/// The authorities by the name of the DNS provider that proves for them: one for each test.
static CAS: Mutex<BTreeMap<String, Arc<FakeCa>>> = Mutex::new(BTreeMap::new());

fn of(provider: &str) -> Option<Arc<FakeCa>> {
    lock(&CAS).get(provider).cloned()
}

/// Starts an authority for the entries that prove through `provider` (a `fake…` one for `zone`).
pub(crate) async fn start(provider: &str, zone: &str) -> Arc<FakeCa> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let ca = Arc::new(FakeCa {
        addr: listener.local_addr().unwrap(),
        zone: fake::for_entry(provider, zone),
        public: signer("public"),
        staging: signer("staging"),
        inner: Mutex::new(Inner::default()),
    });
    lock(&CAS).insert(provider.to_owned(), Arc::clone(&ca));
    let app = axum::Router::new()
        .fallback(serve)
        .with_state(Arc::clone(&ca));
    tokio::spawn(async move { axum::serve(listener, app).await });
    ca
}

/// Also serves the entries that name `provider` (a delegated one).
pub(crate) fn also(provider: &str, ca: &Arc<FakeCa>) {
    lock(&CAS).insert(provider.to_owned(), Arc::clone(ca));
}

/// The authority of an entry; without one, an address that nothing answers.
pub(super) fn for_entry(e: &CertificateConfig) -> Ca {
    let Some(ca) = of(e.provider.as_str()) else {
        return super::nowhere();
    };
    Ca {
        staging: e.staging,
        directory: ca.url(if e.staging {
            "staging/dir"
        } else {
            "public/dir"
        }),
        roots: ca.roots(),
    }
}

/// What the zone's name servers show, for a fake provider.
pub(crate) fn shown(place: &Challenge, values: &[String]) -> Option<Result<(), String>> {
    if !fake::is_fake_name(&place.provider) {
        return None;
    }
    if of(&place.provider).is_some_and(|c| c.knobs().knobs.hidden) {
        return Some(Err("ns1.example.net do not show it".to_owned()));
    }
    let got = fake::for_entry(&place.provider, &place.zone)
        .get(&place.record, RecordType::Txt)
        .map(|s| s.values)
        .unwrap_or_default();
    Some(if values.iter().all(|v| got.contains(v)) {
        Ok(())
    } else {
        Err("it is not in the zone".to_owned())
    })
}

/// A request whose signature, nonce and URL are right.
struct Signed {
    account: Option<usize>,
    key: Vec<u8>,
    payload: Value,
}

type Refusal = (StatusCode, &'static str, String);

fn down(why: &str) -> Refusal {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "serverInternal",
        why.into(),
    )
}

fn malformed(why: impl Into<String>) -> Refusal {
    (StatusCode::BAD_REQUEST, "malformed", why.into())
}

impl FakeCa {
    fn url(&self, path: &str) -> String {
        format!("http://localhost:{}/{path}", self.addr.port())
    }

    fn knobs(&self) -> MutexGuard<'_, Inner> {
        lock(&self.inner)
    }

    pub(crate) fn set(&self, f: impl FnOnce(&mut Knobs)) {
        f(&mut self.knobs().knobs);
    }

    /// Everything a request got wrong.
    pub(crate) fn faults(&self) -> Vec<String> {
        self.knobs().faults.clone()
    }

    pub(crate) fn accounts(&self) -> usize {
        self.knobs().accounts.len()
    }

    /// The orders it accepted: the names of each, and what it replaces.
    pub(crate) fn orders(&self) -> Vec<(Vec<String>, Option<String>)> {
        let g = self.knobs();
        (g.orders.iter())
            .map(|o| (o.names.clone(), o.replaces.clone()))
            .collect()
    }

    /// Every certificate it signed (DER), in order.
    pub(crate) fn signed(&self) -> Vec<Vec<u8>> {
        self.knobs().issued.iter().map(|i| i.leaf.clone()).collect()
    }

    /// Every request for a certificate it signed (DER), as it came.
    pub(crate) fn requests(&self) -> Vec<Vec<u8>> {
        self.knobs().requests.clone()
    }

    /// Finishes the orders that still say `processing`.
    pub(crate) fn finish(&self) {
        for o in &mut self.knobs().orders {
            o.left = 0;
        }
    }

    /// What was revoked: each certificate and its reason.
    pub(crate) fn revoked(&self) -> Vec<(Vec<u8>, u64)> {
        let g = self.knobs();
        g.revoked.iter().map(|r| (r.0.clone(), r.1)).collect()
    }

    /// REQ: API-918 - RFC 8555 section 7.6: the account that ordered it, or one that has proved
    /// every name of it.
    fn revoke(&self, account: usize, p: &Value) -> Result<(), Refusal> {
        let leaf = B64
            .decode(p["certificate"].as_str().unwrap_or_default())
            .map_err(|e| malformed(e.to_string()))?;
        let mut g = self.knobs();
        let Some(found) = g.issued.iter().find(|i| i.leaf == leaf) else {
            return Err(malformed("not a certificate of this authority"));
        };
        let proved = |name: &String| {
            g.authz.iter().any(|a| {
                a.account == account
                    && a.status == "valid"
                    && a.wildcard == name.starts_with("*.")
                    && a.domain == name.trim_start_matches("*.")
            })
        };
        if found.account != account && !found.names.iter().all(proved) {
            return Err((
                StatusCode::FORBIDDEN,
                "unauthorized",
                "this account did not order it and has not proved its names".into(),
            ));
        }
        if g.revoked.iter().any(|r| r.0 == leaf) {
            return Err((StatusCode::BAD_REQUEST, "alreadyRevoked", "revoked".into()));
        }
        let reason = p["reason"].as_u64().unwrap_or_default();
        g.revoked.push((leaf, reason, account));
        Ok(())
    }

    /// The root that the test calls public.
    pub(crate) fn roots(&self) -> Arc<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots.add(self.public.root.clone()).unwrap();
        Arc::new(roots)
    }

    fn nonce(&self) -> String {
        let mut g = self.knobs();
        g.made += 1;
        let n = B64.encode(format!("nonce-{}", g.made));
        if g.knobs.stale_nonces > 0 {
            g.knobs.stale_nonces -= 1;
        } else {
            g.nonces.insert(n.clone());
        }
        n
    }

    fn clock(&self) -> i64 {
        match self.knobs().knobs.now {
            0 => super::unix_now(),
            n => n,
        }
    }

    /// RFC 8555 section 6: the signature, its header, the nonce and the URL.
    fn open(&self, uri: &Uri, body: &[u8]) -> Result<Signed, Refusal> {
        let jws: Value = serde_json::from_slice(body).map_err(|e| malformed(e.to_string()))?;
        let part = |k: &str| {
            let s = jws[k]
                .as_str()
                .ok_or_else(|| malformed(format!("no {k}")))?;
            let raw = B64.decode(s).map_err(|e| malformed(format!("{k}: {e}")))?;
            Ok::<_, Refusal>((s.to_owned(), raw))
        };
        let (protected, header) = part("protected")?;
        let (payload, content) = part("payload")?;
        let (_, signature) = part("signature")?;
        let h: Value = serde_json::from_slice(&header).map_err(|e| malformed(e.to_string()))?;
        if h["alg"] != "ES256" {
            return Err(malformed("alg is not ES256"));
        }
        if h["url"] != self.url(uri.path().trim_start_matches('/')) {
            return Err(malformed("the signed url is another one"));
        }
        let (account, key) = match (h.get("jwk"), h["kid"].as_str()) {
            (Some(j), None) => {
                let mut k = vec![4];
                for c in ["x", "y"] {
                    k.extend(B64.decode(j[c].as_str().unwrap_or_default()).unwrap());
                }
                (None, k)
            }
            (None, Some(kid)) => {
                let n = kid
                    .rsplit('/')
                    .next()
                    .and_then(|n| n.parse::<usize>().ok())
                    .ok_or_else(|| malformed("kid"))?;
                let k = self.knobs().accounts.get(n).cloned();
                (Some(n), k.ok_or_else(|| malformed("no such account"))?)
            }
            _ => return Err(malformed("not exactly one of jwk and kid")),
        };
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, &key)
            .verify(format!("{protected}.{payload}").as_bytes(), &signature)
            .map_err(|_| malformed("the signature is wrong"))?;
        if !self
            .knobs()
            .nonces
            .remove(h["nonce"].as_str().unwrap_or_default())
        {
            return Err((StatusCode::BAD_REQUEST, "badNonce", "used before".into()));
        }
        Ok(Signed {
            account,
            key,
            payload: if content.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&content).map_err(|e| malformed(e.to_string()))?
            },
        })
    }

    fn account(&self, key: Vec<u8>) -> (StatusCode, Vec<(&'static str, String)>, Value) {
        let mut g = self.knobs();
        let (status, n) = if let Some(n) = g.accounts.iter().position(|k| *k == key) {
            (StatusCode::OK, n)
        } else {
            g.accounts.push(key);
            (StatusCode::CREATED, g.accounts.len() - 1)
        };
        let at = self.url(&format!("acct/{n}"));
        (status, vec![("location", at)], json!({ "status": "valid" }))
    }

    fn new_order(&self, account: usize, public: bool, p: &Value) -> Result<usize, Refusal> {
        let mut g = self.knobs();
        g.knobs.asked += 1;
        if let Some((s, t, d)) = g.knobs.refuse.pop_front() {
            return Err((StatusCode::from_u16(s).unwrap(), t, d));
        }
        let names: Vec<String> = p["identifiers"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|i| i["type"] == "dns")
            .filter_map(|i| i["value"].as_str().map(str::to_owned))
            .collect();
        if names.is_empty() {
            return Err(malformed("no identifiers"));
        }
        if let Some(old) = p["replaces"].as_str()
            && g.issued.iter().any(|i| i.id == old && i.account != account)
        {
            return Err((
                StatusCode::FORBIDDEN,
                "unauthorized",
                "another account ordered the certificate that this one replaces".into(),
            ));
        }
        let mut authz = Vec::new();
        for n in &names {
            let n = g.knobs.asks_about.take().unwrap_or_else(|| n.clone());
            let proved = |a: &Authz| {
                a.account == account
                    && a.status == "valid"
                    && a.wildcard == n.starts_with("*.")
                    && a.domain == n.trim_start_matches("*.")
            };
            if g.knobs.reuse
                && let Some(at) = g.authz.iter().position(proved)
            {
                authz.push(at);
                continue;
            }
            let token = format!("token-{}-{}", g.orders.len(), g.authz.len());
            authz.push(g.authz.len());
            g.authz.push(Authz {
                account,
                wildcard: n.starts_with("*."),
                domain: n.trim_start_matches("*.").to_owned(),
                token,
                status: "pending",
                error: None,
            });
        }
        let left = g.knobs.processing;
        g.orders.push(Order {
            account,
            public,
            names,
            replaces: p["replaces"].as_str().map(str::to_owned),
            authz,
            status: "pending",
            chain: String::new(),
            left,
        });
        Ok(g.orders.len() - 1)
    }

    fn order(&self, n: usize) -> Value {
        let mut g = self.knobs();
        let finalize =
            (g.knobs.finalize_at.clone()).unwrap_or_else(|| self.url(&format!("finalize/{n}")));
        let states: Vec<_> = g.orders[n]
            .authz
            .iter()
            .map(|a| g.authz[*a].status)
            .collect();
        let o = &mut g.orders[n];
        if o.status == "pending" && states.iter().all(|s| *s == "valid") {
            o.status = "ready";
        }
        if states.contains(&"invalid") {
            o.status = "invalid";
        }
        if o.status == "processing" {
            if o.left == 0 {
                o.status = "valid";
            } else {
                o.left -= 1;
            }
        }
        let mut v = json!({
            "status": o.status,
            "identifiers": o.names.iter().map(|n| json!({"type": "dns", "value": n})).collect::<Vec<_>>(),
            "authorizations": o.authz.iter().map(|a| self.url(&format!("authz/{a}"))).collect::<Vec<_>>(),
            "finalize": finalize,
        });
        if let Some(r) = &o.replaces {
            v["replaces"] = json!(r);
        }
        if o.status == "valid" {
            v["certificate"] = json!(self.url(&format!("cert/{n}")));
        }
        v
    }

    fn authz(&self, n: usize) -> Value {
        let a = self.knobs().authz[n].clone();
        json!({
            "identifier": {"type": "dns", "value": a.domain},
            "status": a.status,
            "wildcard": a.wildcard,
            "challenges": [
                {"type": "http-01", "url": self.url("none"), "token": a.token, "status": "pending"},
                self.challenge(n, &a),
            ],
        })
    }

    fn challenge(&self, n: usize, a: &Authz) -> Value {
        let mut v = json!({
            "type": "dns-01", "url": self.url(&format!("chall/{n}")), "token": a.token, "status": a.status,
        });
        if let Some(e) = &a.error {
            v["error"] = e.clone();
        }
        v
    }

    /// Looks at the proof, as the zone has it now.
    fn prove(&self, n: usize, key: &[u8]) -> Value {
        let print = {
            let (x, y) = key[1..].split_at(32);
            let jwk = format!(
                r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
                B64.encode(x),
                B64.encode(y)
            );
            B64.encode(ring::digest::digest(&ring::digest::SHA256, jwk.as_bytes()))
        };
        let mut g = self.knobs();
        g.knobs.told += 1;
        let a = g.authz[n].clone();
        let want = B64.encode(ring::digest::digest(
            &ring::digest::SHA256,
            format!("{}.{print}", a.token).as_bytes(),
        ));
        let name = format!("_acme-challenge.{}", a.domain);
        let name = g.knobs.cname.get(&name).cloned().unwrap_or(name);
        let there = self
            .zone
            .get(&name, RecordType::Txt)
            .is_some_and(|s| s.values.contains(&want));
        if there {
            g.authz[n].status = "valid";
        } else {
            g.authz[n].status = "invalid";
            g.authz[n].error = Some(json!({
                "type": "urn:ietf:params:acme:error:unauthorized",
                "detail": format!("no matching TXT record at {name}"),
                "status": 403,
            }));
            g.faults.push(format!("no proof at {name}"));
        }
        let a = g.authz[n].clone();
        drop(g);
        self.challenge(n, &a)
    }

    fn finalize(&self, n: usize, p: &Value) -> Result<(), Refusal> {
        let now = self.clock();
        let mut g = self.knobs();
        let (names, public) = (g.orders[n].names.clone(), g.orders[n].public);
        if g.orders[n].status != "ready" {
            return Err((StatusCode::FORBIDDEN, "orderNotReady", "not ready".into()));
        }
        let der = B64
            .decode(p["csr"].as_str().unwrap_or_default())
            .map_err(|e| malformed(e.to_string()))?;
        let sent = CertificateSigningRequestDer::from(der.clone());
        let mut csr = CertificateSigningRequestParams::from_der(&sent)
            .map_err(|e| (StatusCode::BAD_REQUEST, "badCSR", e.to_string()))?;
        let mut asked: Vec<String> = (csr.params.subject_alt_names.iter())
            .map(|s| match s {
                SanType::DnsName(n) => n.to_string(),
                other => format!("{other:?}"),
            })
            .collect();
        asked.sort();
        let mut want = names;
        want.sort();
        if asked != want {
            return Err((
                StatusCode::BAD_REQUEST,
                "badCSR",
                format!("{asked:?} is not what was ordered, {want:?}"),
            ));
        }
        if g.knobs.fewer_names {
            csr.params.subject_alt_names.truncate(1);
        }
        let at = |s: i64| time::OffsetDateTime::from_unix_timestamp(s).unwrap();
        let back = if g.knobs.no_backdate { 0 } else { 3600 };
        csr.params.not_before = at(now - back - if g.knobs.ended { 90 * DAY } else { 0 });
        let days = if g.knobs.days == 0 { 90 } else { g.knobs.days };
        csr.params.not_after = at(now - 3600 + if g.knobs.ended { 0 } else { days * DAY });
        csr.params.use_authority_key_identifier_extension = true;
        let s = if public && !g.knobs.untrusted {
            &self.public
        } else {
            &self.staging
        };
        let cert = if g.knobs.other_key {
            csr.params
                .signed_by(&KeyPair::generate().unwrap(), &s.middle)
        } else {
            csr.signed_by(&s.middle)
        }
        .unwrap();
        let id = instant_acme::CertificateIdentifier::try_from(cert.der()).unwrap();
        let id = serde_json::to_value(&id).unwrap();
        let chain = format!("{}{}", cert.pem(), s.middle_pem);
        let issued = Issued {
            account: g.orders[n].account,
            leaf: cert.der().to_vec(),
            id: id.as_str().unwrap().to_owned(),
            names: g.orders[n].names.clone(),
        };
        g.issued.push(issued);
        g.requests.push(der);
        g.orders[n].chain = chain;
        g.orders[n].status = "processing";
        Ok(())
    }

    fn answer(&self, method: &Method, uri: &Uri, body: &[u8]) -> Result<Response, Refusal> {
        let path = uri.path().trim_start_matches('/');
        let (head, tail) = path.split_once('/').unwrap_or((path, ""));
        if method == Method::GET && tail == "dir" {
            let mut v = json!({
                "newNonce": self.url("nonce"),
                "newAccount": self.url("account"),
                "newOrder": self.url(&format!("{head}/order")),
                "revokeCert": self.url("revoke"),
            });
            if self.knobs().knobs.window.is_some() {
                v["renewalInfo"] = json!(self.url("ari"));
            }
            return Ok(axum::Json(v).into_response());
        }
        if method == Method::GET && head == "ari" {
            let (from, to) = self.knobs().knobs.window.ok_or_else(|| malformed("none"))?;
            let at = |s| {
                time::OffsetDateTime::from_unix_timestamp(s)
                    .unwrap()
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap()
            };
            let v = json!({"suggestedWindow": {"start": at(from), "end": at(to)}});
            return Ok(([("retry-after", "21600")], axum::Json(v)).into_response());
        }
        if path == "nonce" {
            return Ok(StatusCode::OK.into_response());
        }
        if method != Method::POST {
            return Err(malformed(format!("{method} {path}")));
        }
        let s = self.open(uri, body)?;
        if path == "account" {
            let (status, at, v) = self.account(s.key);
            return Ok((status, axum::response::AppendHeaders(at), axum::Json(v)).into_response());
        }
        let Some(account) = s.account else {
            return Err(malformed("signed without an account"));
        };
        if path == "revoke" {
            self.revoke(account, &s.payload)?;
            return Ok(StatusCode::OK.into_response());
        }
        if tail == "order" {
            let n = self.new_order(account, head == "public", &s.payload)?;
            return Ok((
                StatusCode::CREATED,
                [("location", self.url(&format!("order/{n}")))],
                axum::Json(self.order(n)),
            )
                .into_response());
        }
        let n: usize = tail.parse().map_err(|_| malformed("no such thing"))?;
        let v = match head {
            "order" => self.order(n),
            "authz" => self.authz(n),
            "chall" => self.prove(n, &s.key),
            "finalize" => {
                self.finalize(n, &s.payload)?;
                if self.knobs().knobs.lost_answer {
                    return Err(down("the answer is lost"));
                }
                self.order(n)
            }
            "cert" => {
                if self.knobs().knobs.no_chain {
                    return Err(down("no chain now"));
                }
                let pem = self.knobs().orders[n].chain.clone();
                return Ok(pem.into_response());
            }
            _ => return Err(malformed("no such thing")),
        };
        Ok(axum::Json(v).into_response())
    }
}

async fn serve(State(ca): State<Arc<FakeCa>>, method: Method, uri: Uri, body: Bytes) -> Response {
    let mut r = ca.answer(&method, &uri, &body).unwrap_or_else(|(s, t, d)| {
        if t == "malformed" || t == "badCSR" {
            ca.knobs().faults.push(format!("{method} {uri}: {t}: {d}"));
        }
        let v = json!({"type": format!("urn:ietf:params:acme:error:{t}"), "detail": d, "status": s.as_u16()});
        (s, axum::Json(v)).into_response()
    });
    if method != Method::GET {
        let n = ca.nonce();
        r.headers_mut().insert("replay-nonce", n.parse().unwrap());
    }
    r
}
