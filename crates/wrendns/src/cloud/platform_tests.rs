// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-912, CLD-901, CLD-902, API-906, UPS-009, CLU-004 (T36.18, ADR-1062, ADR-1121 point 17)
//! — unit and integration tests for [`super::platform::PlatformService`]:
//!
//! * Unlinked first boot & unconfigured roots produce zero false health alarms.
//! * Hourly HTTPS refresh via `FetchClient` + mock `Resolve` (`UPS-009`) verifies
//!   `key-manifest.json` and `timestamp.json`, persists to `state.db`, and reloads across restarts.
//! * Revocation manifests fetched over HTTPS roll back compromised content streams, drop revoked
//!   timestamps, and transition entitlements into `RevokedBillingGrace` -> `Ended { KeyRevoked }`.
//! * Expired manifests (`platform_keys_expired`) and stale/withheld timestamps (`platform_stale`)
//!   persist across restarts and surface through `health::platform_reasons` and `CloudStatus`.
//! * Entitlement ingestion & evaluation (`ingest_entitlement_envelope`, `evaluate_entitlement`)
//!   enforce linked-only gating, billing/offline grace caps, tenant/cluster matching, and build
//!   self-contained signed companion bundles ready for `/api/v1/companions/self/entitlement`.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use base64::Engine as _;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tokio::sync::watch;
use wrendns_filter::fetch::{Client as FetchClient, Resolve};
use wrendns_platform::crypto::sha256_hex;
use wrendns_platform::{
    CONTENT_DOMAIN, ContentEnvelope, EndedReason, EntitlementStatement, EntitlementStatus,
    KeyAlgorithm, KeyManifest, MANIFEST_DOMAIN, MAX_TIMESTAMP_LIFETIME_SECS, ManifestKey,
    PlatformError, PlatformScope, RevokedKey, RootKeys, SignedEnvelope, SignedManifest,
    SignedTimestamp, StatementOutcome, TIMESTAMP_DOMAIN, TimestampStatement, canonical_json_of,
    domain_input,
};
use wrendns_store::state::State;
use wrendns_tunnel::entitlement::{EntitlementObject, EntitlementSet, TimestampObject};

use super::binding::{BindingFile, CloudState, LinkBinding, UnlinkMarker, UnlinkReason};
use super::identity::{Identity, NodeKind};
use super::platform::{
    ArrivedSet, ManifestIngestOutcome, PlatformService, SetReport, TimestampIngestOutcome,
};

const PLATFORM_HOST: &str = "platform.wrendns.test";
pub(super) const TENANT_A: &str = "0123456789abcdef0123456789abcdef";
const TENANT_B: &str = "fedcba9876543210fedcba9876543210";
pub(super) const CLUSTER_A: &str = "1122334455667788";
const CLUSTER_B: &str = "99aabbccddeeff00";
pub(super) const T0: u64 = 1_800_000_000;
const HOUR: u64 = 3_600;
pub(super) const DAY: u64 = 86_400;

pub(super) struct TestKeys {
    root_a: Ed25519KeyPair,
    root_b: Ed25519KeyPair,
    content_p256: EcdsaKeyPair,
    timestamp_p256: EcdsaKeyPair,
    entitlement_p256: EcdsaKeyPair,
    entitlement_p256_next: EcdsaKeyPair,
    release_ed: Ed25519KeyPair,
}

impl TestKeys {
    pub(super) fn generate() -> Self {
        let rng = SystemRandom::new();
        let gen_ed = || {
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
            Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
        };
        let gen_p256 = || {
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                .unwrap()
        };
        Self {
            root_a: gen_ed(),
            root_b: gen_ed(),
            content_p256: gen_p256(),
            timestamp_p256: gen_p256(),
            entitlement_p256: gen_p256(),
            entitlement_p256_next: gen_p256(),
            release_ed: gen_ed(),
        }
    }

    pub(super) fn roots(&self) -> RootKeys {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        a.copy_from_slice(self.root_a.public_key().as_ref());
        b.copy_from_slice(self.root_b.public_key().as_ref());
        RootKeys::from_raw(a, b)
    }

    fn default_manifest(&self, seq: u64, issued: u64, expires: u64) -> KeyManifest {
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        KeyManifest {
            seq,
            issued,
            expires,
            keys: vec![
                ManifestKey {
                    id: "release-1".into(),
                    alg: KeyAlgorithm::Ed25519,
                    public: b64(self.release_ed.public_key().as_ref()),
                    scopes: vec![PlatformScope::Release],
                    not_before: issued,
                    not_after: expires,
                },
                ManifestKey {
                    id: "content-1".into(),
                    alg: KeyAlgorithm::EcdsaP256,
                    public: b64(self.content_p256.public_key().as_ref()),
                    scopes: vec![PlatformScope::ClassMap, PlatformScope::Lists],
                    not_before: issued,
                    not_after: expires,
                },
                ManifestKey {
                    id: "ts-1".into(),
                    alg: KeyAlgorithm::EcdsaP256,
                    public: b64(self.timestamp_p256.public_key().as_ref()),
                    scopes: vec![PlatformScope::Timestamp],
                    not_before: issued,
                    not_after: expires,
                },
                ManifestKey {
                    id: "ent-1".into(),
                    alg: KeyAlgorithm::EcdsaP256,
                    public: b64(self.entitlement_p256.public_key().as_ref()),
                    scopes: vec![PlatformScope::Entitlement],
                    not_before: issued,
                    not_after: expires,
                },
                ManifestKey {
                    id: "ent-2".into(),
                    alg: KeyAlgorithm::EcdsaP256,
                    public: b64(self.entitlement_p256_next.public_key().as_ref()),
                    scopes: vec![PlatformScope::Entitlement],
                    not_before: issued,
                    not_after: expires,
                },
            ],
            revoked: Vec::new(),
        }
    }

    fn sign_manifest(&self, manifest: KeyManifest, use_root_b: bool) -> SignedManifest {
        let canonical = canonical_json_of(&manifest).unwrap();
        let input = domain_input(MANIFEST_DOMAIN, &canonical);
        let (key_id, sig) = if use_root_b {
            ("root-b".to_owned(), self.root_b.sign(&input))
        } else {
            ("root-a".to_owned(), self.root_a.sign(&input))
        };
        SignedManifest {
            manifest,
            key_id,
            signature: base64::engine::general_purpose::STANDARD.encode(sig.as_ref()),
        }
    }

    fn sign_timestamp(&self, statement: TimestampStatement, key_id: &str) -> SignedTimestamp {
        let rng = SystemRandom::new();
        let canonical = canonical_json_of(&statement).unwrap();
        let input = domain_input(TIMESTAMP_DOMAIN, &canonical);
        let sig = self.timestamp_p256.sign(&rng, &input).unwrap();
        SignedTimestamp {
            statement,
            key_id: key_id.to_owned(),
            signature: base64::engine::general_purpose::STANDARD.encode(sig.as_ref()),
        }
    }

    fn sign_content_envelope(
        envelope: ContentEnvelope,
        key_id: &str,
        key: &EcdsaKeyPair,
    ) -> SignedEnvelope {
        let rng = SystemRandom::new();
        let canonical = canonical_json_of(&envelope).unwrap();
        let input = domain_input(CONTENT_DOMAIN, &canonical);
        let sig = key.sign(&rng, &input).unwrap();
        SignedEnvelope {
            envelope,
            key_id: key_id.to_owned(),
            signature: base64::engine::general_purpose::STANDARD.encode(sig.as_ref()),
        }
    }
}

fn make_entitlement_bundle(
    key_id: &str,
    key: &EcdsaKeyPair,
    statement: &EntitlementStatement,
    issued: u64,
    env_expires: u64,
    stream: &str,
) -> (Vec<u8>, Vec<u8>) {
    let payload = canonical_json_of(statement).unwrap();
    let envelope = ContentEnvelope {
        scope: PlatformScope::Entitlement,
        tenant: statement.tenant.clone(),
        stream: stream.to_owned(),
        seq: statement.sequence,
        issued,
        expires: env_expires,
        sha256: sha256_hex(&payload),
        size: payload.len() as u64,
    };
    let signed = TestKeys::sign_content_envelope(envelope, key_id, key);
    let payload_b64 = base64::engine::general_purpose::STANDARD.encode(&payload);
    let bundled = serde_json::to_vec(&json!({
        "signed": signed,
        "payload": payload_b64,
    }))
    .unwrap();
    (bundled, payload)
}

struct LoopbackResolve;

impl Resolve for LoopbackResolve {
    fn resolve<'a>(
        &'a self,
        _host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>> {
        Box::pin(async { Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]) })
    }
}

#[derive(Clone)]
pub(super) struct MockReply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    delay: Duration,
}

impl MockReply {
    pub(super) fn ok_json(body: Vec<u8>) -> Self {
        Self {
            delay: Duration::ZERO,
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body,
        }
    }

    pub(super) fn status_only(status: u16) -> Self {
        Self {
            delay: Duration::ZERO,
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn redirect(location: &str) -> Self {
        Self {
            delay: Duration::ZERO,
            status: 302,
            headers: vec![("location".into(), location.to_owned())],
            body: Vec::new(),
        }
    }
}

#[derive(Clone)]
pub(super) struct MockRoutes {
    pub(super) manifest: MockReply,
    pub(super) timestamp: MockReply,
}

pub(super) struct MockPlatformServer {
    pub(super) base_url: String,
    root_der: CertificateDer<'static>,
    routes: Arc<Mutex<MockRoutes>>,
    paths_hit: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockPlatformServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockPlatformServer {
    pub(super) async fn start(initial: MockRoutes) -> Self {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec![PLATFORM_HOST.to_owned()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, PLATFORM_HOST);
        let cert = params.self_signed(&kp).unwrap();
        let root_der = cert.der().clone();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![root_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der())),
            )
            .unwrap();
        srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let routes = Arc::new(Mutex::new(initial));
        let paths_hit = Arc::new(Mutex::new(Vec::new()));

        let routes_bg = Arc::clone(&routes);
        let hits_bg = Arc::clone(&paths_hit);
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let routes = Arc::clone(&routes_bg);
                let hits = Arc::clone(&hits_bg);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let svc = hyper::service::service_fn(move |req: http::Request<Incoming>| {
                        let routes = Arc::clone(&routes);
                        let hits = Arc::clone(&hits);
                        async move {
                            let path = req.uri().path().to_owned();
                            hits.lock().unwrap().push(path.clone());
                            let reply = {
                                let r = routes.lock().unwrap();
                                match path.as_str() {
                                    "/platform/v1/key-manifest.json" => r.manifest.clone(),
                                    "/platform/v1/timestamp.json" => r.timestamp.clone(),
                                    _ => MockReply::status_only(404),
                                }
                            };
                            tokio::time::sleep(reply.delay).await;
                            let mut rb = http::Response::builder().status(reply.status);
                            for (k, v) in reply.headers {
                                rb = rb.header(k, v);
                            }
                            Ok::<_, Infallible>(rb.body(Body::from(reply.body)).unwrap())
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                });
            }
        });

        Self {
            base_url: format!("https://{PLATFORM_HOST}:{}/platform/v1/", addr.port()),
            root_der,
            routes,
            paths_hit,
            task,
        }
    }

    pub(super) fn http_client(&self) -> FetchClient {
        FetchClient::new(
            Arc::new(LoopbackResolve),
            std::slice::from_ref(&self.root_der),
        )
        .unwrap()
    }

    pub(super) fn set_routes(&self, next: MockRoutes) {
        *self.routes.lock().unwrap() = next;
    }

    pub(super) fn hit_count(&self) -> usize {
        self.paths_hit.lock().unwrap().len()
    }
}

#[tokio::test]
async fn cld_912_unlinked_first_boot_raises_no_health_reasons_and_unconfigured_is_idle() {
    // 1. Default production build before root ceremony (`RELEASE_ROOT_KEYS == None`).
    let prod = PlatformService::new_production();
    assert!(!prod.has_root_keys());
    assert_eq!(prod.health_reasons(false, T0), Vec::new());
    assert_eq!(prod.health_reasons(true, T0), Vec::new());
    let summary = prod.status_summary(false, T0);
    assert!(!summary.root_keys_configured);
    assert_eq!(summary.freshness, "unconfigured");
    assert_eq!(summary.active_keys, 0);
    assert_eq!(summary.entitlements_count, 0);
    let res = prod.refresh_once(T0).await;
    assert!(res.unconfigured);
    assert!(res.error.is_none());

    // 2. Configured root keys on an unlinked offline node on first boot: NO false alarms.
    let keys = TestKeys::generate();
    let svc = PlatformService::with_roots(
        Some(keys.roots()),
        "https://platform.wrendns.test/platform/v1/",
    )
    .unwrap();
    assert!(svc.has_root_keys());
    assert!(
        svc.health_reasons(false, T0).is_empty(),
        "unlinked offline node on first boot must never raise platform health reasons"
    );
    let unlinked_summary = svc.status_summary(false, T0);
    assert!(unlinked_summary.root_keys_configured);
    assert_eq!(unlinked_summary.freshness, "none");
    assert!(unlinked_summary.stale_reason.is_none());

    // 3. Linked node with root keys configured and no timestamp yet: raises `platform_stale`.
    let linked_reasons = svc.health_reasons(true, T0);
    assert_eq!(linked_reasons.len(), 1);
    assert_eq!(linked_reasons[0].0, "platform_stale");
    let health = crate::health::platform_reasons(linked_reasons);
    assert_eq!(health[0].level, crate::health::DEGRADED);
    assert_eq!(health[0].code, "platform_stale");
    assert_eq!(health[0].link.as_deref(), Some("#/settings?tab=cloud"));

    // Invalid base URLs (plain HTTP, IP literal, missing trailing slash) are refused.
    assert!(
        PlatformService::with_roots(Some(keys.roots()), "http://wrendns.com/platform/v1/").is_err()
    );
    assert!(
        PlatformService::with_roots(Some(keys.roots()), "https://127.0.0.1/platform/v1/").is_err()
    );
    assert!(
        PlatformService::with_roots(Some(keys.roots()), "https://wrendns.com/platform/v1").is_err()
    );
}

#[tokio::test]
async fn cld_912_ups_009_hourly_https_fetch_persists_to_state_db_and_reloads_across_restart() {
    let keys = TestKeys::generate();
    let manifest1 = keys.sign_manifest(keys.default_manifest(1, T0, T0 + 365 * DAY), false);
    let ts1 = keys.sign_timestamp(
        TimestampStatement {
            manifest_seq: 1,
            streams: BTreeMap::new(),
            issued: T0 + 60,
            expires: T0 + 60 + MAX_TIMESTAMP_LIFETIME_SECS,
        },
        "ts-1",
    );

    let srv = MockPlatformServer::start(MockRoutes {
        manifest: MockReply::ok_json(serde_json::to_vec(&manifest1).unwrap()),
        timestamp: MockReply::ok_json(serde_json::to_vec(&ts1).unwrap()),
    })
    .await;

    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("state.db");
    let store = Arc::new(State::open(&db_path).unwrap());

    let svc = PlatformService::with_roots(Some(keys.roots()), &srv.base_url).unwrap();
    svc.set_http_client(srv.http_client());
    svc.attach_store(Arc::clone(&store), T0 + 100).unwrap();

    // First hourly refresh fetches both key-manifest.json and timestamp.json over HTTPS.
    let r1 = svc.refresh_once(T0 + 120).await;
    assert!(!r1.unconfigured);
    assert!(r1.manifest_updated);
    assert!(r1.timestamp_updated);
    assert!(r1.error.is_none());
    assert_eq!(svc.health_reasons(true, T0 + 120), Vec::new());

    let s1 = svc.status_summary(true, T0 + 120);
    assert_eq!(s1.manifest_seq, Some(1));
    assert_eq!(s1.active_keys, 5);
    assert_eq!(s1.revoked_keys, 0);
    assert_eq!(s1.freshness, "fresh");
    assert_eq!(s1.last_fetch_unix, Some(T0 + 120));
    assert!(s1.last_error.is_none());

    // Second hourly refresh with identical steady-state documents succeeds with no rollback error.
    let r2 = svc.refresh_once(T0 + HOUR).await;
    assert!(!r2.manifest_updated);
    assert!(!r2.timestamp_updated);
    assert!(r2.error.is_none());

    // Simulate a full process restart from the same state.db.
    drop(svc);
    drop(store);
    let reopened = Arc::new(State::open(&db_path).unwrap());
    let restarted = PlatformService::with_roots(Some(keys.roots()), &srv.base_url).unwrap();
    restarted.attach_store(reopened, T0 + HOUR + 60).unwrap();

    let s2 = restarted.status_summary(true, T0 + HOUR + 60);
    assert_eq!(s2.manifest_seq, Some(1));
    assert_eq!(s2.active_keys, 5);
    assert_eq!(s2.freshness, "fresh");
    assert_eq!(s2.timestamp_issued, Some(T0 + 60));
    assert_eq!(restarted.clock_lower_bound(), Some(T0 + 60));
    assert_eq!(restarted.health_reasons(true, T0 + HOUR + 60), Vec::new());
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // full end-to-end revocation scenario across content, timestamp, entitlement, and restart
async fn cld_912_revocation_manifest_over_https_rolls_back_content_drops_timestamp_and_marks_entitlement()
 {
    let keys = TestKeys::generate();
    let manifest1 = keys.sign_manifest(keys.default_manifest(1, T0, T0 + 365 * DAY), false);
    let ts1 = keys.sign_timestamp(
        TimestampStatement {
            manifest_seq: 1,
            streams: BTreeMap::from([("class_map:default".to_owned(), 2)]),
            issued: T0 + 150,
            expires: T0 + 150 + MAX_TIMESTAMP_LIFETIME_SECS,
        },
        "ts-1",
    );

    let srv = MockPlatformServer::start(MockRoutes {
        manifest: MockReply::ok_json(serde_json::to_vec(&manifest1).unwrap()),
        timestamp: MockReply::ok_json(serde_json::to_vec(&ts1).unwrap()),
    })
    .await;

    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("state.db");
    let store = Arc::new(State::open(&db_path).unwrap());

    let svc = PlatformService::with_roots(Some(keys.roots()), &srv.base_url).unwrap();
    svc.set_http_client(srv.http_client());
    svc.attach_store(Arc::clone(&store), T0 + 160).unwrap();
    let _ = svc.refresh_once(T0 + 160).await;

    // Ingest class_map v1 (issued at T0 + 50) and v2 (issued at T0 + 250, after compromise).
    for (seq, issued, body) in [
        (1, T0 + 50, br#"{"v":1}"#.as_slice()),
        (2, T0 + 250, br#"{"v":2}"#.as_slice()),
    ] {
        let env = ContentEnvelope {
            scope: PlatformScope::ClassMap,
            tenant: "*".into(),
            stream: "class_map:default".into(),
            seq,
            issued,
            expires: issued + 30 * DAY,
            sha256: sha256_hex(body),
            size: body.len() as u64,
        };
        let signed = TestKeys::sign_content_envelope(env, "content-1", &keys.content_p256);
        let raw_signed = serde_json::to_vec(&signed).unwrap();
        svc.ingest_content_envelope(
            &PlatformScope::ClassMap,
            None,
            &raw_signed,
            body.to_vec(),
            issued + 10,
        )
        .unwrap();
    }

    // Ingest a companion entitlement signed by `ent-1`.
    let ent_stmt = EntitlementStatement {
        id: "ent-wrenhub-1".into(),
        scope: PlatformScope::Entitlement,
        tenant: TENANT_A.into(),
        clusters: Some(vec![CLUSTER_A.into()]),
        product: "wrenhub".into(),
        edition: "pro".into(),
        features: vec!["fleet".into()],
        limits: BTreeMap::from([("nodes".to_owned(), 25)]),
        not_after: T0 + 90 * DAY,
        billing_grace_days: 7,
        offline_grace_days: 30,
        sequence: 1,
    };
    let (bundle, _) = make_entitlement_bundle(
        "ent-1",
        &keys.entitlement_p256,
        &ent_stmt,
        T0 + 100,
        T0 + 90 * DAY,
        "entitlement:wrenhub",
    );
    svc.ingest_entitlement_envelope(TENANT_A, CLUSTER_A, &bundle, T0 + 260)
        .unwrap();

    // Publish manifest v2 revoking content-1 (compromised_after = T0 + 200), ts-1, and ent-1.
    let mut m2 = keys.default_manifest(2, T0 + 300, T0 + 365 * DAY);
    m2.revoked = vec![
        RevokedKey {
            id: "content-1".into(),
            compromised_after: T0 + 200,
        },
        RevokedKey {
            id: "ts-1".into(),
            compromised_after: T0 + 100,
        },
        RevokedKey {
            id: "ent-1".into(),
            // After the statement was signed, so it keeps the billing grace.
            compromised_after: T0 + 101,
        },
    ];
    let signed_m2 = keys.sign_manifest(m2, true); // signed by backup root-b!
    srv.set_routes(MockRoutes {
        manifest: MockReply::ok_json(serde_json::to_vec(&signed_m2).unwrap()),
        // Old timestamp still served -> must be rejected as KeyRevoked!
        timestamp: MockReply::ok_json(serde_json::to_vec(&ts1).unwrap()),
    });

    let r_rev = svc.refresh_once(T0 + 350).await;
    assert!(r_rev.manifest_updated);
    assert!(!r_rev.timestamp_updated);
    assert!(
        r_rev
            .error
            .as_deref()
            .is_some_and(|e| e.contains("revoked")),
        "expected revoked timestamp error, got {:?}",
        r_rev.error
    );

    // Held timestamp was dropped -> `platform_stale` is active.
    let reasons = svc.health_reasons(true, T0 + 350);
    assert!(reasons.iter().any(|(c, _)| *c == "platform_stale"));

    // Entitlement signed by revoked `ent-1` enters RevokedBillingGrace, then Ends after 7 days.
    let (grace_status, _) = svc.evaluate_entitlement(true, "wrenhub", T0 + 360);
    assert!(matches!(
        grace_status,
        EntitlementStatus::RevokedBillingGrace { days_left: 7 }
    ));
    let (ended_status, _) = svc.evaluate_entitlement(true, "wrenhub", T0 + 350 + 7 * DAY + 1);
    assert_eq!(
        ended_status,
        EntitlementStatus::Ended {
            reason: EndedReason::KeyRevoked
        }
    );

    // Verify revoked state survives restart from state.db.
    drop(svc);
    drop(store);
    let restarted = PlatformService::with_roots(Some(keys.roots()), &srv.base_url).unwrap();
    restarted
        .attach_store(Arc::new(State::open(&db_path).unwrap()), T0 + 360)
        .unwrap();
    let s_after = restarted.status_summary(true, T0 + 360);
    assert_eq!(s_after.manifest_seq, Some(2));
    assert_eq!(s_after.revoked_keys, 3);
    assert_eq!(s_after.active_keys, 2); // release-1 + ent-2 remain active
    assert_eq!(s_after.entitlements_count, 1);
    assert_eq!(s_after.entitlements[0].state, "revoked_billing_grace");
}

#[test]
fn cld_912_expired_manifest_and_stale_timestamp_persist_and_surface_health_reasons() {
    let keys = TestKeys::generate();
    let manifest_exp = T0 + 30 * DAY;
    let m1 = keys.sign_manifest(keys.default_manifest(1, T0, manifest_exp), false);
    let ts1 = keys.sign_timestamp(
        TimestampStatement {
            manifest_seq: 1,
            streams: BTreeMap::new(),
            issued: T0 + 100,
            expires: T0 + 100 + MAX_TIMESTAMP_LIFETIME_SECS,
        },
        "ts-1",
    );

    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("state.db");
    let store = Arc::new(State::open(&db_path).unwrap());

    let svc = PlatformService::with_roots(
        Some(keys.roots()),
        "https://platform.wrendns.test/platform/v1/",
    )
    .unwrap();
    svc.attach_store(Arc::clone(&store), T0 + 110).unwrap();

    assert!(matches!(
        svc.ingest_manifest_json(&serde_json::to_vec(&m1).unwrap(), T0 + 110)
            .unwrap(),
        ManifestIngestOutcome::Updated { seq: 1, .. }
    ));
    assert!(matches!(
        svc.ingest_timestamp_json(&serde_json::to_vec(&ts1).unwrap(), T0 + 110)
            .unwrap(),
        TimestampIngestOutcome::Updated {
            manifest_seq: 1,
            ..
        }
    ));

    // Fresh at T0 + 200.
    assert_eq!(svc.health_reasons(false, T0 + 200), Vec::new());

    // After 24h without a new timestamp: `platform_stale` fires, `platform_keys_expired` does not.
    let stale_time = T0 + 100 + MAX_TIMESTAMP_LIFETIME_SECS + 1;
    let codes_stale = svc.health_reason_codes(false, stale_time);
    assert_eq!(codes_stale, vec!["platform_stale"]);

    // After manifest expiry: BOTH `platform_keys_expired` and `platform_stale` fire as DEGRADED.
    let expired_time = manifest_exp + 10;
    let both_reasons = crate::health::platform_reasons(svc.health_reasons(false, expired_time));
    let codes: Vec<&str> = both_reasons.iter().map(|r| r.code.as_str()).collect();
    assert_eq!(codes, vec!["platform_keys_expired", "platform_stale"]);
    assert!(
        both_reasons
            .iter()
            .all(|r| r.level == crate::health::DEGRADED)
    );

    // Restart AFTER expiry: persisted expired manifest & timestamp MUST still reload and raise
    // both health reasons instead of silently vanishing.
    drop(svc);
    drop(store);
    let restarted = PlatformService::with_roots(
        Some(keys.roots()),
        "https://platform.wrendns.test/platform/v1/",
    )
    .unwrap();
    restarted
        .attach_store(Arc::new(State::open(&db_path).unwrap()), expired_time)
        .unwrap();
    assert_eq!(
        restarted.health_reason_codes(false, expired_time),
        vec!["platform_keys_expired", "platform_stale"]
    );
    let s = restarted.status_summary(false, expired_time);
    assert!(s.manifest_expired);
    assert_eq!(s.freshness, "stale");
    assert_eq!(s.stale_reason.as_deref(), Some("timestamp_expired"));

    // Tampered manifest in state.db is refused on startup (offline root signature re-verified).
    let tampered_store = Arc::new(State::open(&db_path).unwrap());
    let mut bad_m = m1;
    bad_m.manifest.seq = 999;
    tampered_store
        .meta_set(
            "platform.manifest",
            Some(&serde_json::to_string(&bad_m).unwrap()),
        )
        .unwrap();
    let restarted_tampered = PlatformService::with_roots(
        Some(keys.roots()),
        "https://platform.wrendns.test/platform/v1/",
    )
    .unwrap();
    restarted_tampered
        .attach_store(tampered_store, expired_time)
        .unwrap();
    assert_eq!(
        restarted_tampered
            .status_summary(false, expired_time)
            .manifest_seq,
        None
    );
}

#[tokio::test]
async fn cld_912_fetch_failures_and_redirects_never_crash_or_clear_last_good() {
    let keys = TestKeys::generate();
    let m2 = keys.sign_manifest(keys.default_manifest(2, T0, T0 + 365 * DAY), false);
    let ts2 = keys.sign_timestamp(
        TimestampStatement {
            manifest_seq: 2,
            streams: BTreeMap::new(),
            issued: T0 + 100,
            expires: T0 + 100 + MAX_TIMESTAMP_LIFETIME_SECS,
        },
        "ts-1",
    );

    let srv = MockPlatformServer::start(MockRoutes {
        manifest: MockReply::ok_json(serde_json::to_vec(&m2).unwrap()),
        timestamp: MockReply::ok_json(serde_json::to_vec(&ts2).unwrap()),
    })
    .await;

    let svc = PlatformService::with_roots(Some(keys.roots()), &srv.base_url).unwrap();
    svc.set_http_client(srv.http_client());
    let ok = svc.refresh_once(T0 + 120).await;
    assert!(ok.error.is_none());

    // 1. HTTP redirect is refused and last-good state stays intact.
    srv.set_routes(MockRoutes {
        manifest: MockReply::redirect("https://evil.example/manifest.json"),
        timestamp: MockReply::status_only(503),
    });
    let r_redir = svc.refresh_once(T0 + 200).await;
    assert!(
        r_redir
            .error
            .as_deref()
            .is_some_and(|e| e.contains("redirect") && e.contains("503")),
        "got {:?}",
        r_redir.error
    );
    assert_eq!(svc.status_summary(true, T0 + 200).manifest_seq, Some(2));
    assert_eq!(svc.health_reasons(true, T0 + 200), Vec::new());

    // 2. Rollback manifest (seq 1 < held seq 2) is refused and recorded as error.
    let m1 = keys.sign_manifest(keys.default_manifest(1, T0, T0 + 365 * DAY), false);
    srv.set_routes(MockRoutes {
        manifest: MockReply::ok_json(serde_json::to_vec(&m1).unwrap()),
        timestamp: MockReply::ok_json(serde_json::to_vec(&ts2).unwrap()),
    });
    let r_rb = svc.refresh_once(T0 + 300).await;
    assert!(
        r_rb.error
            .as_deref()
            .is_some_and(|e| e.contains("rollback")),
        "got {:?}",
        r_rb.error
    );
    assert_eq!(svc.status_summary(true, T0 + 300).manifest_seq, Some(2));
}

#[test]
#[allow(clippy::too_many_lines)] // full end-to-end entitlement ingest, rejections, grace caps, bundle, and restart
fn api_906_entitlement_ingest_evaluate_grace_and_companion_bundle_round_trip() {
    let keys = TestKeys::generate();
    let m1 = keys.sign_manifest(keys.default_manifest(1, T0, T0 + 365 * DAY), false);

    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("state.db");
    let store = Arc::new(State::open(&db_path).unwrap());

    let svc = PlatformService::with_roots(
        Some(keys.roots()),
        "https://platform.wrendns.test/platform/v1/",
    )
    .unwrap();
    svc.attach_store(Arc::clone(&store), T0 + 10).unwrap();
    svc.ingest_manifest_json(&serde_json::to_vec(&m1).unwrap(), T0 + 10)
        .unwrap();

    // Before any entitlement: linked -> NotLicensed; unlinked -> NeedsCloudLink.
    assert_eq!(
        svc.evaluate_entitlement(false, "wrenhub", T0 + 20),
        (EntitlementStatus::NeedsCloudLink, None)
    );
    svc.sync_cluster_link(Some((TENANT_A, CLUSTER_A)));
    assert_eq!(
        svc.evaluate_entitlement(true, "wrenhub", T0 + 20),
        (EntitlementStatus::NotLicensed, None)
    );

    // 1. Valid entitlement (bundled shape, oversized graces 90d/90d must cap at 7d/30d).
    let paid_end = T0 + 10 * DAY;
    let stmt1 = EntitlementStatement {
        id: "ent-wh-1".into(),
        scope: PlatformScope::Entitlement,
        tenant: TENANT_A.into(),
        clusters: Some(vec![CLUSTER_A.into()]),
        product: "wrenhub".into(),
        edition: "business".into(),
        features: vec!["audit".into(), "multi-cluster".into()],
        limits: BTreeMap::from([("seats".to_owned(), 10)]),
        not_after: paid_end,
        billing_grace_days: 90,
        offline_grace_days: 90,
        sequence: 1,
    };
    let (bundled, expected_payload) = make_entitlement_bundle(
        "ent-1",
        &keys.entitlement_p256,
        &stmt1,
        T0 + 20,
        paid_end + 30 * DAY,
        "entitlement:wrenhub",
    );
    let stored = svc
        .ingest_entitlement_envelope(TENANT_A, CLUSTER_A, &bundled, T0 + 30)
        .unwrap();
    assert_eq!(stored.statement.product, "wrenhub");

    // Unlinked cluster STILL refuses even when entitlement is stored!
    assert_eq!(
        svc.evaluate_entitlement(false, "wrenhub", T0 + 30),
        (EntitlementStatus::NeedsCloudLink, None)
    );

    // Linked cluster returns Licensed + self-contained companion bundle ready for WrenHub!
    let (status, bundle_bytes) = svc.evaluate_entitlement(true, "wrenhub", T0 + 30);
    assert!(matches!(
        status,
        EntitlementStatus::Licensed {
            days_left: 10,
            ref edition,
            ..
        } if edition == "business"
    ));
    let bundle_json: Value = serde_json::from_slice(&bundle_bytes.unwrap()).unwrap();
    assert_eq!(bundle_json["statement"]["product"], "wrenhub");
    assert_eq!(bundle_json["manifest"]["manifest"]["seq"], 1);
    let decoded_payload = base64::engine::general_purpose::STANDARD
        .decode(bundle_json["payload"].as_str().unwrap())
        .unwrap();
    assert_eq!(decoded_payload, expected_payload);
    assert_eq!(
        sha256_hex(&decoded_payload),
        bundle_json["signed"]["envelope"]["sha256"]
            .as_str()
            .unwrap()
    );

    // 2. Rejections: wrong tenant, wrong cluster, change assertion, unknown field, rollback.
    assert!(matches!(
        svc.ingest_entitlement_envelope(TENANT_B, CLUSTER_A, &bundled, T0 + 30),
        Err(PlatformError::TenantMismatch { .. })
    ));
    // Re-bind back to TENANT_A/CLUSTER_A (note tenant switch cleared previous entitlements).
    svc.ingest_entitlement_envelope(TENANT_A, CLUSTER_A, &bundled, T0 + 30)
        .unwrap();
    // REQ: CLD-912 (ADR-1249 point 17): kept, with a state of its own and no licence.
    svc.ingest_entitlement_envelope(TENANT_A, CLUSTER_B, &bundled, T0 + 30)
        .unwrap();
    assert_eq!(
        svc.evaluate_entitlement(true, "wrenhub", T0 + 30).0,
        EntitlementStatus::OtherClusters
    );
    // Re-ingest for CLUSTER_A, then the very same envelope again (ADR-1249: no fault, nothing
    // changes) & change assertion refusal.
    let first = svc
        .ingest_entitlement_envelope(TENANT_A, CLUSTER_A, &bundled, T0 + 30)
        .unwrap();
    assert_eq!(
        svc.ingest_entitlement_envelope(TENANT_A, CLUSTER_A, &bundled, T0 + 31),
        Ok(first)
    );
    let change_assertion =
        br#"{"authenticatorData":"abc","clientDataJSON":"def","payload":"e30="}"#;
    assert!(matches!(
        svc.ingest_entitlement_envelope(TENANT_A, CLUSTER_A, change_assertion, T0 + 31),
        Err(PlatformError::ChangeAssertionAsContent)
    ));
    let unknown_field = br#"{"signed":{},"payload":"e30=","extra":true}"#;
    assert!(matches!(
        svc.ingest_entitlement_envelope(TENANT_A, CLUSTER_A, unknown_field, T0 + 31),
        Err(PlatformError::JsonParse(_))
    ));

    // 3. Flat shape with JSON object payload for a second product (`cmdb-pro`, seq 2).
    let stmt2 = EntitlementStatement {
        id: "ent-cmdb-1".into(),
        scope: PlatformScope::Entitlement,
        tenant: TENANT_A.into(),
        clusters: None,
        product: "cmdb-pro".into(),
        edition: "standard".into(),
        features: Vec::new(),
        limits: BTreeMap::new(),
        not_after: paid_end,
        billing_grace_days: 5,
        offline_grace_days: 14,
        sequence: 2,
    };
    let payload2 = canonical_json_of(&stmt2).unwrap();
    let env2 = ContentEnvelope {
        scope: PlatformScope::Entitlement,
        tenant: TENANT_A.into(),
        stream: "entitlement:cmdb-pro".into(),
        seq: 2,
        issued: T0 + 25,
        expires: paid_end + 30 * DAY,
        sha256: sha256_hex(&payload2),
        size: payload2.len() as u64,
    };
    let signed2 = TestKeys::sign_content_envelope(env2, "ent-1", &keys.entitlement_p256);
    let flat_json = serde_json::to_vec(&json!({
        "envelope": signed2.envelope,
        "key_id": signed2.key_id,
        "signature": signed2.signature,
        "payload": serde_json::to_value(&stmt2).unwrap(),
    }))
    .unwrap();
    svc.ingest_entitlement_envelope(TENANT_A, CLUSTER_A, &flat_json, T0 + 35)
        .unwrap();
    assert_eq!(svc.status_summary(true, T0 + 35).entitlements_count, 2);

    // 4. Past `not_after` without newer timestamp -> OfflineGrace capped at 30 days.
    let (offline_grace, _) = svc.evaluate_entitlement(true, "wrenhub", paid_end + DAY);
    assert_eq!(
        offline_grace,
        EntitlementStatus::OfflineGrace { days_left: 29 }
    );
    let (offline_ended, _) = svc.evaluate_entitlement(true, "wrenhub", paid_end + 30 * DAY + 1);
    assert_eq!(
        offline_ended,
        EntitlementStatus::Ended {
            reason: EndedReason::OfflineGraceExpired
        }
    );

    // 5. Timestamp issued AFTER `not_after` naming same seq=1 -> BillingGrace capped at 7 days.
    let ts_after = keys.sign_timestamp(
        TimestampStatement {
            manifest_seq: 1,
            streams: BTreeMap::from([("entitlement:wrenhub".to_owned(), 1)]),
            issued: paid_end + 60,
            expires: paid_end + 60 + MAX_TIMESTAMP_LIFETIME_SECS,
        },
        "ts-1",
    );
    // REQ: API-906 (ADR-1244): no timestamp held, so the companion's bundle has no such field.
    let (_, without) = svc.evaluate_entitlement(true, "wrenhub", paid_end + 1);
    let without: serde_json::Value = serde_json::from_slice(&without.unwrap()).unwrap();
    assert!(without.get("timestamp").is_none());
    svc.ingest_tenant_timestamp_json(&serde_json::to_vec(&ts_after).unwrap(), paid_end + 120)
        .unwrap();
    // REQ: CLD-912 (ADR-1249 point 13): the tenant's timestamp counts for licences only.
    assert!(svc.clock_lower_bound() < Some(paid_end));
    let (billing_grace, _) = svc.evaluate_entitlement(true, "wrenhub", paid_end + DAY);
    assert_eq!(
        billing_grace,
        EntitlementStatus::BillingGrace { days_left: 6 }
    );
    let (billing_ended, _) = svc.evaluate_entitlement(true, "wrenhub", paid_end + 7 * DAY + 1);
    assert_eq!(
        billing_ended,
        EntitlementStatus::Ended {
            reason: EndedReason::BillingGraceExpired
        }
    );

    // 6. Persists across restart even after `not_after` passed!
    drop(svc);
    drop(store);
    let restarted = PlatformService::with_roots(
        Some(keys.roots()),
        "https://platform.wrendns.test/platform/v1/",
    )
    .unwrap();
    restarted
        .attach_store(Arc::new(State::open(&db_path).unwrap()), paid_end + DAY)
        .unwrap();
    assert_eq!(
        restarted
            .evaluate_entitlement(true, "wrenhub", paid_end + DAY)
            .0,
        EntitlementStatus::BillingGrace { days_left: 6 }
    );
    assert!(restarted.stored_entitlement("wrenhub").is_some());
    assert!(restarted.signed_manifest().is_some());
    // REQ: API-906 (ADR-1244): the signed timestamp is in the bundle as signed, after a restart.
    let (_, bundle) = restarted.evaluate_entitlement(true, "wrenhub", paid_end + DAY);
    let bundle: serde_json::Value = serde_json::from_slice(&bundle.unwrap()).unwrap();
    assert_eq!(
        bundle["timestamp"],
        serde_json::to_value(&ts_after).unwrap()
    );

    // Unlinking clears stored entitlements.
    restarted.sync_cluster_link(None);
    assert_eq!(
        restarted
            .status_summary(false, paid_end + DAY)
            .entitlements_count,
        0
    );
}

#[tokio::test]
async fn cld_912_cld_901_cloud_status_api_surfaces_platform_summary_and_health_reasons() {
    let tmp = tempfile::tempdir().unwrap();
    let mut src = crate::http::tests::sources_in(tmp.path());

    // Unlinked default build: platform summary present, zero false health reasons.
    let status_default = crate::cloud::api::build_status(Arc::new(src))
        .await
        .unwrap();
    assert!(!status_default.linked);
    assert_eq!(status_default.health_reasons, Vec::<String>::new());
    let p0 = status_default.platform.as_ref().unwrap();
    assert!(!p0.root_keys_configured);
    assert_eq!(p0.freshness, "unconfigured");

    // Populate Sources with a configured PlatformService holding an expired manifest.
    let keys = TestKeys::generate();
    let now = super::platform::unix_now();
    let m_issued = now.saturating_sub(40 * DAY);
    let m_expires = now.saturating_sub(10 * DAY);
    let signed_m = keys.sign_manifest(keys.default_manifest(3, m_issued, m_expires), false);

    let store = Arc::new(State::open(&tmp.path().join("state.db")).unwrap());
    store
        .meta_set(
            "platform.manifest",
            Some(&serde_json::to_string(&signed_m).unwrap()),
        )
        .unwrap();
    let platform = Arc::new(
        PlatformService::with_roots(
            Some(keys.roots()),
            "https://platform.wrendns.test/platform/v1/",
        )
        .unwrap(),
    );
    platform.attach_store(store, now).unwrap();

    src = crate::http::tests::sources_in(tmp.path());
    src.platform = platform;
    let status = crate::cloud::api::build_status(Arc::new(src))
        .await
        .unwrap();
    let p = status.platform.as_ref().unwrap();
    assert!(p.root_keys_configured);
    assert_eq!(p.manifest_seq, Some(3));
    assert!(p.manifest_expired);
    assert_eq!(p.freshness, "stale");
    assert!(
        status
            .health_reasons
            .iter()
            .any(|r| r == "platform_keys_expired")
    );
    assert!(status.health_reasons.iter().any(|r| r == "platform_stale"));
}

#[tokio::test]
async fn cld_912_clu_004_background_hourly_loop_fetches_and_shuts_down_cleanly() {
    let keys = TestKeys::generate();
    let now = super::platform::unix_now();
    let m1 = keys.sign_manifest(keys.default_manifest(1, now - 60, now + 365 * DAY), false);
    let ts1 = keys.sign_timestamp(
        TimestampStatement {
            manifest_seq: 1,
            streams: BTreeMap::new(),
            issued: now - 30,
            expires: now - 30 + MAX_TIMESTAMP_LIFETIME_SECS,
        },
        "ts-1",
    );

    let srv = MockPlatformServer::start(MockRoutes {
        manifest: MockReply::ok_json(serde_json::to_vec(&m1).unwrap()),
        timestamp: MockReply::ok_json(serde_json::to_vec(&ts1).unwrap()),
    })
    .await;

    let tmp = tempfile::tempdir().unwrap();
    let platform = Arc::new(
        PlatformService::with_roots(Some(keys.roots()), &srv.base_url)
            .unwrap()
            .with_refresh_interval(Duration::from_millis(40)),
    );
    platform.set_http_client(srv.http_client());
    platform
        .attach_store(
            Arc::new(State::open(&tmp.path().join("state.db")).unwrap()),
            now,
        )
        .unwrap();

    let mut src = crate::http::tests::sources_in(tmp.path());
    src.platform = Arc::clone(&platform);
    let sources = Arc::new(src);

    let (stop_tx, stop_rx) = watch::channel(false);
    let handle = Arc::clone(&platform).spawn_hourly_refresh(sources, stop_rx);

    // Wait for the state the loop's first HTTPS fetch cycle ends in. The manifest alone is not it:
    // the timestamp is fetched after it, and the status is "stale" until then.
    for _ in 0..50 {
        if platform.status_summary(false, now).freshness == "fresh" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(platform.status_summary(false, now).manifest_seq, Some(1));
    assert_eq!(platform.status_summary(false, now).freshness, "fresh");
    assert!(srv.hit_count() >= 2);

    // Shutdown cleanly via the watch channel.
    let _ = stop_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("background loop should exit on stop")
        .expect("background loop should not panic");
}

#[test]
fn cld_912_api_906_what_counts_again_is_still_bounded_after_a_restart() {
    let keys = TestKeys::generate();
    let manifest = |seq: u64, issued: u64, revoked: Vec<RevokedKey>| {
        let mut m = keys.default_manifest(seq, issued, T0 + 365 * DAY);
        m.revoked = revoked;
        serde_json::to_vec(&keys.sign_manifest(m, false)).unwrap()
    };
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("state.db");
    let service = || {
        let svc = PlatformService::with_roots(
            Some(keys.roots()),
            "https://platform.wrendns.test/platform/v1/",
        )
        .unwrap();
        svc.attach_store(Arc::new(State::open(&db_path).unwrap()), T0 + 40 * DAY)
            .unwrap();
        svc
    };
    let svc = service();
    svc.ingest_manifest_json(&manifest(1, T0, Vec::new()), T0 + 10)
        .unwrap();
    for (sequence, key, pair, issued) in [
        (1, "ent-1", &keys.entitlement_p256, T0 + 20),
        (2, "ent-2", &keys.entitlement_p256_next, T0 + 20 * DAY),
    ] {
        let statement = EntitlementStatement {
            id: format!("ent-wrenhub-{sequence}"),
            scope: PlatformScope::Entitlement,
            tenant: TENANT_A.into(),
            clusters: None,
            product: "wrenhub".into(),
            edition: "pro".into(),
            features: Vec::new(),
            limits: BTreeMap::new(),
            not_after: T0 + 200 * DAY,
            billing_grace_days: 7,
            offline_grace_days: 30,
            sequence,
        };
        let (bundle, _) = make_entitlement_bundle(
            key,
            pair,
            &statement,
            issued,
            T0 + 300 * DAY,
            "entitlement:wrenhub",
        );
        svc.ingest_entitlement_envelope(TENANT_A, CLUSTER_A, &bundle, issued + 10)
            .unwrap();
    }
    let seen = T0 + 30 * DAY;
    let revoked = vec![RevokedKey {
        id: "ent-2".into(),
        compromised_after: T0 + 10 * DAY,
    }];
    svc.ingest_manifest_json(&manifest(2, seen, revoked), seen)
        .unwrap();

    let ended = EntitlementStatus::Ended {
        reason: EndedReason::KeyRevoked,
    };
    assert_eq!(
        svc.evaluate_entitlement(true, "wrenhub", seen + 7 * DAY).0,
        ended
    );
    drop(svc);
    let restarted = service();
    assert_eq!(
        restarted
            .stored_entitlement("wrenhub")
            .map(|e| e.statement.sequence),
        Some(1)
    );
    assert_eq!(
        restarted
            .evaluate_entitlement(true, "wrenhub", seen + 7 * DAY)
            .0,
        ended
    );
}

/// Two statements of one product, the later of which ends the licence early.
#[test]
#[allow(clippy::too_many_lines)] // one stored state, damaged in each way
fn cld_912_an_unreadable_later_statement_never_lets_the_one_before_count() {
    let keys = TestKeys::generate();
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("state.db");
    let open = || Arc::new(State::open(&db_path).unwrap());
    let service = |store: Arc<State>| {
        let svc = PlatformService::with_roots(
            Some(keys.roots()),
            "https://platform.wrendns.test/platform/v1/",
        )
        .unwrap();
        svc.attach_store(store, T0 + 40 * DAY).unwrap();
        svc
    };
    let bundle = |sequence: u64, not_after: u64| {
        let statement = EntitlementStatement {
            id: format!("ent-wrenhub-{sequence}"),
            scope: PlatformScope::Entitlement,
            tenant: TENANT_A.into(),
            clusters: None,
            product: "wrenhub".into(),
            edition: "pro".into(),
            features: Vec::new(),
            limits: BTreeMap::new(),
            not_after,
            billing_grace_days: 7,
            offline_grace_days: 30,
            sequence,
        };
        make_entitlement_bundle(
            "ent-1",
            &keys.entitlement_p256,
            &statement,
            T0 + sequence,
            T0 + 300 * DAY,
            "entitlement:wrenhub",
        )
        .0
    };
    let other_product = || {
        let statement = EntitlementStatement {
            id: "ent-wrencinema-1".into(),
            scope: PlatformScope::Entitlement,
            tenant: TENANT_A.into(),
            clusters: None,
            product: "wrencinema".into(),
            edition: "pro".into(),
            features: Vec::new(),
            limits: BTreeMap::new(),
            not_after: T0 + 200 * DAY,
            billing_grace_days: 7,
            offline_grace_days: 30,
            sequence: 1,
        };
        make_entitlement_bundle(
            "ent-1",
            &keys.entitlement_p256,
            &statement,
            T0 + 3,
            T0 + 300 * DAY,
            "entitlement:wrencinema",
        )
        .0
    };
    let svc = service(open());
    let manifest = keys.sign_manifest(keys.default_manifest(1, T0, T0 + 365 * DAY), false);
    svc.ingest_manifest_json(&serde_json::to_vec(&manifest).unwrap(), T0 + 10)
        .unwrap();
    for (sequence, not_after) in [(1, T0 + 200 * DAY), (2, T0 + 10 * DAY)] {
        svc.ingest_entitlement_envelope(TENANT_A, CLUSTER_A, &bundle(sequence, not_after), T0 + 20)
            .unwrap();
    }
    drop(svc);
    let stored = open().meta_get("platform.entitlements").unwrap().unwrap();
    // Restarts from a copy of the stored state in which the payload of one entry is damaged.
    let damaged = |entry: usize, payload: &str| {
        let mut doc: serde_json::Value = serde_json::from_str(&stored).unwrap();
        doc["entries"][entry]["raw_payload_b64"] = json!(payload);
        let store = open();
        store
            .meta_set("platform.entitlements", Some(&doc.to_string()))
            .unwrap();
        service(store)
    };
    let sequence = |svc: &PlatformService| {
        svc.stored_entitlement("wrenhub")
            .map(|e| e.statement.sequence)
    };
    // Unreadable, or refused: sequence 1 does not count in the place of sequence 2.
    for payload in ["not base64!", "e30="] {
        let svc = damaged(1, payload);
        assert_eq!(sequence(&svc), None, "{payload}");
        assert_eq!(
            svc.evaluate_entitlement(true, "wrenhub", T0 + 40 * DAY).0,
            EntitlementStatus::NotLicensed
        );
        // The next set brings the statement again.
        svc.ingest_entitlement_envelope(
            TENANT_A,
            CLUSTER_A,
            &bundle(2, T0 + 10 * DAY),
            T0 + 40 * DAY,
        )
        .unwrap();
        assert_eq!(sequence(&svc), Some(2));
    }
    // A damaged earlier one takes nothing away.
    assert_eq!(sequence(&damaged(0, "not base64!")), Some(2));

    // A second product beside it. A stored entry whose stream was changed matches no restored
    // product, so no statement of this state is kept.
    let store = open();
    store
        .meta_set("platform.entitlements", Some(&stored))
        .unwrap();
    let svc = service(store);
    svc.ingest_entitlement_envelope(TENANT_A, CLUSTER_A, &other_product(), T0 + 40 * DAY)
        .unwrap();
    drop(svc);
    let both = open().meta_get("platform.entitlements").unwrap().unwrap();
    for entry in [0, 1] {
        let mut doc: serde_json::Value = serde_json::from_str(&both).unwrap();
        let entries = doc["entries"].as_array_mut().unwrap();
        let changed = entries
            .iter_mut()
            .filter(|e| e["signed"]["envelope"]["stream"] == "entitlement:wrenhub")
            .nth(entry)
            .unwrap();
        changed["signed"]["envelope"]["stream"] = json!("entitlement:changed");
        let store = open();
        store
            .meta_set("platform.entitlements", Some(&doc.to_string()))
            .unwrap();
        let svc = service(store);
        assert_eq!(sequence(&svc), None, "entry {entry}");
        assert!(
            svc.stored_entitlement("wrencinema").is_none(),
            "entry {entry}"
        );
    }
}

/// The stream of a refused entry may itself be the damaged part: here it names a product whose
/// entries are restored after it.
#[test]
fn cld_912_a_changed_stream_of_a_later_product_keeps_no_statement() {
    let keys = TestKeys::generate();
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("state.db");
    let open = || Arc::new(State::open(&db_path).unwrap());
    let service = |store: Arc<State>| {
        let svc = PlatformService::with_roots(
            Some(keys.roots()),
            "https://platform.wrendns.test/platform/v1/",
        )
        .unwrap();
        svc.attach_store(store, T0 + 40 * DAY).unwrap();
        svc
    };
    let svc = service(open());
    let manifest = keys.sign_manifest(keys.default_manifest(1, T0, T0 + 365 * DAY), false);
    svc.ingest_manifest_json(&serde_json::to_vec(&manifest).unwrap(), T0 + 10)
        .unwrap();
    for (product, sequence, not_after) in [
        ("wrencinema", 1, T0 + 200 * DAY),
        ("wrencinema", 2, T0 + 10 * DAY),
        ("wrenhub", 1, T0 + 200 * DAY),
    ] {
        let statement = EntitlementStatement {
            id: format!("ent-{product}-{sequence}"),
            scope: PlatformScope::Entitlement,
            tenant: TENANT_A.into(),
            clusters: None,
            product: product.into(),
            edition: "pro".into(),
            features: Vec::new(),
            limits: BTreeMap::new(),
            not_after,
            billing_grace_days: 7,
            offline_grace_days: 30,
            sequence,
        };
        let bundle = make_entitlement_bundle(
            "ent-1",
            &keys.entitlement_p256,
            &statement,
            T0 + sequence,
            T0 + 300 * DAY,
            &format!("entitlement:{product}"),
        )
        .0;
        svc.ingest_entitlement_envelope(TENANT_A, CLUSTER_A, &bundle, T0 + 20)
            .unwrap();
    }
    drop(svc);
    let stored = open().meta_get("platform.entitlements").unwrap().unwrap();
    // Restarts with the second entry, `wrencinema`'s later statement, changed.
    let damaged = |stream: Option<&str>, payload: Option<&str>| {
        let mut doc: serde_json::Value = serde_json::from_str(&stored).unwrap();
        let entry = &mut doc["entries"][1];
        assert_eq!(
            entry["signed"]["envelope"]["stream"],
            "entitlement:wrencinema"
        );
        if let Some(stream) = stream {
            entry["signed"]["envelope"]["stream"] = json!(stream);
        }
        if let Some(payload) = payload {
            entry["raw_payload_b64"] = json!(payload);
        }
        let store = open();
        store
            .meta_set("platform.entitlements", Some(&doc.to_string()))
            .unwrap();
        service(store)
    };
    let held = |svc: &PlatformService, product: &str| {
        svc.stored_entitlement(product)
            .map(|e| e.statement.sequence)
    };
    for payload in [None, Some("not base64!"), Some("e30=")] {
        let svc = damaged(Some("entitlement:wrenhub"), payload);
        assert_eq!(held(&svc, "wrencinema"), None, "{payload:?}");
        assert_eq!(held(&svc, "wrenhub"), None, "{payload:?}");
    }
    // With its own stream and a good signature the entry is placed: the other product stays.
    for payload in ["not base64!", "e30="] {
        let svc = damaged(None, Some(payload));
        assert_eq!(held(&svc, "wrencinema"), None, "{payload}");
        assert_eq!(held(&svc, "wrenhub"), Some(1), "{payload}");
    }
}

// ---------------------------------------------------------------------------------------------
// T36.38: the node's store for the sets.
// ---------------------------------------------------------------------------------------------

/// The time at which the sets of these tests are taken.
pub(super) const TAKEN: u64 = T0 + 21 * DAY;

pub(super) fn stream_of(product: &str) -> String {
    format!("entitlement:{product}")
}

/// A product's statement as the cloud puts it into a set.
pub(super) struct Draft<'a> {
    pub(super) product: &'a str,
    pub(super) sequence: u64,
    pub(super) not_after: u64,
    pub(super) key_id: &'a str,
    pub(super) tenant: &'a str,
    pub(super) clusters: Option<Vec<String>>,
}

pub(super) fn draft(product: &str, sequence: u64, not_after: u64) -> Draft<'_> {
    Draft {
        product,
        sequence,
        not_after,
        key_id: "ent-1",
        tenant: TENANT_A,
        clusters: None,
    }
}

impl TestKeys {
    fn raw_signature(key: &EcdsaKeyPair, domain: &str, bytes: &[u8]) -> Vec<u8> {
        key.sign(&SystemRandom::new(), &domain_input(domain, bytes))
            .unwrap()
            .as_ref()
            .to_vec()
    }

    pub(super) fn object(&self, d: &Draft<'_>) -> EntitlementObject {
        let payload = canonical_json_of(&EntitlementStatement {
            id: format!("ent-{}-{}", d.product, d.sequence),
            scope: PlatformScope::Entitlement,
            tenant: d.tenant.into(),
            clusters: d.clusters.clone(),
            product: d.product.into(),
            edition: "pro".into(),
            features: Vec::new(),
            limits: BTreeMap::new(),
            not_after: d.not_after,
            billing_grace_days: 7,
            offline_grace_days: 30,
            sequence: d.sequence,
        })
        .unwrap();
        let envelope = canonical_json_of(&ContentEnvelope {
            scope: PlatformScope::Entitlement,
            tenant: d.tenant.into(),
            stream: stream_of(d.product),
            seq: d.sequence,
            issued: T0 + d.sequence,
            expires: T0 + 300 * DAY,
            sha256: sha256_hex(&payload),
            size: payload.len() as u64,
        })
        .unwrap();
        let key = if d.key_id == "ent-2" {
            &self.entitlement_p256_next
        } else {
            &self.entitlement_p256
        };
        EntitlementObject {
            signature: Self::raw_signature(key, CONTENT_DOMAIN, &envelope),
            envelope,
            key_id: d.key_id.into(),
            payload,
        }
    }

    pub(super) fn stamp(&self, issued: u64, streams: &[(&str, u64)]) -> TimestampObject {
        let statement = canonical_json_of(&TimestampStatement {
            manifest_seq: 1,
            streams: streams.iter().map(|(p, s)| (stream_of(p), *s)).collect(),
            issued,
            expires: issued + MAX_TIMESTAMP_LIFETIME_SECS,
        })
        .unwrap();
        TimestampObject {
            signature: Self::raw_signature(&self.timestamp_p256, TIMESTAMP_DOMAIN, &statement),
            statement,
            key_id: "ts-1".into(),
        }
    }

    pub(super) fn set(
        &self,
        drafts: &[Draft<'_>],
        stamp: Option<(u64, &[(&str, u64)])>,
    ) -> EntitlementSet {
        EntitlementSet {
            request_id: Vec::new(),
            status: "ok".into(),
            retry_after_s: 0,
            statements: drafts.iter().map(|d| self.object(d)).collect(),
            timestamp: stamp.map(|(issued, streams)| self.stamp(issued, streams)),
        }
    }

    /// The manifest of `default_manifest`, without the keys named in `without`.
    pub(super) fn manifest_without(
        &self,
        seq: u64,
        without: &[&str],
        revoked: &[(&str, u64)],
    ) -> Vec<u8> {
        let mut manifest = self.default_manifest(seq, T0, T0 + 365 * DAY);
        manifest.keys.retain(|k| !without.contains(&k.id.as_str()));
        manifest.revoked = revoked
            .iter()
            .map(|(id, after)| RevokedKey {
                id: (*id).into(),
                compromised_after: *after,
            })
            .collect();
        serde_json::to_vec(&self.sign_manifest(manifest, false)).unwrap()
    }
}

/// A node over the `state.db` in `dir`, linked, with manifest 1.
fn linked_node(keys: &TestKeys, dir: &std::path::Path, without: &[&str]) -> Arc<PlatformService> {
    let svc = node_over(keys, dir, "https://platform.wrendns.test/platform/v1/");
    svc.ingest_manifest_json(&keys.manifest_without(1, without, &[]), T0 + 10)
        .unwrap();
    svc.sync_cluster_link(Some((TENANT_A, CLUSTER_A)));
    svc
}

fn node_over(keys: &TestKeys, dir: &std::path::Path, base: &str) -> Arc<PlatformService> {
    let svc = PlatformService::with_roots(Some(keys.roots()), base).unwrap();
    svc.attach_store(Arc::new(State::open(&dir.join("state.db")).unwrap()), TAKEN)
        .unwrap();
    Arc::new(svc)
}

async fn take(svc: &PlatformService, set: EntitlementSet, now: u64) -> SetReport {
    let link_generation = svc.link_generation();
    svc.take_set(
        ArrivedSet {
            set,
            link_generation,
        },
        now,
    )
    .await
}

fn audits(dir: &std::path::Path, action: &str) -> Vec<(String, Value)> {
    State::open(&dir.join("state.db"))
        .unwrap()
        .audit_page(None, 500, Some(action), None)
        .unwrap()
        .into_iter()
        .rev()
        .map(|e| (e.target, serde_json::from_str(&e.detail).unwrap()))
        .collect()
}

fn metrics_of(svc: &PlatformService) -> String {
    let mut w = wrendns_telemetry::prom::PromWriter::new();
    svc.render_metrics(true, &mut w);
    w.finish()
}

fn state_of(svc: &PlatformService, product: &str, now: u64) -> EntitlementStatus {
    svc.evaluate_entitlement(true, product, now).0
}

/// The sequence that the companion of `product` is given, and the `issued` of its timestamp.
fn answer_of(svc: &PlatformService, product: &str) -> (Option<u64>, Option<u64>) {
    let Some(bundle) = svc.evaluate_entitlement(true, product, TAKEN).1 else {
        return (None, None);
    };
    let bundle: Value = serde_json::from_slice(&bundle).unwrap();
    assert_eq!(bundle["cluster"], CLUSTER_A);
    (
        bundle["statement"]["sequence"].as_u64(),
        bundle["timestamp"]["statement"]["issued"].as_u64(),
    )
}

// REQ: CLD-912, API-906 — after a restart the node gives the same states, also after a drop and in
// each grace, and reads the state that an earlier version stored.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one stored state with every case in it
async fn cld_912_t36_38_a_restart_gives_the_same_states_and_reads_an_earlier_one() {
    let keys = TestKeys::generate();
    let dir = tempfile::tempdir().unwrap();
    let svc = linked_node(&keys, dir.path(), &[]);
    let paid = T0 + 100 * DAY;
    let ended = T0 + 20 * DAY;
    let first = keys.set(
        &[
            draft("licensed", 1, paid),
            draft("billing", 1, ended),
            draft("fetch", 1, ended),
            draft("dropped", 1, paid),
        ],
        None,
    );
    take(&svc, first, TAKEN).await;
    // `offline` is in no timestamp; `dropped` 2 is signed by the key that is revoked below.
    let second = keys.set(
        &[
            draft("offline", 1, ended),
            Draft {
                key_id: "ent-2",
                ..draft("dropped", 2, paid)
            },
        ],
        Some((TAKEN, &[("licensed", 1), ("billing", 1), ("fetch", 2)])),
    );
    take(&svc, second, TAKEN).await;
    svc.ingest_manifest_json(&keys.manifest_without(2, &[], &[("ent-2", T0)]), TAKEN + 10)
        .unwrap();

    let products = ["licensed", "billing", "fetch", "dropped", "offline"];
    let answers = |svc: &PlatformService| {
        products
            .iter()
            .map(|p| {
                [TAKEN + 20, TAKEN + 8 * DAY, TAKEN + 40 * DAY]
                    .map(|at| svc.evaluate_entitlement(true, p, at))
            })
            .collect::<Vec<_>>()
    };
    let states: Vec<&str> = products
        .iter()
        .map(|p| super::platform::entitlement_state_str(&state_of(&svc, p, TAKEN + 20)))
        .collect();
    assert_eq!(
        states,
        [
            "licensed",
            "billing_grace",
            "fetch_needed",
            "licensed",
            "offline_grace"
        ]
    );
    // The earlier statement counts again, for no longer than the grace after the revocation.
    assert_eq!(state_of(&svc, "dropped", TAKEN + 20).days_left(), Some(7));
    let before = answers(&svc);
    let audited = audits(dir.path(), "companion.entitlement_changed");
    let last_set = format!("wrendns_cloud_entitlement_last_set_timestamp_seconds {TAKEN}");
    assert!(metrics_of(&svc).contains(&last_set));
    drop(svc);

    let again = node_over(
        &keys,
        dir.path(),
        "https://platform.wrendns.test/platform/v1/",
    );
    again.sync_cluster_link(Some((TENANT_A, CLUSTER_A)));
    assert_eq!(answers(&again), before);
    assert!(metrics_of(&again).contains(&last_set));
    // Nothing is audited a second time.
    again
        .ingest_manifest_json(&keys.manifest_without(3, &[], &[("ent-2", T0)]), TAKEN + 20)
        .unwrap();
    assert_eq!(audits(dir.path(), "companion.entitlement_changed"), audited);
    drop(again);

    // What an earlier version wrote: a clock bound of its own, and none of the newer fields.
    let store = State::open(&dir.path().join("state.db")).unwrap();
    let read = |key: &str| -> Value {
        serde_json::from_str(&store.meta_get(key).unwrap().unwrap()).unwrap()
    };
    let timestamp = json!({ "freshest": null, "clock_floor": T0 + 3_000 * DAY });
    store
        .meta_set("platform.timestamp", Some(&timestamp.to_string()))
        .unwrap();
    let mut entitlements = read("platform.entitlements");
    for newer in ["limits", "timestamps", "retired", "last_set_unix", "noted"] {
        entitlements.as_object_mut().unwrap().remove(newer);
    }
    store
        .meta_set("platform.entitlements", Some(&entitlements.to_string()))
        .unwrap();
    drop(store);
    let older = node_over(
        &keys,
        dir.path(),
        "https://platform.wrendns.test/platform/v1/",
    );
    assert_eq!(
        state_of(&older, "licensed", TAKEN + 20),
        before[0][0].0,
        "the stored clock bound is left out"
    );
}

// REQ: CLD-912 (ADR-1249 point 21) — an entry that does not even have its shape keeps no restored
// statement, and what a revocation left stays.
#[tokio::test]
async fn cld_912_t36_38_an_entry_of_another_shape_keeps_no_statement_and_the_limits() {
    let keys = TestKeys::generate();
    let dir = tempfile::tempdir().unwrap();
    let svc = linked_node(&keys, dir.path(), &[]);
    let paid = T0 + 100 * DAY;
    let set = keys.set(&[draft("kept", 1, paid)], None);
    take(&svc, set, TAKEN).await;
    let set = keys.set(
        &[Draft {
            key_id: "ent-2",
            ..draft("dropped", 5, paid)
        }],
        None,
    );
    take(&svc, set, TAKEN).await;
    svc.ingest_manifest_json(
        &keys.manifest_without(2, &[], &[("ent-2", T0 + 5)]),
        TAKEN + 10,
    )
    .unwrap();
    drop(svc);

    let store = State::open(&dir.path().join("state.db")).unwrap();
    let mut held: Value =
        serde_json::from_str(&store.meta_get("platform.entitlements").unwrap().unwrap()).unwrap();
    held["entries"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "signed": 7 }));
    store
        .meta_set("platform.entitlements", Some(&held.to_string()))
        .unwrap();
    drop(store);

    let again = node_over(
        &keys,
        dir.path(),
        "https://platform.wrendns.test/platform/v1/",
    );
    assert_eq!(
        state_of(&again, "kept", TAKEN + 20),
        EntitlementStatus::NotLicensed
    );
    // What the revocation left stays: an older statement of another key is still refused.
    let older = keys.set(&[draft("dropped", 4, paid)], None);
    let SetReport::Taken(outcome) = take(&again, older, TAKEN + 30).await else {
        panic!("taken");
    };
    assert!(
        matches!(outcome.statements[0], StatementOutcome::Refused { .. }),
        "{outcome:?}"
    );
}

// REQ: CLD-912 — a set never leaves a new timestamp beside an old statement: while the manifest
// is fetched for it, nothing of it is held.
#[tokio::test]
async fn cld_912_t36_38_a_set_is_taken_in_one_step_also_around_a_manifest_fetch() {
    let keys = TestKeys::generate();
    let dir = tempfile::tempdir().unwrap();
    let mut slow = MockReply::ok_json(keys.manifest_without(2, &[], &[]));
    slow.delay = Duration::from_millis(400);
    let srv = MockPlatformServer::start(MockRoutes {
        manifest: slow,
        timestamp: MockReply::status_only(404),
    })
    .await;
    let svc = node_over(&keys, dir.path(), &srv.base_url);
    svc.set_http_client(srv.http_client());
    svc.ingest_manifest_json(&keys.manifest_without(1, &["ent-2"], &[]), T0 + 10)
        .unwrap();
    svc.sync_cluster_link(Some((TENANT_A, CLUSTER_A)));
    let paid = T0 + 100 * DAY;
    let first = keys.set(&[draft("one", 1, paid)], Some((TAKEN, &[("one", 1)])));
    take(&svc, first, TAKEN).await;
    assert_eq!(answer_of(&svc, "one"), (Some(1), Some(TAKEN)));
    assert_eq!(
        srv.hit_count(),
        0,
        "a set that needs nothing fetches nothing"
    );

    let renewal = keys.set(
        &[Draft {
            key_id: "ent-2",
            ..draft("one", 2, paid)
        }],
        Some((TAKEN + 100, &[("one", 2)])),
    );
    let task = tokio::spawn({
        let svc = Arc::clone(&svc);
        async move { take(&svc, renewal, TAKEN + 100).await }
    });
    while srv.hit_count() == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(answer_of(&svc, "one"), (Some(1), Some(TAKEN)));
    let SetReport::Taken(outcome) = task.await.unwrap() else {
        panic!("taken");
    };
    assert!(!outcome.manifest_needed, "{outcome:?}");
    assert_eq!(srv.hit_count(), 1);
    assert_eq!(answer_of(&svc, "one"), (Some(2), Some(TAKEN + 100)));
}

// REQ: CLD-912 — an unknown key causes one fetch for the set; the set is taken when the manifest
// has the key and changes nothing when not; sets cause at most 6 fetches in 60 minutes.
#[tokio::test]
async fn cld_912_t36_38_an_unknown_key_causes_one_fetch_and_at_most_six_an_hour() {
    let keys = TestKeys::generate();
    let dir = tempfile::tempdir().unwrap();
    let without = MockReply::ok_json(keys.manifest_without(1, &["ent-2"], &[]));
    let srv = MockPlatformServer::start(MockRoutes {
        manifest: without,
        timestamp: MockReply::status_only(404),
    })
    .await;
    let svc = node_over(&keys, dir.path(), &srv.base_url);
    svc.set_http_client(srv.http_client());
    svc.ingest_manifest_json(&keys.manifest_without(1, &["ent-2"], &[]), T0 + 10)
        .unwrap();
    svc.sync_cluster_link(Some((TENANT_A, CLUSTER_A)));
    let unknown = keys.set(
        &[Draft {
            key_id: "ent-2",
            ..draft("one", 1, T0 + 100 * DAY)
        }],
        None,
    );
    let SetReport::Taken(outcome) = take(&svc, unknown.clone(), TAKEN).await else {
        panic!("taken");
    };
    assert!(outcome.manifest_needed);
    assert_eq!(srv.hit_count(), 1);
    assert_eq!(state_of(&svc, "one", TAKEN), EntitlementStatus::NotLicensed);

    for at in 1..8 {
        take(&svc, unknown.clone(), TAKEN + at).await;
    }
    assert_eq!(srv.hit_count(), 6, "no seventh fetch inside the hour");
    srv.set_routes(MockRoutes {
        manifest: MockReply::ok_json(keys.manifest_without(2, &[], &[])),
        timestamp: MockReply::status_only(404),
    });
    take(&svc, unknown.clone(), TAKEN + 60).await;
    assert_eq!(srv.hit_count(), 6);
    take(&svc, unknown, TAKEN + HOUR).await;
    assert_eq!(srv.hit_count(), 7);
    assert_eq!(answer_of(&svc, "one").0, Some(1));
}

// REQ: CLD-912 — a set for another tenant, or from the link before, changes nothing; nor does one
// whose status is not `ok`; unlinking and another tenant delete what was held.
#[tokio::test]
async fn cld_912_t36_38_a_set_of_another_link_or_tenant_changes_nothing() {
    let keys = TestKeys::generate();
    let dir = tempfile::tempdir().unwrap();
    let svc = linked_node(&keys, dir.path(), &[]);
    let paid = T0 + 100 * DAY;
    let set = keys.set(&[draft("one", 1, paid)], Some((TAKEN, &[("one", 1)])));
    let old_link = ArrivedSet {
        set: set.clone(),
        link_generation: svc.link_generation(),
    };
    // Unlinked and linked again to the same: still the link before.
    svc.sync_cluster_link(None);
    assert_eq!(take(&svc, set.clone(), TAKEN).await, SetReport::Dropped);
    svc.sync_cluster_link(Some((TENANT_A, CLUSTER_A)));
    assert_eq!(
        svc.take_set(old_link.clone(), TAKEN).await,
        SetReport::Dropped
    );
    assert_eq!(answer_of(&svc, "one"), (None, None));

    let mut busy = set.clone();
    busy.status = "rate_limited".into();
    assert_eq!(take(&svc, busy, TAKEN).await, SetReport::NotOk);
    assert_eq!(answer_of(&svc, "one"), (None, None));

    // A set whose statements name another tenant.
    let other = keys.set(
        &[Draft {
            tenant: TENANT_B,
            ..draft("one", 1, paid)
        }],
        None,
    );
    take(&svc, other, TAKEN).await;
    assert_eq!(answer_of(&svc, "one"), (None, None));

    take(&svc, set, TAKEN).await;
    assert_eq!(answer_of(&svc, "one"), (Some(1), Some(TAKEN)));
    // Another tenant: everything of the one before is gone, also from `state.db`.
    svc.sync_cluster_link(Some((TENANT_B, CLUSTER_A)));
    assert_eq!(svc.take_set(old_link, TAKEN).await, SetReport::Dropped);
    let held = State::open(&dir.path().join("state.db"))
        .unwrap()
        .meta_get("platform.entitlements")
        .unwrap()
        .unwrap();
    assert!(!held.contains("signature"), "{held}");
    assert!(!metrics_of(&svc).contains("last_set_timestamp"));
}

#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Lines {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// REQ: CLD-912 — a refused object is logged once in 10 sets, without its contents, and counted.
#[tokio::test]
async fn cld_912_t36_38_a_refused_object_is_logged_once_without_its_contents() {
    let keys = TestKeys::generate();
    // The callsite cache is shared with the other tests: try again until the capture took.
    for attempt in 0..5 {
        let dir = tempfile::tempdir().unwrap();
        let svc = linked_node(&keys, dir.path(), &[]);
        let out = Lines::default();
        let writer = out.clone();
        let sub = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        let bad = keys.set(
            &[Draft {
                tenant: TENANT_B,
                ..draft("secretproduct", 7, T0 + 100 * DAY)
            }],
            None,
        );
        {
            let _guard = tracing::subscriber::set_default(sub);
            tracing::callsite::rebuild_interest_cache();
            for at in 0..10 {
                take(&svc, bad.clone(), TAKEN + at).await;
            }
        }
        let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("of an entitlement set"))
            .collect();
        if lines.is_empty() && attempt < 4 {
            continue;
        }
        assert_eq!(lines.len(), 1, "{text}");
        assert!(lines[0].contains("tenant_mismatch"), "{text}");
        for content in ["secretproduct", TENANT_B, "ent-1"] {
            assert!(!text.contains(content), "{text}");
        }
        let metrics = metrics_of(&svc);
        assert!(
            metrics
                .contains("wrendns_cloud_entitlement_refused_total{reason=\"tenant_mismatch\"} 10"),
            "{metrics}"
        );
        return;
    }
}

// REQ: CLD-912, CLU-004 — a set is handed over without the state's lock, and the service's task
// takes it; a waiting `ok` set is not replaced by one with another status.
#[tokio::test(flavor = "multi_thread")]
async fn cld_912_t36_38_the_tunnel_never_waits_and_the_services_task_takes_the_set() {
    let keys = TestKeys::generate();
    let dir = tempfile::tempdir().unwrap();
    let svc = linked_node(&keys, dir.path(), &[]);
    write_binding(dir.path(), false);
    let arrived = ArrivedSet {
        set: keys.set(&[draft("one", 1, T0 + 100 * DAY)], None),
        link_generation: svc.link_generation(),
    };
    let mut busy = arrived.clone();
    busy.set.status = "store_unavailable".into();
    {
        let _taking = svc.lock_state();
        let (done, waits) = std::sync::mpsc::channel();
        let other = Arc::clone(&svc);
        std::thread::spawn(move || {
            other.submit_set(arrived);
            other.submit_set(busy);
            done.send(()).unwrap();
        });
        waits
            .recv_timeout(Duration::from_secs(5))
            .expect("handing over a set waits for nothing");
    }
    let mut src = crate::http::tests::sources_in(dir.path());
    src.platform = Arc::clone(&svc);
    let mut cfg = (*src.config.load_full()).clone();
    cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
    src.config.store(Arc::new(cfg));
    let (stop_tx, stop_rx) = watch::channel(false);
    let handle = Arc::clone(&svc).spawn_hourly_refresh(Arc::new(src), stop_rx);
    let held = || svc.stored_entitlement("one").is_some();
    for _ in 0..250 {
        if held() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(held());
    stop_tx.send(true).unwrap();
    handle.await.unwrap();
}

/// A cloud binding on disk, linked or with the unlink marker.
fn write_binding(dir: &std::path::Path, unlinked: bool) {
    let identity = Identity::open(
        dir,
        NodeKind {
            witness: false,
            ephemeral: false,
        },
    )
    .unwrap();
    let file = BindingFile::new(
        1,
        1,
        CloudState {
            binding: LinkBinding {
                tenant_id: TENANT_A.into(),
                slug: "home-lab".into(),
                suffix: "wrendns.net".into(),
                tunnel_host: "tunnel.wrendns.net".into(),
                issuer_url: "https://issuer.wrendns.net/".into(),
            },
            portal_base: None,
            linked_at: T0,
            linked_by: CLUSTER_A.into(),
            needs_new_key: vec![],
            removals: vec![],
            names_seq: 0,
            names_result: None,
            unlink: unlinked.then_some(UnlinkMarker {
                reason: UnlinkReason::Unlink,
            }),
            key_statements: Vec::new(),
            cluster_key: None,
            device_keys: None,
            view: None,
        },
    );
    identity.save_binding(&file).unwrap();
}

// REQ: CLD-912 — a node whose stored binding says unlinked keeps nothing of the tenant, also when
// that was done while it was off.
#[tokio::test]
async fn cld_912_t36_38_an_unlink_on_disk_deletes_what_is_held() {
    let keys = TestKeys::generate();
    let dir = tempfile::tempdir().unwrap();
    let svc = linked_node(&keys, dir.path(), &[]);
    let set = keys.set(&[draft("one", 1, T0 + 100 * DAY)], None);
    take(&svc, set, TAKEN).await;
    write_binding(dir.path(), true);
    let mut src = crate::http::tests::sources_in(dir.path());
    src.platform = Arc::clone(&svc);
    let mut cfg = (*src.config.load_full()).clone();
    cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
    src.config.store(Arc::new(cfg));
    let (stop_tx, stop_rx) = watch::channel(false);
    let handle = Arc::clone(&svc).spawn_hourly_refresh(Arc::new(src), stop_rx);
    for _ in 0..250 {
        if svc.stored_entitlement("one").is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(svc.stored_entitlement("one").is_none());
    stop_tx.send(true).unwrap();
    handle.await.unwrap();
}

// REQ: CLD-912 (ADR-1249 point 20) — after clearing one product the next set is taken as by a new
// node, also with a sequence that started again, and the other products are as before. Each
// change and the clearing are audited.
#[tokio::test]
async fn cld_912_t36_38_clearing_one_product_leaves_the_others_and_is_audited() {
    let keys = TestKeys::generate();
    let dir = tempfile::tempdir().unwrap();
    let svc = linked_node(&keys, dir.path(), &[]);
    let paid = T0 + 100 * DAY;
    let set = keys.set(
        &[draft("one", 10, paid), draft("two", 3, paid)],
        Some((TAKEN, &[("one", 10), ("two", 3)])),
    );
    take(&svc, set.clone(), TAKEN).await;
    // A set that changes nothing is not audited.
    take(&svc, set.clone(), TAKEN + 1).await;
    let changed = audits(dir.path(), "companion.entitlement_changed");
    assert_eq!(changed.len(), 2, "{changed:?}");
    assert_eq!(
        changed[0],
        (
            "one".to_owned(),
            json!({ "product": "one", "sequence": 10, "not_after": paid,
                    "from": "not_licensed", "to": "licensed" })
        )
    );
    let two = svc.evaluate_entitlement(true, "two", TAKEN + 2);

    assert!(!svc.clear_entitlement("none", "admin", "session", None, TAKEN + 2));
    assert!(svc.clear_entitlement("one", "admin", "session", None, TAKEN + 2));
    assert_eq!(
        state_of(&svc, "one", TAKEN + 2),
        EntitlementStatus::NotLicensed
    );
    assert_eq!(svc.evaluate_entitlement(true, "two", TAKEN + 2), two);
    assert_eq!(
        audits(dir.path(), "companion.entitlement_cleared"),
        [("one".to_owned(), json!({ "product": "one" }))]
    );
    // The same set again, with the timestamp that `two` still holds: `one` gets both.
    take(&svc, set, TAKEN + 3).await;
    assert_eq!(answer_of(&svc, "one"), (Some(10), Some(TAKEN)));

    // And a sequence that started again at the cloud.
    assert!(svc.clear_entitlement("one", "admin", "session", None, TAKEN + 4));
    let restarted = keys.set(
        &[draft("one", 1, paid)],
        Some((TAKEN + 5, &[("one", 1), ("two", 3)])),
    );
    take(&svc, restarted, TAKEN + 5).await;
    assert_eq!(answer_of(&svc, "one"), (Some(1), Some(TAKEN + 5)));
    assert!(!matches!(
        state_of(&svc, "one", TAKEN + 5),
        EntitlementStatus::FetchNeeded { .. }
    ));
}

// REQ: CLD-912 — a statement whose licence ended more than 90 days ago is deleted; its sequence,
// stream and key ID are kept, also over a restart.
#[tokio::test]
async fn cld_912_t36_38_a_long_ended_statement_is_deleted_and_its_sequence_kept() {
    let keys = TestKeys::generate();
    let dir = tempfile::tempdir().unwrap();
    let svc = linked_node(&keys, dir.path(), &[]);
    let ended = T0 + 20 * DAY;
    let set = keys.set(&[draft("one", 4, ended)], None);
    take(&svc, set.clone(), TAKEN).await;
    // An empty statement list, with a timestamp that gives the signed time.
    let signed = |at| keys.set(&[], Some((at, &[("one", 4)])));
    // Its latest end is `not_after` plus the 30 days of the offline grace.
    let gone = ended + (30 + 90) * DAY;
    take(&svc, signed(gone), gone).await;
    assert!(svc.stored_entitlement("one").is_some());
    take(&svc, signed(gone + 1), gone + 1).await;
    assert!(svc.stored_entitlement("one").is_none());
    drop(svc);
    let again = node_over(
        &keys,
        dir.path(),
        "https://platform.wrendns.test/platform/v1/",
    );
    again.sync_cluster_link(Some((TENANT_A, CLUSTER_A)));
    take(&again, set, gone + 2).await;
    assert!(
        again.stored_entitlement("one").is_none(),
        "the sequence is kept"
    );
    let renewed = keys.set(&[draft("one", 5, T0 + 250 * DAY)], None);
    take(&again, renewed, gone + 3).await;
    assert_eq!(answer_of(&again, "one").0, Some(5));
}

// REQ: CLD-912 — a clock that is ahead deletes no statement: only a signed time says that a
// licence ended long ago, so the licence is there when the clock is right again.
#[tokio::test]
async fn cld_912_t36_39_a_clock_that_is_ahead_deletes_no_statement() {
    let keys = TestKeys::generate();
    let dir = tempfile::tempdir().unwrap();
    let svc = linked_node(&keys, dir.path(), &[]);
    let set = keys.set(&[draft("one", 4, T0 + 100 * DAY)], None);
    take(&svc, set.clone(), TAKEN).await;
    // The clock is years ahead while the service settles.
    take(&svc, keys.set(&[], None), T0 + 1_000 * DAY).await;
    assert!(svc.stored_entitlement("one").is_some());
    take(&svc, set, TAKEN).await;
    assert!(state_of(&svc, "one", TAKEN).permits_access());
}

// REQ: CLD-912 (ADR-1249 point 21) — an unreadable entry of the revocation limits or of the
// deleted statements keeps no statement of the product that it names, or of any product.
#[tokio::test]
async fn cld_912_t36_39_an_unreadable_limit_or_deletion_keeps_no_statement() {
    let keys = TestKeys::generate();
    let paid = T0 + 100 * DAY;
    let base = "https://platform.wrendns.test/platform/v1/";
    for (list, damaged, other_stays) in [
        ("limits", json!(["one", 7]), true),
        ("limits", json!(7), false),
        ("retired", json!(["one", 7]), true),
        ("retired", json!({}), false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let svc = linked_node(&keys, dir.path(), &[]);
        let set = keys.set(&[draft("one", 1, paid), draft("two", 1, paid)], None);
        take(&svc, set, TAKEN).await;
        drop(svc);

        let store = State::open(&dir.path().join("state.db")).unwrap();
        let mut held: Value =
            serde_json::from_str(&store.meta_get("platform.entitlements").unwrap().unwrap())
                .unwrap();
        held[list] = json!([damaged]);
        store
            .meta_set("platform.entitlements", Some(&held.to_string()))
            .unwrap();
        drop(store);

        let again = node_over(&keys, dir.path(), base);
        assert!(
            again.stored_entitlement("one").is_none(),
            "{list} {damaged}"
        );
        assert_eq!(
            again.stored_entitlement("two").is_some(),
            other_stays,
            "{list} {damaged}"
        );
    }
}
