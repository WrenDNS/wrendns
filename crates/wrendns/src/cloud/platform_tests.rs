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
    SignedTimestamp, TIMESTAMP_DOMAIN, TimestampStatement, canonical_json_of, domain_input,
};
use wrendns_store::state::State;

use super::platform::{ManifestIngestOutcome, PlatformService, TimestampIngestOutcome};

const PLATFORM_HOST: &str = "platform.wrendns.test";
const TENANT_A: &str = "0123456789abcdef0123456789abcdef";
const TENANT_B: &str = "fedcba9876543210fedcba9876543210";
const CLUSTER_A: &str = "1122334455667788";
const CLUSTER_B: &str = "99aabbccddeeff00";
const T0: u64 = 1_800_000_000;
const HOUR: u64 = 3_600;
const DAY: u64 = 86_400;

struct TestKeys {
    root_a: Ed25519KeyPair,
    root_b: Ed25519KeyPair,
    content_p256: EcdsaKeyPair,
    timestamp_p256: EcdsaKeyPair,
    entitlement_p256: EcdsaKeyPair,
    entitlement_p256_next: EcdsaKeyPair,
    release_ed: Ed25519KeyPair,
}

impl TestKeys {
    fn generate() -> Self {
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

    fn roots(&self) -> RootKeys {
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
struct MockReply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl MockReply {
    fn ok_json(body: Vec<u8>) -> Self {
        Self {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body,
        }
    }

    fn status_only(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn redirect(location: &str) -> Self {
        Self {
            status: 302,
            headers: vec![("location".into(), location.to_owned())],
            body: Vec::new(),
        }
    }
}

#[derive(Clone)]
struct MockRoutes {
    manifest: MockReply,
    timestamp: MockReply,
}

struct MockPlatformServer {
    base_url: String,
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
    async fn start(initial: MockRoutes) -> Self {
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

    fn http_client(&self) -> FetchClient {
        FetchClient::new(
            Arc::new(LoopbackResolve),
            std::slice::from_ref(&self.root_der),
        )
        .unwrap()
    }

    fn set_routes(&self, next: MockRoutes) {
        *self.routes.lock().unwrap() = next;
    }

    fn hit_count(&self) -> usize {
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
