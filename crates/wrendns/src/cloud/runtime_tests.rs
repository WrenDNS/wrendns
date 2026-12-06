// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901, CLD-902 (T36.4, T36.5) — integration tests for [`super::runtime::CloudRuntime`]
//! wired end-to-end against `wrendns_tunnel::fake_broker`, plus unit tests for LAN network
//! computation, node-name validation, lease/countersign signing, and runtime dependency isolation.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use base64::Engine as _;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::watch;
use wrendns_api::auth::{self, Auth};
use wrendns_cache::{Cache, CachePolicy};
use wrendns_config::{Cidr, Config};
use wrendns_net::{CertStore, IfAddr};
use wrendns_policy::ClientTable;
use wrendns_proto::{
    EdnsOut, NameBuf, ResponseBuilder, build_query, parse_query, rcode, rtype, summarize,
};
use wrendns_telemetry::event::Record;
use wrendns_tunnel::conn::Timeouts;
use wrendns_tunnel::fake_broker::pki::TestCa;
use wrendns_tunnel::fake_broker::server::{BrokerOpts, FakeBroker};
use wrendns_tunnel::proto::{
    self, Body, BrokerHello, Close, CountersignPurpose, CountersignSigned, HeartbeatAck,
    MoveSlugRequest, TunnelFrame,
};
use wrendns_tunnel::relay::{AddressTable, encode as encode_proxy_v2};
use wrendns_tunnel::status::State;
use wrendns_tunnel::tls::{CaKey, KeyType, PinSet};
use wrendns_upstream::Router;

use super::binding::{BindingFile, CloudState, LinkBinding};
use super::identity::{Identity, NodeKind, SystemClock, layout, write_atomic};
use super::runtime::{
    RuntimeOptions, decode_hex_8, decode_hex_16, hex_bytes, lan_networks_from, sign_countersign,
    sign_lease, validate_node_name,
};
use crate::api_tls::ApiTlsSetup;
use crate::http::render as render_metrics;
use crate::pipeline::{Pipeline, Policy, Settings};

const TENANT_HEX: &str = "101112131415161718191a1b1c1d1e1f";
const CLUSTER_HEX: &str = "0123456789abcdef";
const NODE_HEX: &str = "fedcba9876543210";
const SLUG: &str = "example";
const SUFFIX: &str = "wrendns.net";
const DEVICE_KEY: &str = "abcdefghijklmnopqrstuvwxy2";
const REPORTED_IP: &str = "203.0.113.9";

fn test_timeouts() -> Timeouts {
    let mut t = Timeouts::production();
    t.control_stream = Duration::from_secs(2);
    t.hello = Duration::from_secs(2);
    t.backoff_cap = Some(Duration::from_millis(150));
    t.heartbeat = Duration::from_millis(250);
    t.liveness = Duration::from_secs(30);
    t.drain = Duration::from_secs(2);
    t
}

/// Builds a self-signed inner TLS certificate (`CertStore` + root DER) covering both the UI host
/// and the DNS site (including wildcard `*.<slug>-dns.<suffix>` for DoT device-key labels).
fn make_inner_tls(dir: &std::path::Path) -> (Arc<CertStore>, CertificateDer<'static>) {
    let names = vec![
        format!("{SLUG}.{SUFFIX}"),
        format!("{SLUG}-dns.{SUFFIX}"),
        format!("*.{SLUG}-dns.{SUFFIX}"),
    ];
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::new(names).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "WrenDNS test inner TLS");
    let cert = params.self_signed(&kp).unwrap();
    let cert_path = dir.join("inner-cert.pem");
    let key_path = dir.join("inner-key.pem");
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, kp.serialize_pem()).unwrap();
    let store = CertStore::load(&cert_path, &key_path).unwrap();
    (store, cert.der().clone())
}

fn tls_client_config(root: CertificateDer<'static>, alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root).unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(cfg)
}

/// Spawns a local UDP upstream answering `www.example.org` with `192.0.2.7`.
async fn spawn_stub_upstream() -> SocketAddr {
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            if let Ok(q) = parse_query(&buf[..n]) {
                let mut out = [0u8; 512];
                if let Ok(mut rb) = ResponseBuilder::new(&q, &mut out, rcode::NOERROR)
                    && rb.answer_a(60, Ipv4Addr::new(192, 0, 2, 7)).is_ok()
                    && let Ok(len) = rb.finish(None)
                {
                    let _ = sock.send_to(&out[..len], from).await;
                }
            }
        }
    });
    addr
}

fn dns_query_bytes(name: &str) -> Vec<u8> {
    let mut buf = [0u8; 512];
    let qname = NameBuf::from_presentation(name).unwrap();
    let len = build_query(
        &mut buf,
        0x4242,
        &qname,
        rtype::A,
        1,
        true,
        Some(EdnsOut::new(1232)),
    )
    .unwrap();
    buf[..len].to_vec()
}

fn proxy_header(
    src: SocketAddr,
    dst_port: u16,
    authority: &str,
    unique_id: [u8; 16],
    marks: u8,
) -> Vec<u8> {
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), dst_port);
    let m = [marks];
    encode_proxy_v2(
        src,
        dst,
        &[(0x02, authority.as_bytes()), (0x05, &unique_id), (0xE0, &m)],
    )
}

/// Sends one HTTP/1.1 request over an established TLS stream and reads the full response headers
/// and body (suitable for `Connection: close` test calls).
async fn https_one_request<S>(stream: &mut S, raw_req: &str) -> (u16, String)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    stream.write_all(raw_req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
            Ok(Ok(0) | Err(_)) | Err(_) => break,
            Ok(Ok(n)) => resp.extend_from_slice(&buf[..n]),
        }
    }
    let text = String::from_utf8_lossy(&resp).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map_or_else(String::new, |(_, b)| b.to_owned());
    (status, body)
}

/// REQ: CLD-901 (`spec/14` §13, CLU-004) — an unlinked node starts no tunnel, opens no sockets,
/// creates no `cloud/` directory, raises zero cloud health reasons, and emits zero
/// `wrendns_cloud_*` Prometheus metrics.
#[tokio::test]
async fn cld_901_unlinked_starts_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let src = Arc::new(crate::http::tests::sources_in(dir.path()));
    let cfg = src.config.load_full();
    let (_stop_tx, stop_rx) = watch::channel(false);

    src.cloud.start_if_linked(&src, &cfg, None, stop_rx);

    assert!(!src.cloud.is_linked());
    assert!(src.cloud.status_snapshot().is_none());
    assert!(src.cloud.health_reasons().is_empty());
    assert!(
        !dir.path().join(layout::DIR).exists(),
        "unlinked node must not create <data_dir>/cloud/"
    );
    let metrics = render_metrics(&src);
    assert!(
        !metrics.contains("wrendns_cloud_"),
        "unlinked node must emit zero wrendns_cloud_* metrics, got:\n{metrics}"
    );
}

/// REQ: CLD-901, CLD-902 (`spec/14` §2.3, §4.5, §6.1, §9, §12.2, §13) — end-to-end verification
/// against `wrendns_tunnel::fake_broker`:
/// 1. Linked node dials the fake broker, completes hellos + heartbeat, and exposes
///    `wrendns_cloud_tunnel_up 1`.
/// 2. Relayed HTTPS `GET /api/v1/system/info` succeeds over the in-memory UI acceptor with
///    `RelayContext` injected.
/// 3. Relayed HTTPS `POST /api/v1/auth/login` is refused with `403 remote_not_allowed` even though
///    the reported IP is inside `[access] allowed_networks`, and writes an audit row carrying the
///    broker's `relayCorrelationId`.
/// 4. Relayed HTTPS `/dns-query` on the UI host returns `404` (`spec/14` §6.1).
/// 5. Relayed DoH (`<slug>-dns.<suffix>:443`) and DoT (`<key>.<slug>-dns.<suffix>:853`) answer
///    known device keys, mark query-log rows `relayed = true`, attribute queries ONLY to the
///    device key (`phone`) rather than the LAN IP rule (`ipdev`), and refuse keyless queries even
///    when the reported IP is in `allowed_networks`.
/// 6. `MoveSlugRequest` and `Disconnect` -> `Close{removed}` hooks work and delete the node key
///    only on confirmation.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cld_901_relayed_ui_and_dns_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let upstream_addr = spawn_stub_upstream().await;

    // 1. Build a realistic Pipeline + Sources + Auth where REPORTED_IP (203.0.113.9) is inside
    //    `allowed_networks`, matches group `kids`, and matches IP client `ipdev`, while DEVICE_KEY
    //    matches client `phone`.
    let mut cfg: Config = wrendns_config::Loader::new()
        .toml_str(
            "t.toml",
            format!(
                "[[upstream]]\nname = \"u\"\nurl = \"udp://{upstream_addr}\"\n\
                 [[upstream_group]]\nname = \"default\"\nmembers = [\"u\"]\n\
                 [[group]]\nname = \"default\"\n\
                 [[group]]\nname = \"kids\"\nnetworks = [\"203.0.113.0/24\"]\n\
                 [[client]]\nname = \"phone\"\nmatch = [\"id:{DEVICE_KEY}\"]\n\
                 [[client]]\nname = \"ipdev\"\nmatch = [\"{REPORTED_IP}\"]\n"
            ),
        )
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config;
    cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
    cfg.access.allowed_networks = vec![Cidr::parse("203.0.113.0/24").unwrap()];

    let pipeline = Pipeline::new(
        Settings::default(),
        Arc::new(Cache::new(CachePolicy::default())),
        Arc::new(Router::from_config(&cfg).unwrap()),
        Policy {
            allowed: vec![Cidr::parse("203.0.113.0/24").unwrap()],
            clients: Arc::new(ClientTable::from_config(&cfg)),
            ..Policy::open()
        },
    );
    let phone_ref = u32::try_from(
        pipeline
            .current()
            .policy
            .clients
            .clients()
            .iter()
            .position(|c| &*c.name == "phone")
            .unwrap(),
    )
    .unwrap()
        + 1;
    let ipdev_ref = u32::try_from(
        pipeline
            .current()
            .policy
            .clients
            .clients()
            .iter()
            .position(|c| &*c.name == "ipdev")
            .unwrap(),
    )
    .unwrap()
        + 1;

    let mut base = crate::http::tests::sources_in(dir.path());
    base.pipeline = Arc::clone(&pipeline);
    base.allowed = ArcSwap::from_pointee(cfg.access.allowed_networks.clone());
    base.config = ArcSwap::from_pointee(cfg.clone());
    base.file_config = ArcSwap::from_pointee(cfg.clone());
    let src = Arc::new(base);

    let state = Arc::new(wrendns_store::state::State::in_memory().unwrap());
    let auth = Arc::new(Auth::new(state, auth::Settings::default()));
    let now = crate::pipeline::unix_now();
    let admin = auth
        .create_user(
            "root",
            "correct horse battery",
            auth::Role::Admin,
            false,
            now,
        )
        .unwrap();
    let (tok_id, tok_secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    auth.state()
        .create_token(
            &tok_id,
            admin.id,
            "cloud-test",
            &auth::crypto::secret_hash(&tok_secret),
            "admin",
            None,
            now,
        )
        .unwrap();
    let bearer = format!("tt_{tok_id}_{tok_secret}");
    assert!(src.auth.set(Arc::clone(&auth)).is_ok());

    // 2. Start the fake broker and provision valid cloud identity files in `<data_dir>/cloud/`.
    let ca = Arc::new(TestCa::new(KeyType::Ed25519));
    let host = format!("tunnel.{SUFFIX}");
    let bo = BrokerOpts::new(Arc::clone(&ca), Arc::clone(&ca), &host);
    let mut broker = FakeBroker::start(bo).await;

    let ids = proto::CertIds {
        tenant_id: decode_hex_16(TENANT_HEX).unwrap(),
        cluster_id: decode_hex_8(CLUSTER_HEX).unwrap(),
        node_id: decode_hex_8(NODE_HEX).unwrap(),
    };
    let (leaf_cert, leaf_key) = ca.client_cert(&ids, 30);
    let identity = Identity::open(
        dir.path(),
        NodeKind {
            witness: false,
            ephemeral: false,
        },
    )
    .unwrap();
    std::fs::create_dir_all(identity.dir()).unwrap();
    write_atomic(&identity.dir().join(layout::KEY), leaf_key.secret_der()).unwrap();
    let pins = PinSet::new(CaKey::from_spki(&ca.spki()).unwrap(), None);
    identity.save_pins(&pins).unwrap();
    identity
        .store_certificate(&[leaf_cert.to_vec(), ca.cert.to_vec()], &pins, &SystemClock)
        .unwrap();
    let binding = BindingFile::new(
        1,
        1,
        CloudState {
            binding: LinkBinding {
                tenant_id: TENANT_HEX.into(),
                slug: SLUG.into(),
                suffix: SUFFIX.into(),
                tunnel_host: host,
                issuer_url: "https://issuer.wrendns.net/".into(),
            },
            portal_base: None,
            linked_at: now,
            linked_by: NODE_HEX.into(),
            needs_new_key: vec![],
            removals: vec![],
            names_seq: 0,
            names_result: None,
            unlink: None,
        },
    );
    identity.save_binding(&binding).unwrap();

    // 3. Start CloudRuntime pointing at the fake broker with inner TLS cert.
    let (inner_store, inner_root) = make_inner_tls(dir.path());
    let (stop_tx, stop_rx) = watch::channel(false);
    let started = src
        .cloud
        .start_with_options(
            &src,
            &cfg,
            RuntimeOptions {
                connect_override: Some(broker.addr.to_string()),
                table_override: Some(AddressTable::for_tests(vec![])),
                timeouts: Some(test_timeouts()),
                ids_override: Some((ids.cluster_id, ids.node_id)),
                ui_tls: Some(ApiTlsSetup {
                    store: Arc::clone(&inner_store),
                    hsts: true,
                    self_signed: true,
                }),
                dns_tls: Some(inner_store),
                ..RuntimeOptions::default()
            },
            stop_rx,
        )
        .unwrap();
    assert!(started);
    assert!(src.cloud.is_linked());

    // 4. Fake broker accepts tunnel, completes NodeHello -> BrokerHello -> Heartbeat -> Ack.
    let mut conn = broker.accept().await;
    let mut ctrl = conn.open_control().await;
    let hello = ctrl.recv().await.expect("NodeHello");
    assert!(matches!(hello.body, Some(Body::NodeHello(_))));
    ctrl.send(&TunnelFrame {
        body: Some(Body::BrokerHello(BrokerHello {
            protocol: 1,
            tenant_id: ids.tenant_id.to_vec(),
            slug: SLUG.into(),
            ca_rollover: None,
            renew_only: false,
        })),
    })
    .await;
    let hb = ctrl.recv().await.expect("first Heartbeat");
    let seq = match hb.body {
        Some(Body::Heartbeat(h)) => h.seq,
        other => panic!("expected Heartbeat, got {other:?}"),
    };
    ctrl.send(&TunnelFrame {
        body: Some(Body::HeartbeatAck(HeartbeatAck {
            seq,
            broker_time: now * 1000,
            lease_status: "ok".into(),
        })),
    })
    .await;

    // Wait briefly for status to reflect State::Up.
    for _ in 0..40 {
        if src
            .cloud
            .status_snapshot()
            .is_some_and(|s| s.state == State::Up)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(src.cloud.status_snapshot().unwrap().state, State::Up);
    let metrics = render_metrics(&src);
    assert!(
        metrics.contains("wrendns_cloud_tunnel_up 1"),
        "expected wrendns_cloud_tunnel_up 1 in:\n{metrics}"
    );

    // 5. Relayed HTTPS UI: GET /api/v1/system/info with bearer token succeeds (200 OK).
    let corr_id: [u8; 16] = [
        0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xee,
        0xff,
    ];
    let corr_hex = hex_bytes(&corr_id);
    let caller_ip: SocketAddr = format!("{REPORTED_IP}:40000").parse().unwrap();
    let ui_host = format!("{SLUG}.{SUFFIX}");

    {
        let r = conn
            .relay(proxy_header(caller_ip, 443, &ui_host, corr_id, 1), &[])
            .await;
        assert_eq!(r.status, http::StatusCode::OK);
        let connector =
            tokio_rustls::TlsConnector::from(tls_client_config(inner_root.clone(), &[b"http/1.1"]));
        let mut tls = connector
            .connect(
                ServerName::try_from(ui_host.clone()).unwrap(),
                r.into_duplex(),
            )
            .await
            .unwrap();
        let req = format!(
            "GET /api/v1/system/info HTTP/1.1\r\nHost: {ui_host}\r\nAuthorization: Bearer {bearer}\r\nConnection: close\r\n\r\n"
        );
        let (status, body) = https_one_request(&mut tls, &req).await;
        assert_eq!(status, 200, "relayed /api/v1/system/info body: {body}");
        assert!(
            body.contains("version"),
            "expected system info JSON: {body}"
        );
    }

    // 6. Relayed HTTPS UI: `RELAY_LOGIN_ATTEMPTS` calls to POST /api/v1/auth/login are refused
    //    with 403 `remote_not_allowed` even though REPORTED_IP is in `allowed_networks`, trigger
    //    per-reported-IP lockout (429 on next attempt), and write an `auth.lockout` audit row
    //    carrying `relayed: true`, `remote = REPORTED_IP`, and `relayCorrelationId = corr_hex`.
    {
        let payload = r#"{"username":"root","password":"correct horse battery"}"#;
        let req = format!(
            "POST /api/v1/auth/login HTTP/1.1\r\nHost: {ui_host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        for attempt in 1..=auth::RELAY_LOGIN_ATTEMPTS {
            let r = conn
                .relay(proxy_header(caller_ip, 443, &ui_host, corr_id, 1), &[])
                .await;
            assert_eq!(r.status, http::StatusCode::OK);
            let connector = tokio_rustls::TlsConnector::from(tls_client_config(
                inner_root.clone(),
                &[b"http/1.1"],
            ));
            let mut tls = connector
                .connect(
                    ServerName::try_from(ui_host.clone()).unwrap(),
                    r.into_duplex(),
                )
                .await
                .unwrap();
            let (status, body) = https_one_request(&mut tls, &req).await;
            assert_eq!(status, 403, "relayed login attempt {attempt}: {body}");
            assert!(
                body.contains("remote_not_allowed"),
                "expected remote_not_allowed in: {body}"
            );
        }
        // Next attempt from the same reported IP hits the per-reported-IP lockout (429).
        {
            let r = conn
                .relay(proxy_header(caller_ip, 443, &ui_host, corr_id, 1), &[])
                .await;
            assert_eq!(r.status, http::StatusCode::OK);
            let connector = tokio_rustls::TlsConnector::from(tls_client_config(
                inner_root.clone(),
                &[b"http/1.1"],
            ));
            let mut tls = connector
                .connect(
                    ServerName::try_from(ui_host.clone()).unwrap(),
                    r.into_duplex(),
                )
                .await
                .unwrap();
            let (status, body) = https_one_request(&mut tls, &req).await;
            assert_eq!(status, 429, "expected 429 lockout after 5 attempts: {body}");
            assert!(
                body.contains("rate_limited"),
                "expected rate_limited: {body}"
            );
        }

        let audit_rows = auth
            .state()
            .audit_page(None, 50, Some("auth.lockout"), None)
            .unwrap();
        let matched = audit_rows.iter().find(|row| {
            row.remote.as_deref() == Some(REPORTED_IP)
                && row.detail.contains(&corr_hex)
                && row.detail.contains("\"relayed\":true")
        });
        assert!(
            matched.is_some(),
            "expected auth.lockout audit entry with remote={REPORTED_IP}, relayCorrelationId={corr_hex}, relayed=true; got: {audit_rows:?}"
        );
    }

    // 7. Relayed HTTPS UI: `/dns-query` on UI host returns 404 (spec/14 §6.1).
    {
        let r = conn
            .relay(proxy_header(caller_ip, 443, &ui_host, corr_id, 0), &[])
            .await;
        assert_eq!(r.status, http::StatusCode::OK);
        let connector =
            tokio_rustls::TlsConnector::from(tls_client_config(inner_root.clone(), &[b"http/1.1"]));
        let mut tls = connector
            .connect(
                ServerName::try_from(ui_host.clone()).unwrap(),
                r.into_duplex(),
            )
            .await
            .unwrap();
        let req =
            format!("GET /dns-query HTTP/1.1\r\nHost: {ui_host}\r\nConnection: close\r\n\r\n");
        let (status, _) = https_one_request(&mut tls, &req).await;
        assert_eq!(status, 404, "UI host must refuse /dns-query with 404");
    }

    // 8. Relayed DoH (`<slug>-dns.<suffix>:443`):
    //    (a) Valid device key answers NOERROR with 192.0.2.7, attributed to `phone` (NOT `ipdev`)
    //        and marked `relayed = true` in telemetry!
    //    (b) Missing device key is refused with 404 even though REPORTED_IP is in allowed_networks!
    let dns_host = format!("{SLUG}-dns.{SUFFIX}");
    let qbytes = dns_query_bytes("www.example.org");
    let q_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&qbytes);
    {
        let r = conn
            .relay(proxy_header(caller_ip, 443, &dns_host, corr_id, 0), &[])
            .await;
        assert_eq!(r.status, http::StatusCode::OK);
        let connector =
            tokio_rustls::TlsConnector::from(tls_client_config(inner_root.clone(), &[b"http/1.1"]));
        let mut tls = connector
            .connect(
                ServerName::try_from(dns_host.clone()).unwrap(),
                r.into_duplex(),
            )
            .await
            .unwrap();
        let req = format!(
            "GET /dns-query/{DEVICE_KEY}?dns={q_b64} HTTP/1.1\r\nHost: {dns_host}\r\nAccept: application/dns-message\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(req.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf)).await
        {
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
        }
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header separator");
        let head = String::from_utf8_lossy(&raw[..split]);
        assert!(head.starts_with("HTTP/1.1 200"), "DoH status: {head}");
        let dns_resp = &raw[split + 4..];
        let summary = summarize(dns_resp).expect("valid DNS reply");
        assert_eq!(summary.rcode, rcode::NOERROR);
    }
    {
        // Keyless DoH from REPORTED_IP (in allowed_networks) MUST be refused (404).
        let r = conn
            .relay(proxy_header(caller_ip, 443, &dns_host, corr_id, 0), &[])
            .await;
        assert_eq!(r.status, http::StatusCode::OK);
        let connector =
            tokio_rustls::TlsConnector::from(tls_client_config(inner_root.clone(), &[b"http/1.1"]));
        let mut tls = connector
            .connect(
                ServerName::try_from(dns_host.clone()).unwrap(),
                r.into_duplex(),
            )
            .await
            .unwrap();
        let req = format!(
            "GET /dns-query?dns={q_b64} HTTP/1.1\r\nHost: {dns_host}\r\nAccept: application/dns-message\r\nConnection: close\r\n\r\n"
        );
        let (status, _) = https_one_request(&mut tls, &req).await;
        assert_eq!(status, 404, "relayed keyless DoH must be refused with 404");
    }

    // 9. Relayed DoT (`<key>.<slug>-dns.<suffix>:853`):
    //    (a) Known DoT wildcard label answers NOERROR!
    //    (b) Keyless `<slug>-dns.<suffix>:853` answers REFUSED even from REPORTED_IP!
    let dot_key_host = format!("{DEVICE_KEY}.{SLUG}-dns.{SUFFIX}");
    {
        let r = conn
            .relay(proxy_header(caller_ip, 853, &dot_key_host, corr_id, 0), &[])
            .await;
        assert_eq!(r.status, http::StatusCode::OK);
        let connector =
            tokio_rustls::TlsConnector::from(tls_client_config(inner_root.clone(), &[b"dot"]));
        let mut tls = connector
            .connect(
                ServerName::try_from(dot_key_host.clone()).unwrap(),
                r.into_duplex(),
            )
            .await
            .unwrap();
        let len_prefix = u16::try_from(qbytes.len()).unwrap().to_be_bytes();
        tls.write_all(&len_prefix).await.unwrap();
        tls.write_all(&qbytes).await.unwrap();
        tls.flush().await.unwrap();
        let mut rlen = [0u8; 2];
        tls.read_exact(&mut rlen).await.unwrap();
        let mut rbuf = vec![0u8; usize::from(u16::from_be_bytes(rlen))];
        tls.read_exact(&mut rbuf).await.unwrap();
        let summary = summarize(&rbuf).expect("valid DoT reply");
        assert_eq!(summary.rcode, rcode::NOERROR);
    }
    {
        let r = conn
            .relay(proxy_header(caller_ip, 853, &dns_host, corr_id, 0), &[])
            .await;
        assert_eq!(r.status, http::StatusCode::OK);
        let connector =
            tokio_rustls::TlsConnector::from(tls_client_config(inner_root.clone(), &[b"dot"]));
        let mut tls = connector
            .connect(
                ServerName::try_from(dns_host.clone()).unwrap(),
                r.into_duplex(),
            )
            .await
            .unwrap();
        let len_prefix = u16::try_from(qbytes.len()).unwrap().to_be_bytes();
        tls.write_all(&len_prefix).await.unwrap();
        tls.write_all(&qbytes).await.unwrap();
        tls.flush().await.unwrap();
        let mut rlen = [0u8; 2];
        tls.read_exact(&mut rlen).await.unwrap();
        let mut rbuf = vec![0u8; usize::from(u16::from_be_bytes(rlen))];
        tls.read_exact(&mut rbuf).await.unwrap();
        let summary = summarize(&rbuf).expect("valid DoT REFUSED reply");
        assert_eq!(summary.rcode, rcode::REFUSED);
    }

    // Verify telemetry query events: every answered relayed query is marked `relayed == true`,
    // attributed to `phone_ref`, and NEVER attributed to `ipdev_ref`.
    let mut qevents = Vec::new();
    pipeline.telemetry.drainer().drain(|r| {
        if let Record::Query(e, _, _) = r {
            qevents.push(e);
        }
    });
    assert!(
        qevents.len() >= 2,
        "expected relayed DoH + DoT query events, got {}",
        qevents.len()
    );
    assert!(
        qevents.iter().all(wrendns_telemetry::QueryEvent::relayed),
        "all relayed DNS queries must be marked relayed=true"
    );
    assert!(
        qevents.iter().all(|e| e.client_ref != ipdev_ref),
        "relayed queries must NEVER match LAN IP client rule `ipdev`"
    );
    let answered_by_phone = qevents.iter().filter(|e| e.client_ref == phone_ref).count();
    assert!(
        answered_by_phone >= 2,
        "both DoH and DoT known-key relayed queries must attribute to `phone` (got {answered_by_phone})"
    );

    // 10. Identity hooks: MoveSlugRequest (matching vs mismatched slug) + Disconnect confirmation.
    let move_id = [0x44u8; 16];
    let other_cluster = [0x99u8; 8];
    ctrl.send(&TunnelFrame {
        body: Some(Body::MoveSlugRequest(MoveSlugRequest {
            move_id: move_id.to_vec(),
            slug: SLUG.into(),
            target_cluster_id: other_cluster.to_vec(),
            target_cluster_name: "new-home".into(),
            expires_in_s: 3600,
        })),
    })
    .await;
    for _ in 0..40 {
        if src.cloud.active_move_slug().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let mv = src
        .cloud
        .active_move_slug()
        .expect("active MoveSlugRequest");
    assert_eq!(mv.move_id, move_id);
    assert_eq!(mv.target_cluster_name, "new-home");

    let ignored_before = src.cloud.status_snapshot().unwrap().frames_ignored;
    ctrl.send(&TunnelFrame {
        body: Some(Body::MoveSlugRequest(MoveSlugRequest {
            move_id: [0x55u8; 16].to_vec(),
            slug: "wrong-slug".into(),
            target_cluster_id: other_cluster.to_vec(),
            target_cluster_name: "evil".into(),
            expires_in_s: 3600,
        })),
    })
    .await;
    for _ in 0..40 {
        if src.cloud.status_snapshot().unwrap().frames_ignored > ignored_before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        src.cloud.status_snapshot().unwrap().frames_ignored > ignored_before,
        "MoveSlugRequest for wrong slug must be ignored and counted"
    );

    // Request Disconnect -> broker reads Disconnect frame and replies Close{removed} -> node deletes
    // its local cloud identity ONLY after confirmation!
    src.cloud.request_disconnect("unlink").unwrap();
    let mut saw_disconnect = false;
    for _ in 0..10 {
        if let Ok(Some(f)) = ctrl.recv_within(Duration::from_secs(2)).await
            && matches!(f.body, Some(Body::Disconnect(_)))
        {
            saw_disconnect = true;
            break;
        }
    }
    assert!(saw_disconnect, "broker must receive Disconnect frame");
    assert!(
        identity.has_key(),
        "key must stay on disk until broker confirms Disconnect"
    );
    ctrl.send(&TunnelFrame {
        body: Some(Body::Close(Close {
            reason: proto::reason::REMOVED.into(),
            ..Close::default()
        })),
    })
    .await;
    ctrl.end();
    for _ in 0..200 {
        if !identity.has_key() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !identity.has_key(),
        "confirmed Disconnect must delete cloud-key.der"
    );

    let _ = stop_tx.send(true);
    src.cloud.stop().await;
}

/// REQ: CLD-901 — verifies `fake-broker` never enters `[dependencies]` or `[features]` of
/// `crates/wrendns/Cargo.toml` (only `[dev-dependencies]` may enable `fake-broker-dev`).
#[test]
fn cld_901_fake_broker_never_in_runtime_deps() {
    let manifest = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
    )
    .unwrap();
    let (before_dev, _after_dev) = manifest
        .split_once("[dev-dependencies]")
        .expect("[dev-dependencies] section");
    assert!(
        !before_dev.contains("fake-broker"),
        "fake-broker must NEVER appear in [dependencies] or [features] of crates/wrendns/Cargo.toml"
    );
}

/// REQ: CLD-901 (`spec/14` §12.2) — `lan_networks_from` combines local up interface prefixes
/// (skipping loopback/link-local/down/unspecified) with `[cloud] lan_networks` and drops invalid
/// overly-broad masks.
#[test]
fn cld_901_lan_networks_combines_interfaces_and_config() {
    let ifaddrs = vec![
        IfAddr {
            iface: "lo".into(),
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            prefix: 8,
            up: true,
        },
        IfAddr {
            iface: "eth0".into(),
            ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
            prefix: 24,
            up: true,
        },
        IfAddr {
            iface: "eth1".into(),
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
            prefix: 24,
            up: false,
        },
        IfAddr {
            iface: "eth0".into(),
            ip: IpAddr::V6("fe80::1".parse::<Ipv6Addr>().unwrap()),
            prefix: 64,
            up: true,
        },
        IfAddr {
            iface: "eth0".into(),
            ip: IpAddr::V6("2001:db8:abcd::5".parse::<Ipv6Addr>().unwrap()),
            prefix: 64,
            up: true,
        },
    ];
    let configured = vec!["0.0.0.0/0".into(), "192.0.2.0/24".into()];
    let nets = lan_networks_from(&ifaddrs, &configured);

    assert!(
        nets.iter()
            .any(|n| n.contains(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))))
    );
    assert!(
        nets.iter()
            .any(|n| n.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))))
    );
    assert!(
        nets.iter()
            .any(|n| n.contains("2001:db8:abcd::ffff".parse().unwrap()))
    );
    assert!(
        !nets
            .iter()
            .any(|n| n.contains(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))))
    );
    assert!(
        !nets
            .iter()
            .any(|n| n.contains(IpAddr::V4(Ipv4Addr::LOCALHOST)))
    );
    assert!(
        !nets
            .iter()
            .any(|n| n.contains(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))))
    );
}

/// REQ: CLD-902 (`spec/14` §4, §5) — validates node labels and checks Ed25519 signatures for
/// `sign_lease` and `sign_countersign` over their exact spec/14 signing domains.
#[test]
fn cld_902_validate_node_name_and_signing() {
    assert_eq!(validate_node_name("Pi-Primary"), Some("pi-primary".into()));
    assert_eq!(validate_node_name("dns"), None);
    assert_eq!(validate_node_name("tunnel"), None);
    assert_eq!(validate_node_name("xn--pi"), None);
    assert_eq!(validate_node_name(DEVICE_KEY), None);
    assert_eq!(validate_node_name("-bad"), None);
    assert_eq!(validate_node_name("bad-"), None);
    assert_eq!(validate_node_name("has.dot"), None);
    assert_eq!(validate_node_name(&"a".repeat(64)), None);

    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pubkey = UnparsedPublicKey::new(&ED25519, kp.public_key().as_ref());

    let tenant = decode_hex_16(TENANT_HEX).unwrap();
    let cluster = decode_hex_8(CLUSTER_HEX).unwrap();
    let node = decode_hex_8(NODE_HEX).unwrap();

    let lease = sign_lease(&kp, tenant, cluster, node, 7, 1_800_000_000);
    let mut lease_msg = Vec::new();
    lease_msg.extend_from_slice(proto::LEASE_DOMAIN);
    lease_msg.push(0x00);
    lease_msg.extend_from_slice(&lease.signed);
    pubkey.verify(&lease_msg, &lease.sig).unwrap();

    let cs_payload = CountersignSigned {
        tenant_id: tenant.to_vec(),
        cluster_id: cluster.to_vec(),
        node_id: node.to_vec(),
        member_spki: vec![0x30; 44],
        issued: 1_800_000_000,
        expires: 1_800_000_600,
        countersigner_node_id: node.to_vec(),
        purpose: CountersignPurpose::First as i32,
    };
    let cs = sign_countersign(&kp, &cs_payload);
    let mut cs_msg = Vec::new();
    cs_msg.extend_from_slice(proto::COUNTERSIGN_DOMAIN);
    cs_msg.push(0x00);
    cs_msg.extend_from_slice(&cs.signed);
    pubkey.verify(&cs_msg, &cs.sig).unwrap();
    assert_eq!(
        proto::decode_countersign_signed(&cs.signed).unwrap(),
        cs_payload
    );
}
