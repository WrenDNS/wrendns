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
        format!("*.{SLUG}.{SUFFIX}"),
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
        rustls::crypto::aws_lc_rs::default_provider(),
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
            key_statements: Vec::new(),
            cluster_key: None,
            device_keys: None,
            view: None,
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
                    ui_names: Arc::default(),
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
            ..Default::default()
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

async fn collect_hyper_resp(
    resp: http::Response<hyper::body::Incoming>,
) -> (http::StatusCode, http::HeaderMap, String) {
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(axum::body::Body::new(resp.into_body()), 128 * 1024)
        .await
        .unwrap();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

/// REQ: CLD-901 (T36.6a; ADR-1117 p69; `spec/14` §6.1, §12.2) — verifies the relayed UI/API/MCP
/// acceptor negotiates HTTP/2 (`h2`) over ALPN, multiplexes concurrent UI/API/MCP requests over a
/// single relayed stream while preserving `ThroughTunnel`, `RelayContext`, HSTS, and `/dns-query`
/// 404, and continues to serve HTTP/1.1-only clients with the exact same relay refusals.
#[tokio::test]
#[allow(clippy::too_many_lines)] // full h2 multiplexed + http/1.1 end-to-end verification
async fn cld_901_relayed_ui_http2_alpn_multiplexed_and_http11_enforces_through_tunnel() {
    let dir = tempfile::tempdir().unwrap();
    let mut base = crate::http::tests::sources_in(dir.path());
    let mut cfg = (**base.config.load()).clone();
    cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
    cfg.access.allowed_networks = vec![Cidr::parse("203.0.113.0/24").unwrap()];
    base.allowed = ArcSwap::from_pointee(cfg.access.allowed_networks.clone());
    base.config = ArcSwap::from_pointee(cfg.clone());
    base.file_config = ArcSwap::from_pointee(cfg.clone());
    let src = Arc::new(base);

    let now = crate::pipeline::unix_now();
    let state = Arc::new(wrendns_store::state::State::in_memory().unwrap());
    let auth = Arc::new(Auth::new(
        state,
        auth::Settings {
            admin_networks: vec![(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24)],
            ..auth::Settings::default()
        },
    ));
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
            "h2-relay-test",
            &auth::crypto::secret_hash(&tok_secret),
            "admin",
            None,
            now,
        )
        .unwrap();
    let bearer = format!("tt_{tok_id}_{tok_secret}");
    assert!(src.auth.set(Arc::clone(&auth)).is_ok());

    let ca = Arc::new(TestCa::new(KeyType::Ed25519));
    let host = format!("tunnel.{SUFFIX}");
    let mut broker =
        FakeBroker::start(BrokerOpts::new(Arc::clone(&ca), Arc::clone(&ca), &host)).await;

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
            key_statements: Vec::new(),
            cluster_key: None,
            device_keys: None,
            view: None,
        },
    );
    identity.save_binding(&binding).unwrap();

    let (inner_store, inner_root) = make_inner_tls(dir.path());
    let (stop_tx, stop_rx) = watch::channel(false);
    assert!(
        src.cloud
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
                        ui_names: Arc::default(),
                    }),
                    dns_tls: Some(inner_store),
                    ..RuntimeOptions::default()
                },
                stop_rx,
            )
            .unwrap()
    );

    let mut conn = broker.accept().await;
    let mut ctrl = conn.open_control().await;
    let _ = ctrl.recv().await.expect("NodeHello");
    ctrl.send(&TunnelFrame {
        body: Some(Body::BrokerHello(BrokerHello {
            protocol: 1,
            tenant_id: ids.tenant_id.to_vec(),
            slug: SLUG.into(),
            ca_rollover: None,
            renew_only: false,
            ..Default::default()
        })),
    })
    .await;
    let hb = ctrl.recv().await.expect("Heartbeat");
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

    let ui_host = format!("{SLUG}.{SUFFIX}");
    let caller_ip: SocketAddr = format!("{REPORTED_IP}:41000").parse().unwrap();
    let corr_h2: [u8; 16] = [0x42; 16];

    // 1. HTTP/2 over a SINGLE relayed UI stream (AC 1, 3, 4): client offers `h2` + `http/1.1`,
    //    server negotiates `h2`, and 6 concurrent multiplexed requests run on that 1 stream.
    {
        let r = conn
            .relay(proxy_header(caller_ip, 443, &ui_host, corr_h2, 1), &[])
            .await;
        assert_eq!(r.status, http::StatusCode::OK);
        let connector = tokio_rustls::TlsConnector::from(tls_client_config(
            inner_root.clone(),
            &[b"h2", b"http/1.1"],
        ));
        let tls = connector
            .connect(
                ServerName::try_from(ui_host.clone()).unwrap(),
                r.into_duplex(),
            )
            .await
            .unwrap();
        assert_eq!(
            tls.get_ref().1.alpn_protocol(),
            Some(b"h2".as_slice()),
            "relayed UI acceptor must negotiate HTTP/2 when client offers h2"
        );
        assert_eq!(
            src.cloud.status_snapshot().unwrap().streams_ui,
            1,
            "all multiplexed HTTP/2 requests must share 1 relayed UI stream"
        );

        let (h2_send, h2_conn) = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            hyper_util::rt::TokioIo::new(tls),
        )
        .await
        .unwrap();
        let driver = tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        let mut s_info = h2_send.clone();
        let mut s_cloud = h2_send.clone();
        let mut s_doh = h2_send.clone();
        let mut s_rollout = h2_send.clone();
        let mut s_mcp = h2_send.clone();
        let mut s_login = h2_send.clone();

        let req_info = http::Request::builder()
            .method(http::Method::GET)
            .uri(format!("https://{ui_host}/api/v1/system/info"))
            .header(http::header::AUTHORIZATION, format!("Bearer {bearer}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let req_cloud = http::Request::builder()
            .method(http::Method::GET)
            .uri(format!("https://{ui_host}/api/v1/cloud/status"))
            .header(http::header::AUTHORIZATION, format!("Bearer {bearer}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let req_doh = http::Request::builder()
            .method(http::Method::GET)
            .uri(format!(
                "https://{ui_host}/dns-query?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA29yZwAAAQAB"
            ))
            .body(axum::body::Body::empty())
            .unwrap();
        let req_rollout = http::Request::builder()
            .method(http::Method::POST)
            .uri(format!("https://{ui_host}/api/v1/updates/rollout"))
            .header(http::header::AUTHORIZATION, format!("Bearer {bearer}"))
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from("{}"))
            .unwrap();
        let req_mcp = http::Request::builder()
            .method(http::Method::POST)
            .uri(format!("https://{ui_host}/mcp"))
            .header(http::header::AUTHORIZATION, format!("Bearer {bearer}"))
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            ))
            .unwrap();
        let req_login = http::Request::builder()
            .method(http::Method::POST)
            .uri(format!("https://{ui_host}/api/v1/auth/login"))
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(
                r#"{"username":"root","password":"correct horse battery"}"#,
            ))
            .unwrap();

        let (r_info, r_cloud, r_doh, r_rollout, r_mcp, r_login) = tokio::join!(
            async { collect_hyper_resp(s_info.send_request(req_info).await.unwrap()).await },
            async { collect_hyper_resp(s_cloud.send_request(req_cloud).await.unwrap()).await },
            async { collect_hyper_resp(s_doh.send_request(req_doh).await.unwrap()).await },
            async { collect_hyper_resp(s_rollout.send_request(req_rollout).await.unwrap()).await },
            async { collect_hyper_resp(s_mcp.send_request(req_mcp).await.unwrap()).await },
            async { collect_hyper_resp(s_login.send_request(req_login).await.unwrap()).await },
        );

        assert_eq!(
            r_info.0,
            http::StatusCode::OK,
            "h2 system/info: {}",
            r_info.2
        );
        assert!(
            r_info
                .1
                .contains_key(http::header::STRICT_TRANSPORT_SECURITY)
        );
        assert!(r_info.2.contains("version"), "h2 system/info: {}", r_info.2);

        assert_eq!(
            r_cloud.0,
            http::StatusCode::OK,
            "h2 cloud/status: {}",
            r_cloud.2
        );
        assert!(
            r_cloud.2.contains("linked"),
            "h2 cloud/status: {}",
            r_cloud.2
        );

        assert_eq!(
            r_doh.0,
            http::StatusCode::NOT_FOUND,
            "h2 /dns-query on UI host must return 404 (spec/14 §6.1)"
        );

        assert_eq!(
            r_rollout.0,
            http::StatusCode::FORBIDDEN,
            "h2 POST /api/v1/updates/rollout must be refused: {}",
            r_rollout.2
        );
        assert!(
            r_rollout.2.contains("remote_not_allowed"),
            "h2 rollout refusal must be remote_not_allowed: {}",
            r_rollout.2
        );

        assert_eq!(
            r_mcp.0,
            http::StatusCode::FORBIDDEN,
            "h2 POST /mcp must be refused: {}",
            r_mcp.2
        );
        assert!(
            r_mcp.2.contains("remote_not_allowed"),
            "h2 /mcp refusal must be remote_not_allowed: {}",
            r_mcp.2
        );

        assert_eq!(
            r_login.0,
            http::StatusCode::FORBIDDEN,
            "h2 POST /api/v1/auth/login must be refused: {}",
            r_login.2
        );
        assert!(
            r_login.2.contains("remote_not_allowed"),
            "h2 login refusal must be remote_not_allowed: {}",
            r_login.2
        );

        // Still exactly 1 relayed UI stream used for all 6 multiplexed requests.
        assert_eq!(src.cloud.status_snapshot().unwrap().streams_ui, 1);

        drop((s_info, s_cloud, s_doh, s_rollout, s_mcp, s_login, h2_send));
        let _ = tokio::time::timeout(Duration::from_secs(3), driver).await;
    }

    // 2. HTTP/1.1-only client (AC 2, 4): negotiates `http/1.1` and enforces identical relay
    //    refusals on `/dns-query`, `/api/v1/updates/rollout`, and `/mcp`.
    {
        let corr_h1: [u8; 16] = [0x11; 16];
        let r = conn
            .relay(proxy_header(caller_ip, 443, &ui_host, corr_h1, 1), &[])
            .await;
        assert_eq!(r.status, http::StatusCode::OK);
        let connector =
            tokio_rustls::TlsConnector::from(tls_client_config(inner_root.clone(), &[b"http/1.1"]));
        let tls = connector
            .connect(
                ServerName::try_from(ui_host.clone()).unwrap(),
                r.into_duplex(),
            )
            .await
            .unwrap();
        assert_eq!(
            tls.get_ref().1.alpn_protocol(),
            Some(b"http/1.1".as_slice()),
            "HTTP/1.1-only client must negotiate http/1.1"
        );

        let (mut h1_send, h1_conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
                .await
                .unwrap();
        let driver = tokio::spawn(async move {
            let _ = h1_conn.await;
        });

        let (st_info, _, body_info) = collect_hyper_resp(
            h1_send
                .send_request(
                    http::Request::builder()
                        .method(http::Method::GET)
                        .uri("/api/v1/system/info")
                        .header(http::header::HOST, &ui_host)
                        .header(http::header::AUTHORIZATION, format!("Bearer {bearer}"))
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st_info, http::StatusCode::OK, "h1 system/info: {body_info}");

        let (st_doh, _, _) = collect_hyper_resp(
            h1_send
                .send_request(
                    http::Request::builder()
                        .method(http::Method::GET)
                        .uri("/dns-query")
                        .header(http::header::HOST, &ui_host)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st_doh, http::StatusCode::NOT_FOUND);

        let (st_rollout, _, body_rollout) = collect_hyper_resp(
            h1_send
                .send_request(
                    http::Request::builder()
                        .method(http::Method::POST)
                        .uri("/api/v1/updates/rollout")
                        .header(http::header::HOST, &ui_host)
                        .header(http::header::AUTHORIZATION, format!("Bearer {bearer}"))
                        .header(http::header::CONTENT_TYPE, "application/json")
                        .body(axum::body::Body::from("{}"))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st_rollout, http::StatusCode::FORBIDDEN);
        assert!(body_rollout.contains("remote_not_allowed"));

        let (st_mcp, _, body_mcp) = collect_hyper_resp(
            h1_send
                .send_request(
                    http::Request::builder()
                        .method(http::Method::POST)
                        .uri("/mcp")
                        .header(http::header::HOST, &ui_host)
                        .header(http::header::AUTHORIZATION, format!("Bearer {bearer}"))
                        .header(http::header::CONTENT_TYPE, "application/json")
                        .body(axum::body::Body::from(
                            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
                        ))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st_mcp, http::StatusCode::FORBIDDEN);
        assert!(body_mcp.contains("remote_not_allowed"));

        drop(h1_send);
        let _ = tokio::time::timeout(Duration::from_secs(3), driver).await;
    }

    // 3. UI stream budget returns to 0 once both HTTP/2 and HTTP/1.1 connections close.
    for _ in 0..60 {
        if src.cloud.status_snapshot().unwrap().streams_ui == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        src.cloud.status_snapshot().unwrap().streams_ui,
        0,
        "UI stream budget must release after HTTP/2 and HTTP/1.1 connections close"
    );

    let _ = stop_tx.send(true);
    src.cloud.stop().await;
}

/// REQ: API-004, API-016, CLD-902 (T36.6 AC 7, AC 8) — `auth_setup::oidc_inputs` registers the
/// node-managed `wrendns-cloud` provider from `cloud/binding.json`; hosted sign-in completes at
/// `<slug>.<suffix>` both on the LAN and through the fake broker, and at `<node>.<slug>.<suffix>`;
/// an active CT alert raises severe health (`cloud_ct_alert`) and blocks relayed sign-in.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cld_902_t36_6_ac7_hosted_signin_completes_through_fake_broker_and_on_lan() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair as _};
    use tower::ServiceExt as _;
    use wrendns_api::Backend as _;

    let dir = tempfile::tempdir().unwrap();
    let mut base = crate::http::tests::sources_in(dir.path());
    let mut cfg = (**base.config.load()).clone();
    cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
    cfg.node.name = wrendns_config::SafeString::new("pi1").unwrap();
    cfg.access.allowed_networks = vec![Cidr::parse("127.0.0.0/8").unwrap()];
    base.allowed = ArcSwap::from_pointee(cfg.access.allowed_networks.clone());
    base.config = ArcSwap::from_pointee(cfg.clone());
    base.file_config = ArcSwap::from_pointee(cfg.clone());
    let src = Arc::new(base);

    let now = crate::pipeline::unix_now();
    let state = Arc::new(wrendns_store::state::State::in_memory().unwrap());
    let auth = Arc::new(Auth::new(state, auth::Settings::default()));
    assert!(src.auth.set(Arc::clone(&auth)).is_ok());

    let ca = Arc::new(TestCa::new(KeyType::Ed25519));
    let host = format!("tunnel.{SUFFIX}");
    let mut broker =
        FakeBroker::start(BrokerOpts::new(Arc::clone(&ca), Arc::clone(&ca), &host)).await;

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
    let issuer_url = "https://issuer.wrendns.net";
    let binding = BindingFile::new(
        1,
        1,
        CloudState {
            binding: LinkBinding {
                tenant_id: TENANT_HEX.into(),
                slug: SLUG.into(),
                suffix: SUFFIX.into(),
                tunnel_host: host,
                issuer_url: issuer_url.into(),
            },
            portal_base: None,
            linked_at: now,
            linked_by: NODE_HEX.into(),
            needs_new_key: vec![],
            removals: vec![],
            names_seq: 0,
            names_result: None,
            unlink: None,
            key_statements: Vec::new(),
            cluster_key: None,
            device_keys: None,
            view: None,
        },
    );
    identity.save_binding(&binding).unwrap();

    // Verify `auth_setup::oidc_inputs` automatically builds the node-managed `wrendns-cloud` provider.
    let (oidc_settings, skipped) = crate::auth_setup::oidc_inputs(&cfg, &src.secrets);
    assert!(skipped.is_empty(), "{skipped:?}");
    let hosted_p = oidc_settings
        .providers
        .iter()
        .find(|p| p.id == wrendns_api::auth::HOSTED_PROVIDER_ID)
        .expect("hosted provider injected from binding.json");
    assert_eq!(hosted_p.issuer, issuer_url);
    assert_eq!(
        hosted_p.hosted.as_ref().unwrap().node_name.as_deref(),
        Some("pi1")
    );
    let client_id = hosted_p.client_id.clone();

    // In-process Ed25519 fake issuer recording every `redirect_uri` sent to `/token`.
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let idp_key = Arc::new(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap());
    let codes: Arc<std::sync::Mutex<std::collections::HashMap<String, String>>> =
        Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    let redirects: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let fetch: wrendns_api::auth::oidc::Fetch = {
        let idp_key = Arc::clone(&idp_key);
        let codes = Arc::clone(&codes);
        let redirects = Arc::clone(&redirects);
        Arc::new(move |req| {
            let idp_key = Arc::clone(&idp_key);
            let codes = Arc::clone(&codes);
            let redirects = Arc::clone(&redirects);
            Box::pin(async move {
                let path = req.uri().path().to_owned();
                if path == "/.well-known/openid-configuration" {
                    let doc = serde_json::json!({
                        "issuer": issuer_url,
                        "authorization_endpoint": format!("{issuer_url}/authorize"),
                        "token_endpoint": format!("{issuer_url}/token"),
                        "jwks_uri": format!("{issuer_url}/jwks"),
                        "response_types_supported": ["code"],
                        "subject_types_supported": ["public"],
                        "id_token_signing_alg_values_supported": ["EdDSA"],
                    });
                    return Ok(http::Response::builder()
                        .status(200)
                        .body(serde_json::to_vec(&doc).unwrap())
                        .unwrap());
                }
                if path == "/jwks" {
                    let x = URL_SAFE_NO_PAD.encode(idp_key.public_key().as_ref());
                    let jwks = serde_json::json!({
                        "keys": [{ "kty": "OKP", "crv": "Ed25519", "kid": "k1", "alg": "EdDSA", "use": "sig", "x": x }]
                    });
                    return Ok(http::Response::builder()
                        .status(200)
                        .body(serde_json::to_vec(&jwks).unwrap())
                        .unwrap());
                }
                if path == "/token" {
                    let body = String::from_utf8_lossy(req.body()).into_owned();
                    let form: std::collections::HashMap<String, String> = body
                        .split('&')
                        .filter_map(|kv| kv.split_once('='))
                        .map(|(k, v)| (k.to_owned(), url_decode(v)))
                        .collect();
                    if let Some(ru) = form.get("redirect_uri") {
                        redirects.lock().unwrap().push(ru.clone());
                    }
                    let tok = form
                        .get("code")
                        .and_then(|c| codes.lock().unwrap().remove(c))
                        .unwrap();
                    let resp = serde_json::json!({
                        "access_token": "at",
                        "token_type": "Bearer",
                        "expires_in": 300,
                        "id_token": tok,
                    });
                    return Ok(http::Response::builder()
                        .status(200)
                        .body(serde_json::to_vec(&resp).unwrap())
                        .unwrap());
                }
                Ok(http::Response::builder()
                    .status(404)
                    .body(Vec::new())
                    .unwrap())
            })
        })
    };
    auth.start_oidc(oidc_settings, skipped, fetch);

    // Approve `sub-e2e` as operator and enroll node-held TOTP.
    let totp_secret = vec![0x42u8; 20];
    auth.state()
        .upsert_hosted_subject(
            "sub-e2e",
            issuer_url,
            "operator",
            Some("e2e@example.test"),
            false,
            "root",
            now,
        )
        .unwrap();
    auth.state()
        .set_hosted_totp("sub-e2e", Some(&totp_secret), true, now)
        .unwrap();

    let sign_id = |nonce: &str| {
        let h = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({"alg":"EdDSA","typ":"JWT","kid":"k1"})).unwrap(),
        );
        let p = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "iss": issuer_url,
                "sub": "sub-e2e",
                "aud": client_id,
                "exp": now + 600,
                "iat": now,
                "nonce": nonce,
                "tenant_id": TENANT_HEX,
                "email": "e2e@example.test",
            }))
            .unwrap(),
        );
        let input = format!("{h}.{p}");
        let sig = idp_key.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    };

    let ui_host = format!("{SLUG}.{SUFFIX}");
    let node_host = format!("pi1.{SLUG}.{SUFFIX}");

    // 1. Complete hosted sign-in on LAN at `<slug>.<suffix>`.
    let lan_router = crate::http::api_router(Arc::clone(&src), Arc::clone(&auth));
    let mut lan_start = http::Request::builder()
        .method(http::Method::GET)
        .uri("/api/v1/auth/oidc/wrendns-cloud/start")
        .header(http::header::HOST, &ui_host)
        .body(axum::body::Body::empty())
        .unwrap();
    lan_start
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            5100,
        ))));
    lan_start
        .extensions_mut()
        .insert(wrendns_api::auth::routes::TlsConnection);
    let r = lan_router.clone().oneshot(lan_start).await.unwrap();
    assert_eq!(r.status(), http::StatusCode::FOUND);
    let loc = r
        .headers()
        .get(http::header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let fcookie = r
        .headers()
        .get_all(http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|v| v.split(';').next())
        .find(|kv| kv.starts_with("__Host-wrendns_oidc="))
        .unwrap()
        .to_owned();
    let qp = query_map(&loc);
    codes
        .lock()
        .unwrap()
        .insert("lan-code".into(), sign_id(&qp["nonce"]));
    let mut lan_cb = http::Request::builder()
        .method(http::Method::GET)
        .uri(format!(
            "/api/v1/auth/oidc/wrendns-cloud/callback?code=lan-code&state={}",
            qp["state"]
        ))
        .header(http::header::HOST, &ui_host)
        .header(http::header::COOKIE, fcookie)
        .body(axum::body::Body::empty())
        .unwrap();
    lan_cb
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(SocketAddr::from((
            [127, 0, 0, 1],
            5100,
        ))));
    lan_cb
        .extensions_mut()
        .insert(wrendns_api::auth::routes::TlsConnection);
    let r = lan_router.oneshot(lan_cb).await.unwrap();
    assert_eq!(r.status(), http::StatusCode::FOUND);
    assert!(
        r.headers()
            .get_all(http::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.starts_with("__Host-wrendns_session=")),
        "LAN hosted sign-in must issue __Host-wrendns_session"
    );

    // 2. Start tunnel + FakeBroker and complete relayed hosted sign-in on BOTH `<slug>.<suffix>`
    //    and `<node>.<slug>.<suffix>`!
    let (inner_store, inner_root) = make_inner_tls(dir.path());
    let (stop_tx, stop_rx) = watch::channel(false);
    assert!(
        src.cloud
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
                        ui_names: Arc::default(),
                    }),
                    dns_tls: Some(inner_store),
                    ..RuntimeOptions::default()
                },
                stop_rx,
            )
            .unwrap()
    );
    let mut conn = broker.accept().await;
    let mut ctrl = conn.open_control().await;
    let _ = ctrl.recv().await.expect("NodeHello");
    ctrl.send(&TunnelFrame {
        body: Some(Body::BrokerHello(BrokerHello {
            protocol: 1,
            tenant_id: ids.tenant_id.to_vec(),
            slug: SLUG.into(),
            ca_rollover: None,
            renew_only: false,
            ..Default::default()
        })),
    })
    .await;
    let hb = ctrl.recv().await.expect("Heartbeat");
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

    let caller_ip: SocketAddr = format!("{REPORTED_IP}:42000").parse().unwrap();
    for (idx, target_host) in [&ui_host, &node_host].iter().enumerate() {
        let idx_u8 = u8::try_from(idx).unwrap();
        let r = conn
            .relay(
                proxy_header(caller_ip, 443, target_host, [0x70 + idx_u8; 16], 1),
                &[],
            )
            .await;
        assert_eq!(r.status, http::StatusCode::OK);
        let connector =
            tokio_rustls::TlsConnector::from(tls_client_config(inner_root.clone(), &[b"http/1.1"]));
        let tls = connector
            .connect(
                ServerName::try_from((*target_host).clone()).unwrap(),
                r.into_duplex(),
            )
            .await
            .unwrap();
        let (mut send_req, conn_h1) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
                .await
                .unwrap();
        let driver = tokio::spawn(async move {
            let _ = conn_h1.await;
        });

        let (st, hdrs, _) = collect_hyper_resp(
            send_req
                .send_request(
                    http::Request::builder()
                        .method(http::Method::GET)
                        .uri("/api/v1/auth/oidc/wrendns-cloud/start")
                        .header(http::header::HOST, *target_host)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st, http::StatusCode::FOUND);
        let loc = hdrs
            .get(http::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let flow_cookie = hdrs
            .get_all(http::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter_map(|v| v.split(';').next())
            .find(|kv| kv.starts_with("__Host-wrendns_oidc="))
            .unwrap()
            .to_owned();
        let qp = query_map(&loc);
        let code = format!("broker-code-{idx}");
        codes
            .lock()
            .unwrap()
            .insert(code.clone(), sign_id(&qp["nonce"]));

        let (st_cb, hdrs_cb, body_cb) = collect_hyper_resp(
            send_req
                .send_request(
                    http::Request::builder()
                        .method(http::Method::GET)
                        .uri(format!(
                            "/api/v1/auth/oidc/wrendns-cloud/callback?code={code}&state={}",
                            qp["state"]
                        ))
                        .header(http::header::HOST, *target_host)
                        .header(http::header::COOKIE, flow_cookie)
                        .header(http::header::ACCEPT, "application/json")
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st_cb, http::StatusCode::ACCEPTED, "{body_cb}");
        let ch_json: serde_json::Value = serde_json::from_str(&body_cb).unwrap();
        let challenge = ch_json["challenge"].as_str().unwrap().to_owned();
        let factor_cookie = hdrs_cb
            .get_all(http::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter_map(|v| v.split(';').next())
            .find(|kv| kv.starts_with("__Host-wrendns_factor="))
            .unwrap()
            .to_owned();
        let totp_code = rfc6238_totp(&totp_secret, now + u64::from(idx_u8) * 30);

        let (st_v, hdrs_v, body_v) = collect_hyper_resp(
            send_req
                .send_request(
                    http::Request::builder()
                        .method(http::Method::POST)
                        .uri("/api/v1/auth/hosted/verify")
                        .header(http::header::HOST, *target_host)
                        .header(http::header::COOKIE, factor_cookie)
                        .header(http::header::CONTENT_TYPE, "application/json")
                        .body(axum::body::Body::from(
                            serde_json::json!({ "challenge": challenge, "totp": totp_code })
                                .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st_v, http::StatusCode::OK, "{body_v}");
        let sess_cookie = hdrs_v
            .get_all(http::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter_map(|v| v.split(';').next())
            .find(|kv| kv.starts_with("__Host-wrendns_session="))
            .unwrap()
            .to_owned();

        let (st_me, _, body_me) = collect_hyper_resp(
            send_req
                .send_request(
                    http::Request::builder()
                        .method(http::Method::GET)
                        .uri("/api/v1/auth/me")
                        .header(http::header::HOST, *target_host)
                        .header(http::header::COOKIE, sess_cookie)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(st_me, http::StatusCode::OK, "{body_me}");
        assert!(body_me.contains("\"operator\""), "{body_me}");

        drop(send_req);
        let _ = tokio::time::timeout(Duration::from_secs(3), driver).await;
    }

    // Verify all 3 redirect URIs recorded by the fake issuer matched the exact allowlisted hosts!
    let seen_redirects = redirects.lock().unwrap().clone();
    assert_eq!(
        seen_redirects,
        vec![
            format!("https://{ui_host}/api/v1/auth/oidc/wrendns-cloud/callback"),
            format!("https://{ui_host}/api/v1/auth/oidc/wrendns-cloud/callback"),
            format!("https://{node_host}/api/v1/auth/oidc/wrendns-cloud/callback"),
        ]
    );

    // 3. CT alert raises severe health (`cloud_ct_alert`) on `ApiBackend::health()`.
    auth.raise_ct_alert("unknown CT cert", now).unwrap();
    let backend = crate::api_backend::ApiBackend {
        src: Arc::clone(&src),
    };
    let h = backend.health();
    assert_eq!(h.level, "severe", "{h:?}");
    assert!(
        h.reasons
            .iter()
            .any(|r| r.code == "cloud_ct_alert" && r.level == "severe"),
        "{h:?}"
    );

    let _ = stop_tx.send(true);
    src.cloud.stop().await;
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(hex) = std::str::from_utf8(&b[i + 1..i + 3])
            && let Ok(v) = u8::from_str_radix(hex, 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_map(url: &str) -> std::collections::HashMap<String, String> {
    url.split_once('?')
        .map(|(_, q)| q)
        .unwrap_or_default()
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_owned(), url_decode(v)))
        .collect()
}

fn rfc6238_totp(secret: &[u8], unix_secs: u64) -> String {
    let step = unix_secs / 30;
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = ring::hmac::sign(&key, &step.to_be_bytes());
    let b = tag.as_ref();
    let offset = usize::from(b[19] & 0x0f);
    let bin = (u32::from(b[offset] & 0x7f) << 24)
        | (u32::from(b[offset + 1]) << 16)
        | (u32::from(b[offset + 2]) << 8)
        | u32::from(b[offset + 3]);
    format!("{:06}", bin % 1_000_000)
}
