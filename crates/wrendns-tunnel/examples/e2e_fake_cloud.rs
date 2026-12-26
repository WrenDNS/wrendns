// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901, CLD-902 (T36.5 Step B8; `spec/14` §4, §4.4, §4.5, §5, §9) — standalone fake
//! portal + fake broker server for the 3-node Docker Compose cloud acceptance test
//! (`deploy/cluster3/cloud_e2e.sh`). Compiled ONLY via `--example e2e_fake_cloud --features
//! fake-broker`; never linked into the `wrendns` binary (`cld_901_fake_broker_never_in_runtime_deps`).

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::too_many_lines)]

#[cfg(not(feature = "fake-broker"))]
fn main() {
    eprintln!("e2e_fake_cloud requires --features fake-broker");
    std::process::exit(1);
}

#[cfg(feature = "fake-broker")]
#[tokio::main]
async fn main() {
    imp::run().await;
}

#[cfg(feature = "fake-broker")]
mod imp {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
    use prost::Message as _;
    use rustls::ServerConfig;
    use rustls::pki_types::CertificateDer;
    use serde::Deserialize;
    use serde_json::json;
    use time::{Duration as TimeDuration, OffsetDateTime};
    use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use wrendns_tunnel::fake_broker::pki::TestCa;
    use wrendns_tunnel::fake_broker::server::{BrokerConn, BrokerOpts, FakeBroker};
    use wrendns_tunnel::proto::{
        Body, BrokerHello, CertIds, Close, CloudCert, CountersignSigned, HeartbeatAck,
        MemberRemovedResult, NodeNameResult, NodeNamesResult, TunnelFrame,
    };
    use wrendns_tunnel::tls::KeyType;

    const TENANT_HEX: &str = "101112131415161718191a1b1c1d1e1f";
    const TENANT_ID: [u8; 16] = [
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
        0x1f,
    ];
    const SLUG: &str = "cluster3";
    const SUFFIX: &str = "wrendns.test";
    const TUNNEL_HOST: &str = "tunnel.wrendns.test";
    const PORTAL_HOST: &str = "fake-cloud.cluster3.test";

    #[derive(Debug, Clone, Deserialize)]
    struct LinkReqPayload {
        cluster: LinkCluster,
        node: LinkNode,
        #[serde(default)]
        members: Vec<LinkMemberEntry>,
    }

    #[derive(Debug, Clone, Deserialize)]
    struct LinkCluster {
        id: String,
    }

    #[derive(Debug, Clone, Deserialize)]
    struct LinkNode {
        id: String,
        csr: String,
    }

    #[derive(Debug, Clone, Deserialize)]
    struct LinkMemberEntry {
        id: String,
    }

    #[derive(Debug, Clone)]
    struct PendingDeviceAuth {
        device_code: String,
        req: LinkReqPayload,
        approved: bool,
        consumed: bool,
    }

    #[derive(Debug, Default)]
    struct SharedState {
        pending: Vec<PendingDeviceAuth>,
        connected_nodes: BTreeSet<String>,
        confirmed_nodes: BTreeSet<String>,
        denied_nodes: BTreeSet<String>,
        node_names: BTreeMap<String, String>,
        heartbeats: u64,
        member_certs_issued: u64,
        disconnects: u64,
    }

    struct CloudCtx {
        tunnel_ca: Arc<TestCa>,
        backup_ca: Arc<TestCa>,
        state: Mutex<SharedState>,
        denied: Arc<Mutex<Vec<[u8; 8]>>>,
    }

    fn to_hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        bytes.iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    }

    fn unhex_8(s: &str) -> Option<[u8; 8]> {
        if s.len() != 16 {
            return None;
        }
        let mut out = [0u8; 8];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
        }
        Some(out)
    }

    fn der_to_pem(der: &[u8]) -> String {
        let b64 = B64.encode(der);
        let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).expect("ascii"));
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
        out
    }

    fn now_ms() -> u64 {
        u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
        )
        .unwrap_or(0)
    }

    fn parse_form(body: &str) -> BTreeMap<String, String> {
        body.split('&')
            .filter_map(|pair| {
                let (k, v) = pair.split_once('=')?;
                Some((k.to_owned(), v.to_owned()))
            })
            .collect()
    }

    async fn read_http1<S: AsyncRead + Unpin>(stream: &mut S) -> Option<(String, String, String)> {
        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 2048];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if buf.len() > 64 * 1024 {
                return None;
            }
        };
        let head = std::str::from_utf8(&buf[..header_end]).ok()?;
        let mut lines = head.split("\r\n");
        let first = lines.next()?;
        let mut parts = first.split_whitespace();
        let method = parts.next()?.to_owned();
        let path = parts.next()?.to_owned();
        let mut content_len = 0usize;
        for line in lines {
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
            {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
        if content_len > 256 * 1024 {
            return None;
        }
        while buf.len() < header_end + content_len {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let body =
            String::from_utf8_lossy(&buf[header_end..buf.len().min(header_end + content_len)])
                .into_owned();
        Some((method, path, body))
    }

    async fn write_http1<S: AsyncWrite + Unpin>(stream: &mut S, status: &str, body: &[u8]) {
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.write_all(body).await;
        let _ = stream.shutdown().await;
    }

    fn handle_portal(
        ctx: &Arc<CloudCtx>,
        method: &str,
        path: &str,
        body: &str,
    ) -> (&'static str, Vec<u8>) {
        if method == "POST" && path == "/link/v1/device_authorization" {
            let form = parse_form(body);
            let Some(raw_lr) = form.get("link_request") else {
                return (
                    "400 Bad Request",
                    br#"{"error":"invalid_request"}"#.to_vec(),
                );
            };
            let Ok(decoded) = B64URL.decode(raw_lr) else {
                return (
                    "400 Bad Request",
                    br#"{"error":"invalid_request"}"#.to_vec(),
                );
            };
            let Ok(req) = serde_json::from_slice::<LinkReqPayload>(&decoded) else {
                return (
                    "400 Bad Request",
                    br#"{"error":"invalid_request"}"#.to_vec(),
                );
            };
            let mut st = ctx.state.lock().unwrap();
            let idx = st.pending.len() + 1;
            let device_code = format!("c3-dev-code-{idx}");
            let user_code = format!("C3E2-{idx:04}");
            st.pending.push(PendingDeviceAuth {
                device_code: device_code.clone(),
                req,
                approved: false,
                consumed: false,
            });
            let resp = json!({
                "device_code": device_code,
                "user_code": user_code,
                "verification_uri": format!("https://{PORTAL_HOST}:8444/link"),
                "verification_uri_complete": format!("https://{PORTAL_HOST}:8444/link?user_code={user_code}"),
                "expires_in": 600,
                "interval": 1
            });
            return ("200 OK", serde_json::to_vec(&resp).unwrap());
        }

        if method == "POST" && path == "/link/v1/token" {
            let form = parse_form(body);
            let Some(dc) = form.get("device_code") else {
                return (
                    "400 Bad Request",
                    br#"{"error":"invalid_request"}"#.to_vec(),
                );
            };
            let pending = {
                let mut st = ctx.state.lock().unwrap();
                let Some(p) = st.pending.iter_mut().find(|p| p.device_code == *dc) else {
                    return ("400 Bad Request", br#"{"error":"expired_token"}"#.to_vec());
                };
                if p.consumed {
                    return ("400 Bad Request", br#"{"error":"expired_token"}"#.to_vec());
                }
                if !p.approved {
                    return (
                        "400 Bad Request",
                        br#"{"error":"authorization_pending"}"#.to_vec(),
                    );
                }
                p.consumed = true;
                p.req.clone()
            };
            let Some(cluster_id) = unhex_8(&pending.cluster.id) else {
                return (
                    "400 Bad Request",
                    br#"{"error":"invalid_request"}"#.to_vec(),
                );
            };
            let Some(node_id) = unhex_8(&pending.node.id) else {
                return (
                    "400 Bad Request",
                    br#"{"error":"invalid_request"}"#.to_vec(),
                );
            };
            let Ok(csr_der) = B64.decode(&pending.node.csr) else {
                return (
                    "400 Bad Request",
                    br#"{"error":"invalid_request"}"#.to_vec(),
                );
            };
            let now = OffsetDateTime::now_utc();
            let ids = CertIds {
                tenant_id: TENANT_ID,
                cluster_id,
                node_id,
            };
            let Ok(leaf) = ctx.tunnel_ca.client_cert_for_csr(
                &ids,
                &csr_der,
                (now - TimeDuration::minutes(5), now + TimeDuration::days(30)),
            ) else {
                return (
                    "400 Bad Request",
                    br#"{"error":"invalid_request"}"#.to_vec(),
                );
            };
            let mut members = vec![json!({"id": pending.node.id, "state": "confirmed"})];
            {
                let mut st = ctx.state.lock().unwrap();
                st.confirmed_nodes.insert(pending.node.id.clone());
            }
            for m in &pending.members {
                if m.id != pending.node.id {
                    members.push(json!({"id": m.id, "state": "named"}));
                }
            }
            let resp = json!({
                "binding": {
                    "tenant_id": TENANT_HEX,
                    "slug": SLUG,
                    "suffix": SUFFIX,
                    "tunnel_host": TUNNEL_HOST,
                    "issuer_url": format!("https://{PORTAL_HOST}:8444/oidc/"),
                    "ca_pins": {
                        "current_spki": B64.encode(ctx.tunnel_ca.spki()),
                        "backup_spki": B64.encode(ctx.backup_ca.spki()),
                    }
                },
                "certificate_chain": [
                    B64.encode(leaf.as_ref()),
                    B64.encode(ctx.tunnel_ca.cert.as_ref()),
                ],
                "needs_new_key": [],
                "members": members,
            });
            return ("200 OK", serde_json::to_vec(&resp).unwrap());
        }

        ("404 Not Found", br#"{"error":"not_found"}"#.to_vec())
    }

    fn handle_control_http(
        ctx: &Arc<CloudCtx>,
        method: &str,
        path: &str,
    ) -> (&'static str, Vec<u8>) {
        if method == "GET" && path == "/healthz" {
            return ("200 OK", br#"{"ok":true}"#.to_vec());
        }
        if method == "POST" && path == "/_e2e/approve" {
            let mut st = ctx.state.lock().unwrap();
            let mut approved = 0usize;
            for p in &mut st.pending {
                if !p.approved && !p.consumed {
                    p.approved = true;
                    approved += 1;
                }
            }
            let resp = json!({"approved": approved});
            return ("200 OK", serde_json::to_vec(&resp).unwrap());
        }
        if method == "GET" && path == "/_e2e/state" {
            let st = ctx.state.lock().unwrap();
            let resp = json!({
                "connected_nodes": st.connected_nodes.iter().collect::<Vec<_>>(),
                "confirmed_nodes": st.confirmed_nodes.iter().collect::<Vec<_>>(),
                "denied_nodes": st.denied_nodes.iter().collect::<Vec<_>>(),
                "node_names": st.node_names,
                "heartbeats": st.heartbeats,
                "member_certs_issued": st.member_certs_issued,
                "disconnects": st.disconnects,
            });
            return ("200 OK", serde_json::to_vec(&resp).unwrap());
        }
        ("404 Not Found", br#"{"error":"not_found"}"#.to_vec())
    }

    async fn drive_tunnel_conn(ctx: Arc<CloudCtx>, mut conn: BrokerConn) {
        let Some(cert_ids) = conn.info.ids.clone() else {
            return;
        };
        let node_hex = to_hex(&cert_ids.node_id);
        let mut ctrl = conn.open_control().await;
        let Some(first) = ctrl.recv().await else {
            return;
        };
        if !matches!(first.body, Some(Body::NodeHello(_))) {
            return;
        }
        let hello = TunnelFrame {
            body: Some(Body::BrokerHello(BrokerHello {
                protocol: 1,
                tenant_id: TENANT_ID.to_vec(),
                slug: SLUG.to_owned(),
                ca_rollover: None,
                renew_only: false,
                ..Default::default()
            })),
        };
        ctrl.send(&hello).await;
        {
            let mut st = ctx.state.lock().unwrap();
            st.connected_nodes.insert(node_hex.clone());
            st.confirmed_nodes.insert(node_hex.clone());
        }

        while let Some(frame) = ctrl.recv().await {
            match frame.body {
                Some(Body::Heartbeat(hb)) => {
                    {
                        let mut st = ctx.state.lock().unwrap();
                        st.heartbeats += 1;
                    }
                    let lease_status = if hb.lease.is_some() {
                        "ok".to_owned()
                    } else {
                        String::new()
                    };
                    let ack = TunnelFrame {
                        body: Some(Body::HeartbeatAck(HeartbeatAck {
                            seq: hb.seq,
                            broker_time: now_ms(),
                            lease_status,
                        })),
                    };
                    ctrl.send(&ack).await;
                }
                Some(Body::MemberCertRequest(req)) => {
                    let signed = req
                        .countersign
                        .as_ref()
                        .and_then(|c| CountersignSigned::decode(c.signed.as_slice()).ok());
                    let reply = if let Some(cs) = signed
                        && let Ok(member_id) = <[u8; 8]>::try_from(cs.node_id.as_slice())
                    {
                        let now = OffsetDateTime::now_utc();
                        let ids = CertIds {
                            tenant_id: TENANT_ID,
                            cluster_id: cert_ids.cluster_id,
                            node_id: member_id,
                        };
                        match ctx.tunnel_ca.client_cert_for_csr(
                            &ids,
                            &req.csr,
                            (now - TimeDuration::minutes(5), now + TimeDuration::days(30)),
                        ) {
                            Ok(leaf) => {
                                let mut st = ctx.state.lock().unwrap();
                                st.member_certs_issued += 1;
                                st.confirmed_nodes.insert(to_hex(&member_id));
                                CloudCert {
                                    request_id: req.request_id,
                                    node_id: member_id.to_vec(),
                                    certificate_chain: vec![
                                        leaf.as_ref().to_vec(),
                                        ctx.tunnel_ca.cert.as_ref().to_vec(),
                                    ],
                                    refusal: String::new(),
                                }
                            }
                            Err(_) => CloudCert {
                                request_id: req.request_id,
                                node_id: member_id.to_vec(),
                                certificate_chain: Vec::new(),
                                refusal: "csr_refused".to_owned(),
                            },
                        }
                    } else {
                        CloudCert {
                            request_id: req.request_id,
                            node_id: Vec::new(),
                            certificate_chain: Vec::new(),
                            refusal: "countersign_refused".to_owned(),
                        }
                    };
                    ctrl.send(&TunnelFrame {
                        body: Some(Body::CloudCert(reply)),
                    })
                    .await;
                }
                Some(Body::NodeNames(nn)) => {
                    let mut entries = Vec::with_capacity(nn.entries.len());
                    {
                        let mut st = ctx.state.lock().unwrap();
                        for e in &nn.entries {
                            st.node_names.insert(to_hex(&e.node_id), e.name.clone());
                            entries.push(NodeNameResult {
                                node_id: e.node_id.clone(),
                                result: "name_applied".to_owned(),
                            });
                        }
                    }
                    ctrl.send(&TunnelFrame {
                        body: Some(Body::NodeNamesResult(NodeNamesResult {
                            request_id: nn.request_id,
                            result: "names_recorded".to_owned(),
                            entries,
                            recorded_seq: 0,
                        })),
                    })
                    .await;
                }
                Some(Body::MemberRemoved(mr)) => {
                    if let Ok(target) = <[u8; 8]>::try_from(mr.node_id.as_slice()) {
                        ctx.denied.lock().unwrap().push(target);
                        ctx.state
                            .lock()
                            .unwrap()
                            .denied_nodes
                            .insert(to_hex(&target));
                    }
                    ctrl.send(&TunnelFrame {
                        body: Some(Body::MemberRemovedResult(MemberRemovedResult {
                            request_id: mr.request_id,
                            node_id: mr.node_id,
                            result: "removal_applied".to_owned(),
                        })),
                    })
                    .await;
                }
                Some(Body::Disconnect(_)) => {
                    ctx.denied.lock().unwrap().push(cert_ids.node_id);
                    {
                        let mut st = ctx.state.lock().unwrap();
                        st.disconnects += 1;
                        st.denied_nodes.insert(node_hex.clone());
                        st.connected_nodes.remove(&node_hex);
                    }
                    ctrl.send(&TunnelFrame {
                        body: Some(Body::Close(Close {
                            reason: "removed".to_owned(),
                            retry_after_s: 0,
                            message: "disconnected".to_owned(),
                            supported_min: 0,
                            supported_max: 0,
                        })),
                    })
                    .await;
                    break;
                }
                Some(Body::Close(_)) => break,
                _ => {}
            }
        }

        ctx.state.lock().unwrap().connected_nodes.remove(&node_hex);
    }

    pub(super) async fn run() {
        let ca_out =
            std::env::var("E2E_CA_OUT").unwrap_or_else(|_| "/shared/portal-ca.pem".to_owned());
        let portal_ca = Arc::new(TestCa::new(KeyType::Ed25519));
        let tunnel_ca = Arc::new(TestCa::new(KeyType::Ed25519));
        let backup_ca = Arc::new(TestCa::new(KeyType::Ed25519));

        if let Some(parent) = std::path::Path::new(&ca_out).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let tmp_ca = format!("{ca_out}.tmp");
        std::fs::write(&tmp_ca, der_to_pem(portal_ca.cert.as_ref())).expect("write portal CA");
        std::fs::rename(&tmp_ca, &ca_out).expect("rename portal CA");

        let broker_opts =
            BrokerOpts::new(Arc::clone(&tunnel_ca), Arc::clone(&tunnel_ca), TUNNEL_HOST);
        let mut broker = FakeBroker::start_on("0.0.0.0:8445", broker_opts).await;
        let ctx = Arc::new(CloudCtx {
            tunnel_ca,
            backup_ca,
            state: Mutex::new(SharedState::default()),
            denied: Arc::clone(&broker.denied),
        });

        // Portal HTTPS listener on 0.0.0.0:8444
        let (portal_leaf, portal_key) = portal_ca.server_leaf(PORTAL_HOST);
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![
                    portal_leaf,
                    CertificateDer::from(portal_ca.cert.as_ref().to_vec()),
                ],
                portal_key,
            )
            .expect("portal server cert");
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
        let portal_listener = TcpListener::bind("0.0.0.0:8444")
            .await
            .expect("bind portal 8444");
        let portal_ctx = Arc::clone(&ctx);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = portal_listener.accept().await {
                let acc = acceptor.clone();
                let c = Arc::clone(&portal_ctx);
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else {
                        return;
                    };
                    if let Some((method, path, body)) = read_http1(&mut tls).await {
                        let (status, out) = handle_portal(&c, &method, &path, &body);
                        write_http1(&mut tls, status, &out).await;
                    }
                });
            }
        });

        // Control HTTP listener on 0.0.0.0:8446
        let ctl_listener = TcpListener::bind("0.0.0.0:8446")
            .await
            .expect("bind control 8446");
        let ctl_ctx = Arc::clone(&ctx);
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = ctl_listener.accept().await {
                let c = Arc::clone(&ctl_ctx);
                tokio::spawn(async move {
                    if let Some((method, path, _)) = read_http1(&mut tcp).await {
                        let (status, out) = handle_control_http(&c, &method, &path);
                        write_http1(&mut tcp, status, &out).await;
                    }
                });
            }
        });

        eprintln!(
            "e2e_fake_cloud ready: portal=https://{PORTAL_HOST}:8444/link/v1/ broker=0.0.0.0:8445 control=0.0.0.0:8446 ca={ca_out}"
        );

        while let Some(conn) = broker
            .accept_within(std::time::Duration::from_secs(3600))
            .await
        {
            let c = Arc::clone(&ctx);
            tokio::spawn(drive_tunnel_conn(c, conn));
        }
    }
}
