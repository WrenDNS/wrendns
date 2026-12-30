use std::time::Duration;

use tokio::sync::watch;

use super::*;
use crate::node::{Identity, JoinRequest};
use crate::pki;

/// A loopback port this test owns. The listener stays bound until [`serve_on`] takes it: the
/// older "pick a free port, release it, bind later" lost the port to another test's socket
/// (a foreign server answered, or a client's ephemeral port blocked the bind) when the suite
/// ran in parallel.
async fn bound_port() -> (TcpListener, SocketAddr) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    (l, addr)
}

/// The notBefore and notAfter of a PEM certificate, as Unix seconds.
fn validity_window(cert_pem: &str) -> (i64, i64) {
    let der = crate::pki::der_of(cert_pem).unwrap();
    let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
    let v = cert.validity();
    (v.not_before.timestamp(), v.not_after.timestamp())
}

// Waits until a spawned `serve` accepts connections. A fixed sleep raced the bind (and its
// certificate setup) when the suite runs in parallel on a busy runner.
async fn listening(addr: SocketAddr) {
    for _ in 0..400 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("nothing listens on {addr} after 10 s");
}

async fn wait_for(mut f: impl FnMut() -> bool) {
    for _ in 0..400 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("condition not met in time");
}

/// [`wait_for`] for a test with several waits: the panic says which one timed out.
async fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..400 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("not met in time: {what}");
}

// REQ: CLU-009 — resolver pods join with the shared bootstrap secret: they trust the CA only
// after the primary proves it knows the secret, join as ephemeral members, and leave the
// registry once they're gone for the TTL.
#[tokio::test(flavor = "multi_thread")]
async fn clu_009_bootstrap_secret_joins_ephemeral_members_that_expire() {
    let (pdir, rdir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (addr_l, addr) = bound_port().await;
    let url = format!("https://{addr}");
    let primary = Identity::init(pdir.path(), "home", vec![url.clone()], "k8s").unwrap();
    let primary = Cluster::new(primary, "0.1.0");
    primary.set_bootstrap_secret("s3cret-shared-by-helm".into());
    let (stop_tx, stop) = watch::channel(false);
    tokio::spawn(serve_on(Arc::clone(&primary), addr_l, stop.clone()));
    listening(addr).await;

    // The wrong secret: the primary's proof doesn't match, so its CA isn't trusted.
    let e = bootstrap_token(&url, "guess").await.unwrap_err();
    assert!(e.contains("didn't prove"), "{e}");
    let token = bootstrap_token(&url, "s3cret-shared-by-helm")
        .await
        .unwrap();
    assert_eq!(
        token.ca_fp,
        pki::hex(&pki::fingerprint(&primary.identity.ca_pem).unwrap())
    );

    let key = pki::new_node_key().unwrap();
    let req = JoinRequest {
        witness: false,
        ephemeral: true,
        secret: token.secret.clone(),
        csr_pem: key.csr_pem.clone(),
        advertise: vec![],
        site: "k8s".into(),
        eligible: true,
        version: "0.1.0".into(),
        assertion_key: String::new(),
    };
    let resp = join(&token, &req).await.unwrap();
    let pod =
        Identity::save_joined(rdir.path(), &key.key_pem, &resp, "k8s", false, vec![]).unwrap();
    let rec = primary
        .identity
        .registry()
        .into_iter()
        .find(|n| n.node_id == pod.meta.node_id)
        .unwrap();
    assert!(rec.ephemeral && !rec.eligible && !rec.voter(), "{rec:?}");

    // A second pod joins but never connects (it died at once).
    let key2 = pki::new_node_key().unwrap();
    let mut req2 = req.clone();
    req2.csr_pem = key2.csr_pem.clone();
    let ghost = join(&token, &req2).await.unwrap().node_id;
    // The connected pod stays; the one never heard from goes once the TTL passes.
    let pod = Cluster::new(pod, "0.1.0");
    let (pod_stop_tx, pod_stop) = watch::channel(false);
    tokio::spawn(dial(Arc::clone(&pod), pod_stop));
    let p = Arc::clone(&primary);
    wait_for(|| p.members().iter().any(|m| m.connected)).await;
    assert_eq!(primary.gc_ephemeral(Duration::ZERO), vec![ghost.clone()]);
    let ids: Vec<String> = primary
        .identity
        .registry()
        .into_iter()
        .map(|n| n.node_id)
        .collect();
    assert!(ids.contains(&pod.identity.meta.node_id) && !ids.contains(&ghost));
    // Within the TTL, nothing goes.
    assert_eq!(primary.gc_ephemeral(Duration::from_secs(600)).len(), 0);
    let _ = pod_stop_tx.send(true);
    let _ = stop_tx.send(true);
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)] // one scenario: join, stream, RPCs, renewal
async fn clu_001_join_then_mutual_stream_registers_both_peers() {
    let (pdir, rdir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (addr_l, addr) = bound_port().await;
    let url = format!("https://{addr}");

    let primary = Identity::init(pdir.path(), "home", vec![url.clone()], "k8s").unwrap();
    let token = primary
        .create_token_for(
            600,
            Some(vec![url.clone()]),
            crate::node::TokenGrants {
                eligible: true,
                witness: false,
            },
        )
        .unwrap();
    let primary = Cluster::new(primary, "0.1.0");
    let (stop_tx, stop) = watch::channel(false);
    tokio::spawn(serve_on(Arc::clone(&primary), addr_l, stop.clone()));
    listening(addr).await;

    // The replica joins: the token pins the CA; the secret earns a certificate.
    let key = pki::new_node_key().unwrap();
    let req = JoinRequest {
        witness: false,
        ephemeral: false,
        secret: token.secret.clone(),
        csr_pem: key.csr_pem.clone(),
        advertise: vec![],
        site: "pi".into(),
        eligible: true,
        version: "0.1.0".into(),
        assertion_key: String::new(),
    };
    let resp = join(&token, &req).await.unwrap();
    let replica =
        Identity::save_joined(rdir.path(), &key.key_pem, &resp, "pi", true, vec![]).unwrap();
    assert_eq!(replica.meta.cluster_id, token.cluster_id);
    assert!(!replica.holds_ca());

    // Tokens are reusable until they expire (a Kubernetes Secret holds one for every pod,
    // spec/12 §2); a wrong secret is refused.
    let mut bad = req.clone();
    bad.secret = "tt_wrong".into();
    assert!(
        join(&token, &bad)
            .await
            .unwrap_err()
            .contains("unknown or expired")
    );

    // The replica dials out; each side learns the other.
    let replica = Cluster::new(replica, "0.1.0");
    tokio::spawn(dial(Arc::clone(&replica), stop.clone()));
    let (p, r) = (Arc::clone(&primary), Arc::clone(&replica));
    wait_for(|| p.members().len() == 1 && r.members().len() == 1).await;
    let seen_by_primary = &primary.members()[0];
    assert_eq!(seen_by_primary.node_id, replica.identity.meta.node_id);
    assert_eq!(seen_by_primary.site, "pi");
    assert_eq!(seen_by_primary.via, "inbound");
    let seen_by_replica = &replica.members()[0];
    assert_eq!(seen_by_replica.node_id, primary.identity.meta.node_id);
    assert!(seen_by_replica.primary);
    assert!(seen_by_replica.up(now_ms()));

    // CLU-002 — federated reads ride the same stream, both ways.
    let echo: RpcHandler = Arc::new(|_peer, kind, body| {
        Box::pin(async move {
            if kind == "fail" {
                return Err("asked to fail".to_owned());
            }
            let mut b = body;
            b.extend_from_slice(b"!");
            Ok(b)
        })
    });
    // The primary also signs certificate renewals (T5.4c, below).
    let (p, e) = (Arc::clone(&primary), Arc::clone(&echo));
    primary.set_rpc_handler(Arc::new(move |peer, kind, body| {
        if kind == crate::renew::KIND {
            let p = Arc::clone(&p);
            return Box::pin(async move { crate::renew::answer(&p, &peer, &body) });
        }
        e(peer, kind, body)
    }));
    replica.set_rpc_handler(echo);
    let pid = primary.identity.meta.node_id.clone();
    let rid = replica.identity.meta.node_id.clone();
    let p = Arc::clone(&primary);
    wait_for(|| p.reachable_peers().contains(&rid)).await;
    let t = Duration::from_secs(2);
    assert_eq!(
        replica.call(&pid, "echo", b"hi".to_vec(), t).await.unwrap(),
        b"hi!"
    );
    assert_eq!(
        primary.call(&rid, "echo", b"yo".to_vec(), t).await.unwrap(),
        b"yo!"
    );
    assert_eq!(
        primary.call(&rid, "fail", vec![], t).await.unwrap_err(),
        "asked to fail"
    );
    assert!(
        primary
            .call("nobody", "echo", vec![], t)
            .await
            .unwrap_err()
            .contains("no stream")
    );
    let all = primary.call_all("echo", b"x", t).await;
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].1.as_deref().unwrap(), b"x!");

    // REQ: CLU-001 (T5.4c) — certificate renewal. The primary answers `cert.renew` for the
    // asking peer only; the replica keeps its key and node ID and gets a fresh certificate.
    // The replica is eligible and holds the cluster key; set it aside so it must ask.
    let rdir = replica.identity.dir.clone();
    let key = rdir.join("ca.key");
    let had_key = key.exists();
    if had_key {
        std::fs::rename(&key, rdir.join("ca.key.aside")).unwrap();
    }
    // The certificate's validity window is taken from the wall clock when it is issued. The
    // renewal is proven by the stored certificate's event and generation, and by its validity
    // window not moving backwards. A changed PEM is not required: the key is kept, so the serial
    // (derived from the key) and the public key are the same. Whether a clock step explains an
    // identical PEM was never reproduced, so this is a recorded assumption, not a proven cause.
    let before = replica.identity.reload();
    crate::renew::renew_now(&replica).await.unwrap();
    if had_key {
        std::fs::rename(rdir.join("ca.key.aside"), &key).unwrap();
    }
    let after = replica.identity.reload();
    assert!(
        primary.events().iter().any(|e| e.kind == "cert_issued"),
        "the primary signed it"
    );
    assert!(
        replica.events().iter().any(|e| e.kind == "cert_renewed"),
        "the replica stored the renewed certificate"
    );
    assert_eq!(after.meta.node_id, rid, "same node ID");
    crate::pki::verify_issued(&after.cert_pem, &after.ca_pem).unwrap();
    assert_eq!(replica.cert_generation(), 1);
    let (before_from, before_until) = validity_window(&before.cert_pem);
    let (after_from, after_until) = validity_window(&after.cert_pem);
    assert!(
        after_from >= before_from,
        "the renewed certificate starts no earlier"
    );
    assert!(
        after_until >= before_until,
        "the renewed certificate ends no earlier"
    );
    assert!(!crate::renew::due(&after.cert_pem));
    // Someone else's CSR is refused: the certificate names come from the asking peer.
    let csr = crate::pki::csr_for(&after.key_pem).unwrap();
    assert!(crate::renew::answer(&primary, "0123456789abcdef", csr.as_bytes()).is_err());
    // The primary (it holds the key) renews itself.
    crate::renew::renew_now(&primary).await.unwrap();
    // A forged certificate (another CA) fails verification.
    let other = crate::pki::new_ca("other").unwrap();
    assert!(crate::pki::verify_issued(&other.cert_pem, &after.ca_pem).is_err());
    let _ = stop_tx.send(true);
}

#[tokio::test(flavor = "multi_thread")]
async fn clu_001_a_token_for_another_ca_is_refused_before_the_secret_is_sent() {
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (addr_l, addr) = bound_port().await;
    let url = format!("https://{addr}");
    let real = Identity::init(a.path(), "real", vec![url.clone()], "k8s").unwrap();
    let other = Identity::init(b.path(), "other", vec![url.clone()], "k8s").unwrap();
    // A token from `other` pointed at `real`'s address: the CA pin fails in the handshake.
    let token = other.create_token(600, Some(vec![url.clone()])).unwrap();
    let (_stop_tx, stop) = watch::channel(false);
    tokio::spawn(serve_on(Cluster::new(real, "0.1.0"), addr_l, stop));
    listening(addr).await;
    let key = pki::new_node_key().unwrap();
    let req = JoinRequest {
        witness: false,
        ephemeral: false,
        secret: token.secret.clone(),
        csr_pem: key.csr_pem,
        advertise: vec![],
        site: "x".into(),
        eligible: false,
        version: "0.1.0".into(),
        assertion_key: String::new(),
    };
    let err = join(&token, &req).await.unwrap_err();
    assert!(err.contains("doesn't match the join token"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn clu_001_streams_need_a_cluster_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let (addr_l, addr) = bound_port().await;
    let url = format!("https://{addr}");
    let id = Identity::init(dir.path(), "home", vec![url.clone()], "k8s").unwrap();
    let token = id.create_token(600, Some(vec![url.clone()])).unwrap();
    let (_stop_tx, stop) = watch::channel(false);
    tokio::spawn(serve_on(Cluster::new(id, "0.1.0"), addr_l, stop));
    listening(addr).await;
    // Connect with the join-time TLS (CA pinned, no client certificate) and ask for a stream.
    let mut fp = [0u8; 32];
    for (i, b) in fp.iter_mut().enumerate() {
        *b = u8::from_str_radix(&token.ca_fp[i * 2..i * 2 + 2], 16).unwrap();
    }
    let p = provider();
    let mut cfg = ClientConfig::builder_with_provider(Arc::clone(&p))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCa { fp, provider: p }))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tls_connect(&url, Arc::new(cfg)).await.unwrap();
    let (mut send, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(conn);
    let r = send
        .send_request(
            Request::post(format!("https://{CLUSTER_NAME}/cluster/v1/stream"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
}

// REQ: CLU-008 — a round trip is monotonic time less the peer's hold time; a wall-clock step
// cannot make it 0 (the earlier wall-clock mix did).
#[test]
fn clu_008_round_trips_are_monotonic_less_the_hold() {
    let sent = tokio::time::Instant::now();
    let now = sent + Duration::from_millis(100);
    assert_eq!(echo_round_trip_ms(sent, now, 30), 70);
    assert_eq!(echo_round_trip_ms(sent, now, 0), 100);
    // A hold longer than the elapsed time saturates to 0 instead of going negative.
    assert_eq!(echo_round_trip_ms(sent, now, 500), 0);
}

// REQ: CLU-008 — two heartbeats sent in the same millisecond share a ts_ms; the newer is taken.
// An echo older than the kept window has no send instant (no sample).
#[test]
fn clu_008_an_echo_takes_the_newest_heartbeat_with_that_ts_and_none_past_the_window() {
    let t0 = tokio::time::Instant::now();
    let mut sent = VecDeque::new();
    remember_sent(&mut sent, 5, t0);
    remember_sent(&mut sent, 5, t0 + Duration::from_millis(3));
    assert_eq!(
        echoed_sent_at(&sent, 5),
        Some(t0 + Duration::from_millis(3))
    );
    assert_eq!(echoed_sent_at(&sent, 6), None);
    // The window keeps ECHO_KEPT heartbeats: the oldest falls out, and its echo gives no sample.
    let mut window = VecDeque::new();
    for ts in 1..=(ECHO_KEPT as u64 + 1) {
        remember_sent(&mut window, ts, t0);
    }
    assert_eq!(window.len(), ECHO_KEPT);
    assert_eq!(echoed_sent_at(&window, 1), None);
    assert_eq!(echoed_sent_at(&window, 2), Some(t0));
}

#[test]
fn clu_001_cluster_urls_default_to_port_8443() {
    assert_eq!(authority("https://10.0.0.1").unwrap(), "10.0.0.1:8443");
    assert_eq!(authority("https://pi.lan:9443/x").unwrap(), "pi.lan:9443");
    assert_eq!(authority("[fd00::1]").unwrap(), "[fd00::1]:8443");
    assert!(authority("https://").is_err());
}

/// A TCP proxy that delays every byte by `one_way` in each direction (latency without a
/// bandwidth cap): a simulated WAN for the CLU-003 propagation test.
async fn delay_proxy(to: SocketAddr, one_way: Duration) -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((client, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let Ok(server) = TcpStream::connect(to).await else {
                    return;
                };
                let (cr, cw) = client.into_split();
                let (sr, sw) = server.into_split();
                for (mut r, mut w) in [
                    (
                        Box::new(cr) as Box<dyn tokio::io::AsyncRead + Unpin + Send>,
                        Box::new(sw) as Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
                    ),
                    (Box::new(sr), Box::new(cw)),
                ] {
                    let (tx, mut rx) =
                        tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 64 * 1024];
                        loop {
                            match r.read(&mut buf).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => {
                                    if tx
                                        .send((
                                            tokio::time::Instant::now() + one_way,
                                            buf[..n].to_vec(),
                                        ))
                                        .is_err()
                                    {
                                        return;
                                    }
                                }
                            }
                        }
                    });
                    tokio::spawn(async move {
                        while let Some((at, data)) = rx.recv().await {
                            tokio::time::sleep_until(at).await;
                            if w.write_all(&data).await.is_err() {
                                return;
                            }
                        }
                        let _ = w.shutdown().await;
                    });
                }
            });
        }
    });
    addr
}

fn random_blob(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| {
            u8::try_from(i % 251)
                .unwrap_or(0)
                .wrapping_mul(31)
                .wrapping_add(seed)
        })
        .collect()
}

/// Publishes `config` + `shards` as manifest `seq`, signed with the CA key in `dir`.
fn publish(primary: &Cluster, dir: &std::path::Path, seq: u64, config: &[u8], shards: &[Vec<u8>]) {
    use crate::sync::{FilterRef, blob_ref};
    let ca_key = std::fs::read_to_string(crate::node::dir_of(dir).join("ca.key")).unwrap();
    let mut blobs = HashMap::new();
    let config_ref = blob_ref("config.json", config);
    blobs.insert(
        config_ref.hash.clone(),
        BlobSource::Bytes(Bytes::from(config.to_vec())),
    );
    let mut refs = Vec::new();
    for (i, s) in shards.iter().enumerate() {
        let r = blob_ref(&format!("subtree-{i}.fst"), s);
        blobs.insert(r.hash.clone(), BlobSource::Bytes(Bytes::from(s.clone())));
        refs.push(r);
    }
    let m = ClusterManifest {
        cluster_id: primary.identity.meta.cluster_id.clone(),
        epoch: 1,
        seq,
        created_ms: now_ms(),
        primary: primary.identity.meta.node_id.clone(),
        config: config_ref,
        filter: Some(FilterRef {
            version: seq,
            blobs: refs,
        }),
        ..ClusterManifest::default()
    };
    primary.publish(Signed::sign(&m, &ca_key).unwrap(), blobs);
}

// REQ: CLU-003 (T5.2 AC) — a list change ships only the changed blobs, and propagation is
// ≤ 5 s p95 across a simulated WAN (50 ms RTT).
#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)] // one scenario, start to finish
async fn clu_003_replicas_fetch_only_changed_blobs_and_converge_fast_over_a_wan() {
    let (pdir, rdir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (addr_l, addr) = bound_port().await;
    let wan = delay_proxy(addr, Duration::from_millis(25)).await;
    let url = format!("https://{wan}");
    let primary_id = Identity::init(pdir.path(), "home", vec![url.clone()], "home-pi").unwrap();
    let token = primary_id
        .create_token_for(
            600,
            None,
            crate::node::TokenGrants {
                eligible: true,
                witness: false,
            },
        )
        .unwrap();
    let primary = Cluster::new(primary_id, "0.1.0");
    let (stop_tx, stop) = watch::channel(false);
    tokio::spawn(serve_on(Arc::clone(&primary), addr_l, stop.clone()));
    listening(addr).await;

    let key = pki::new_node_key().unwrap();
    let req = JoinRequest {
        witness: false,
        ephemeral: false,
        secret: token.secret.clone(),
        csr_pem: key.csr_pem.clone(),
        advertise: vec![],
        site: "k8s".into(),
        eligible: true,
        version: "0.1.0".into(),
        assertion_key: String::new(),
    };
    let resp = join(&token, &req).await.unwrap();
    let replica_id =
        Identity::save_joined(rdir.path(), &key.key_pem, &resp, "k8s", true, vec![]).unwrap();
    let replica = Cluster::new(replica_id, "0.1.0");
    let store = BlobStore::open(rdir.path()).unwrap();

    // What the replica applied: (seq, config bytes, fetched blobs, when).
    let applied = Arc::new(Mutex::new(
        Vec::<(u64, Vec<u8>, usize, tokio::time::Instant)>::new(),
    ));
    {
        let (applied, store2) = (Arc::clone(&applied), store.clone());
        tokio::spawn(follow(
            Arc::clone(&replica),
            store.clone(),
            (0, 0),
            move |m| {
                let (applied, store) = (Arc::clone(&applied), store2.clone());
                async move {
                    let config = store.read(&m.config)?;
                    applied
                        .lock()
                        .unwrap()
                        .push((m.seq, config, 0, tokio::time::Instant::now()));
                    Ok(())
                }
            },
            stop.clone(),
        ));
    }
    tokio::spawn(dial(Arc::clone(&replica), stop.clone()));

    // Manifest 1: config + 8 shards of 512 KiB, all fetched.
    let mut shards: Vec<Vec<u8>> = (0..8).map(|i| random_blob(512 * 1024, i)).collect();
    publish(&primary, pdir.path(), 1, b"{\"v\":1}", &shards);
    for _ in 0..200 {
        if applied.lock().unwrap().iter().any(|x| x.0 == 1) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        applied.lock().unwrap().iter().any(|x| x.0 == 1),
        "not applied: {:?}; connected {:?}; members {}",
        replica.sync_status(),
        replica.connected_primary(),
        replica.members().len()
    );
    // The apply callback runs before follow() records the sync status: wait for that too.
    let r = Arc::clone(&replica);
    wait_until("version 1 is recorded as applied", move || {
        r.sync_status().seq == 1
    })
    .await;
    assert_eq!(replica.sync_status().fetched, 9);

    // Manifest 2: one shard changes; only it is fetched.
    shards[3] = random_blob(512 * 1024, 99);
    publish(&primary, pdir.path(), 2, b"{\"v\":1}", &shards);
    let a = Arc::clone(&applied);
    wait_for(|| a.lock().unwrap().iter().any(|x| x.0 == 2)).await;
    let r = Arc::clone(&replica);
    wait_until("version 2 is recorded as applied", move || {
        r.sync_status().seq == 2
    })
    .await;
    assert_eq!(
        replica.sync_status().fetched,
        1,
        "a list change ships only the changed blob"
    );
    // The primary's heartbeats learn what the replica applied.
    let p = Arc::clone(&primary);
    wait_for(|| p.members().first().is_some_and(|m| m.applied_seq == 2)).await;

    // 20 config changes over the 50 ms RTT link: p95 propagation ≤ 5 s.
    let mut times = Vec::new();
    for seq in 3..23u64 {
        let config = format!("{{\"v\":{seq}}}");
        let t0 = tokio::time::Instant::now();
        publish(&primary, pdir.path(), seq, config.as_bytes(), &shards);
        let a = Arc::clone(&applied);
        let mut done = None;
        for _ in 0..400 {
            if let Some(x) = a.lock().unwrap().iter().find(|x| x.0 == seq) {
                done = Some(x.3);
                assert_eq!(x.1, config.as_bytes());
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        times.push(
            done.expect("change never arrived")
                .saturating_duration_since(t0),
        );
    }
    times.sort();
    let p95 = times[(times.len() * 95).div_ceil(100) - 1];
    eprintln!(
        "propagation over 50 ms RTT: p50 {:?}, p95 {p95:?}",
        times[times.len() / 2]
    );
    assert!(p95 <= Duration::from_secs(5), "p95 {p95:?}");
    assert!(replica.sync_status().error.is_none());
    // CLU-008 — the round-trip time comes from heartbeat echoes (the proxy adds 50 ms), and the
    // timeline has the connection and the applies.
    let p = Arc::clone(&primary);
    wait_for(|| p.members().first().and_then(|m| m.rtt_ms).is_some()).await;
    let rtt = primary.members()[0].rtt_ms.unwrap();
    // At least the proxy's 50 ms. A first echo can queue behind a blob transfer on the same
    // stream, so the upper bound is loose.
    assert!((50..10_000).contains(&rtt), "rtt {rtt} ms");
    assert!(primary.members()[0].connected);
    let kinds: Vec<&str> = replica.events().iter().map(|e| e.kind).collect();
    assert!(
        kinds.contains(&"connected") && kinds.contains(&"applied"),
        "{kinds:?}"
    );
    assert!(primary.events().iter().any(|e| e.kind == "joined"));
    assert_eq!(replica.newest_seq(), 22);
    assert!(replica.behind_since().is_none());
    let _ = stop_tx.send(true);
}

// REQ: CLU-003 — a manifest that isn't signed by the cluster CA is ignored.
#[tokio::test(flavor = "multi_thread")]
async fn clu_003_unsigned_manifests_are_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::init(dir.path(), "home", vec!["https://127.0.0.1:1".into()], "x").unwrap();
    let node = Cluster::new(id, "0.1.0");
    let other = pki::new_ca("evil").unwrap();
    let m = ClusterManifest {
        cluster_id: node.identity.meta.cluster_id.clone(),
        epoch: 1,
        seq: 1,
        created_ms: 0,
        primary: "x".into(),
        config: crate::sync::blob_ref("config.json", b"{}"),
        filter: None,
        ..ClusterManifest::default()
    };
    let applied = Arc::new(Mutex::new(0));
    let (stop_tx, stop) = watch::channel(false);
    let a = Arc::clone(&applied);
    tokio::spawn(follow(
        Arc::clone(&node),
        BlobStore::open(dir.path()).unwrap(),
        (0, 0),
        move |_| {
            let a = Arc::clone(&a);
            async move {
                *a.lock().unwrap() += 1;
                Ok(())
            }
        },
        stop,
    ));
    node.incoming
        .send_replace(Some(Arc::new(Signed::sign(&m, &other.key_pem).unwrap())));
    let n = Arc::clone(&node);
    wait_for(|| n.sync_status().error.is_some()).await;
    assert_eq!(*applied.lock().unwrap(), 0);
    let _ = stop_tx.send(true);
}

// REQ: CLU-005 (ADR-051) — a primary that's fenced (stepped down to a newer epoch) can't
// publish any more, least of all in the new primary's epoch; before that, it publishes as usual.
#[test]
fn clu_005_a_fenced_primary_never_publishes() {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::init(
        dir.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    let c = Cluster::new(id, "0.1.0");
    let (role, epoch) = c.role();
    assert_eq!(role, Role::Primary);
    let signed = || crate::sync::Signed {
        json: b"{}".to_vec(),
        sig: Vec::new(),
    };
    assert!(c.publish_as(epoch, signed(), HashMap::new()));
    assert!(c.published().is_some());
    // A newer primary appears: this node steps down.
    c.set_role(Role::Replica, epoch + 1).unwrap();
    assert!(
        !c.publish_as(epoch, signed(), HashMap::new()),
        "old epoch: fenced"
    );
    assert!(
        !c.publish_as(epoch + 1, signed(), HashMap::new()),
        "the new epoch isn't this node's to publish in"
    );
}

// REQ: CLU-013 (ADR-116) — two heads: a canary version reaches only its peers (every send
// path asks `head_for`), everyone else and an unknown peer get the stable one; a new stable
// publish ends the canary head; a fenced node can't start one.
#[test]
fn clu_013_the_canary_head_reaches_only_its_peers() {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::init(
        dir.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    let c = Cluster::new(id, "0.1.0");
    let (_, epoch) = c.role();
    let signed = |v: &str| crate::sync::Signed {
        json: v.as_bytes().to_vec(),
        sig: Vec::new(),
    };
    assert!(c.publish_as(epoch, signed("stable"), HashMap::new()));
    assert!(c.canary().is_none());
    let peers: std::collections::BTreeSet<String> = ["pod-a".to_owned()].into();
    let mut blobs = HashMap::new();
    blobs.insert("h".repeat(64), BlobSource::Bytes(Bytes::from_static(b"x")));
    assert!(c.publish_canary_as(epoch, signed("canary"), peers, blobs));
    let json = |s: Option<Arc<Signed>>| String::from_utf8(s.unwrap().json.clone()).unwrap();
    assert_eq!(json(c.head_for(Some("pod-a"))), "canary");
    assert_eq!(json(c.head_for(Some("pi"))), "stable", "a non-canary peer");
    assert_eq!(json(c.head_for(None)), "stable", "an unknown peer");
    assert_eq!(json(c.published()), "stable");
    assert!(
        c.served.lock().unwrap().contains_key(&"h".repeat(64)),
        "canary blobs served"
    );
    // Promotion (or a pin) publishes a new stable head: the canary head ends.
    assert!(c.publish_as(epoch, signed("next"), HashMap::new()));
    assert!(c.canary().is_none());
    assert_eq!(json(c.head_for(Some("pod-a"))), "next");
    c.set_role(Role::Replica, epoch + 1).unwrap();
    assert!(!c.publish_canary_as(
        epoch,
        signed("late"),
        ["pod-a".into()].into(),
        HashMap::new()
    ));
}

// REQ: CLU-009 — a resolver pod shutting down leaves at once (no "down" member until it
// expires); a member that isn't ephemeral can't be removed that way. A pod that dies without
// leaving still expires as before (see the test above).
#[tokio::test(flavor = "multi_thread")]
async fn clu_009_a_pod_that_shuts_down_leaves_at_once() {
    let (pdir, rdir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (addr_l, addr) = bound_port().await;
    let url = format!("https://{addr}");
    let primary = Identity::init(pdir.path(), "home", vec![url.clone()], "k8s").unwrap();
    let primary = Cluster::new(primary, "0.1.0");
    primary.set_bootstrap_secret("s3cret-shared-by-helm".into());
    let (stop_tx, stop) = watch::channel(false);
    tokio::spawn(serve_on(Arc::clone(&primary), addr_l, stop.clone()));
    listening(addr).await;
    let token = bootstrap_token(&url, "s3cret-shared-by-helm")
        .await
        .unwrap();
    let key = pki::new_node_key().unwrap();
    let req = JoinRequest {
        witness: false,
        ephemeral: true,
        secret: token.secret.clone(),
        csr_pem: key.csr_pem.clone(),
        advertise: vec![],
        site: "k8s".into(),
        eligible: false,
        version: "0.1.0".into(),
        assertion_key: String::new(),
    };
    let resp = join(&token, &req).await.unwrap();
    let pod =
        Identity::save_joined(rdir.path(), &key.key_pem, &resp, "k8s", false, vec![]).unwrap();
    let pod = Cluster::new(pod, "0.1.0");
    let id = pod.identity.meta.node_id.clone();
    let (pod_stop_tx, pod_stop) = watch::channel(false);
    tokio::spawn(dial(Arc::clone(&pod), pod_stop));
    let (p, q) = (Arc::clone(&primary), Arc::clone(&pod));
    wait_for(|| p.members().iter().any(|m| m.connected)).await;
    wait_for(|| q.reachable_primary().is_some()).await;

    pod.leave(Duration::from_secs(2)).await.unwrap();
    assert!(
        !primary.members().iter().any(|m| m.node_id == id),
        "gone from the members"
    );
    assert!(
        !primary.identity.registry().iter().any(|n| n.node_id == id),
        "gone from the registry"
    );
    assert!(
        primary
            .events()
            .iter()
            .any(|e| e.kind == "left" && e.node == id)
    );

    // The primary itself (not ephemeral) can't be removed that way.
    let me = primary.identity.meta.node_id.clone();
    assert!(primary.remove_ephemeral(&me).is_err());

    let _ = pod_stop_tx.send(true);
    let _ = stop_tx.send(true);
}

// REQ: CLU-002, CLU-009 — a pod that left isn't a reachable peer any more. Otherwise every
// federated read asked it, timed out, and the dashboard said "<node id> didn't answer".
#[tokio::test(flavor = "multi_thread")]
async fn clu_002_a_pod_that_left_is_not_asked_by_federated_reads() {
    let (pdir, rdir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (addr_l, addr) = bound_port().await;
    let url = format!("https://{addr}");
    let primary = Identity::init(pdir.path(), "home", vec![url.clone()], "k8s").unwrap();
    let primary = Cluster::new(primary, "0.1.0");
    primary.set_bootstrap_secret("s3cret-shared-by-helm".into());
    let (stop_tx, stop) = watch::channel(false);
    tokio::spawn(serve_on(Arc::clone(&primary), addr_l, stop.clone()));
    listening(addr).await;
    let token = bootstrap_token(&url, "s3cret-shared-by-helm")
        .await
        .unwrap();
    let key = pki::new_node_key().unwrap();
    let req = JoinRequest {
        witness: false,
        ephemeral: true,
        secret: token.secret.clone(),
        csr_pem: key.csr_pem.clone(),
        advertise: vec![],
        site: "k8s".into(),
        eligible: false,
        version: "0.1.0".into(),
        assertion_key: String::new(),
    };
    let resp = join(&token, &req).await.unwrap();
    let pod =
        Identity::save_joined(rdir.path(), &key.key_pem, &resp, "k8s", false, vec![]).unwrap();
    let pod = Cluster::new(pod, "0.1.0");
    let id = pod.identity.meta.node_id.clone();
    let (pod_stop_tx, pod_stop) = watch::channel(false);
    tokio::spawn(dial(Arc::clone(&pod), pod_stop));
    let (p, q) = (Arc::clone(&primary), Arc::clone(&pod));
    wait_for(|| p.reachable_peers().contains(&id)).await;
    wait_for(|| q.reachable_primary().is_some()).await;

    pod.leave(Duration::from_secs(2)).await.unwrap();
    assert!(
        !primary.reachable_peers().contains(&id),
        "a pod that left is still listed as a reachable peer"
    );
    let _ = pod_stop_tx.send(true);
    let _ = stop_tx.send(true);
}

// REQ: CLU-001, CLU-009 (ADR-051, ADR-058) — a member decides nothing about its own standing:
// a join with the shared bootstrap secret is an ephemeral member whatever it asks for, and a
// Hello can't make a known member eligible, so the cluster key is never shared on a peer's
// say-so. A join token may still bring an eligible node, which then gets the key.
#[test]
fn clu_009_a_bootstrap_join_or_a_hello_cannot_claim_eligibility() {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::init(
        dir.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    let primary = Cluster::new(id, "0.1.0");
    let key = pki::new_node_key().unwrap();
    let req = JoinRequest {
        witness: true,
        ephemeral: false,
        secret: "s3cret".into(),
        csr_pem: key.csr_pem.clone(),
        advertise: vec![],
        site: "k8s".into(),
        eligible: true,
        version: "0.1.0".into(),
        assertion_key: String::new(),
    };
    let resp = primary.identity.accept_join(&req, Some("s3cret")).unwrap();
    let record = |id: &str| {
        primary
            .identity
            .registry()
            .into_iter()
            .find(|n| n.node_id == id)
            .unwrap()
    };
    let rec = record(&resp.node_id);
    assert!(
        rec.ephemeral && !rec.eligible && !rec.witness && !rec.voter(),
        "a bootstrap join is ephemeral: {rec:?}"
    );
    // Its Hello claims eligibility: the registry keeps what the join decided, and no key
    // share is due.
    let mut peer = Some(resp.node_id.clone());
    let hello = Frame {
        body: Some(Body::Hello(Hello {
            protocol: PROTOCOL,
            cluster_id: primary.identity.meta.cluster_id.clone(),
            node_id: resp.node_id.clone(),
            version: "0.1.0".into(),
            site: "k8s".into(),
            eligible: true,
            advertise: vec![],
            epoch: 1,
            applied_seq: 0,
            primary: false,
            config_source: String::new(),
            instance: String::new(),
            features: Vec::new(),
            api_url: String::new(),
            source_commit: String::new(),
        })),
    };
    primary
        .on_frame(&mut peer, hello, "inbound", &EchoSlot::default())
        .unwrap();
    assert!(
        !record(&resp.node_id).eligible,
        "a Hello can't raise eligibility"
    );
    assert!(primary.key_share_for(&resp.node_id).is_none());
    // An eligible token may bring an eligible node, and then the key share is due.
    let token = primary
        .identity
        .create_token_for(
            60,
            None,
            crate::node::TokenGrants {
                eligible: true,
                witness: false,
            },
        )
        .unwrap();
    let key2 = pki::new_node_key().unwrap();
    let req2 = JoinRequest {
        witness: false,
        ephemeral: false,
        secret: token.secret,
        csr_pem: key2.csr_pem,
        advertise: vec![],
        site: "pi".into(),
        eligible: true,
        version: "0.1.0".into(),
        assertion_key: String::new(),
    };
    let resp2 = primary.identity.accept_join(&req2, Some("s3cret")).unwrap();
    assert!(record(&resp2.node_id).eligible && !record(&resp2.node_id).ephemeral);
    assert!(primary.key_share_for(&resp2.node_id).is_some());
}

// REQ: CLU-005 (ADR-051) — a newer epoch in a Hello or heartbeat fences the primary only when
// it comes from a voter: an ephemeral member's frames (unsigned, from a resolver pod that
// could be compromised) never demote it.
#[test]
#[allow(clippy::too_many_lines)]
fn clu_005_only_voters_can_fence_the_primary() {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::init(
        dir.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    let primary = Cluster::new(id, "0.1.0");
    let join = |eligible: bool, ephemeral: bool, site: &str| {
        let key = pki::new_node_key().unwrap();
        let grants = crate::node::TokenGrants {
            eligible,
            witness: false,
        };
        let token = primary.identity.create_token_for(60, None, grants).unwrap();
        primary
            .identity
            .accept_join(
                &JoinRequest {
                    witness: false,
                    ephemeral,
                    secret: token.secret,
                    csr_pem: key.csr_pem,
                    advertise: vec![],
                    site: site.into(),
                    eligible,
                    version: "0.1.0".into(),
                    assertion_key: String::new(),
                },
                None,
            )
            .unwrap()
            .node_id
    };
    let pod = join(false, true, "k8s");
    let pi = join(true, false, "pi");
    let hello = |node_id: &str, epoch: u64, eligible: bool| Frame {
        body: Some(Body::Hello(Hello {
            protocol: PROTOCOL,
            cluster_id: primary.identity.meta.cluster_id.clone(),
            node_id: node_id.to_owned(),
            version: "0.1.0".into(),
            site: "x".into(),
            eligible,
            advertise: vec![],
            epoch,
            applied_seq: 0,
            primary: true,
            config_source: String::new(),
            instance: String::new(),
            features: Vec::new(),
            api_url: String::new(),
            source_commit: String::new(),
        })),
    };
    let heartbeat = |epoch: u64| Frame {
        body: Some(Body::Heartbeat(Heartbeat {
            ts_ms: 1,
            epoch,
            ..Heartbeat::default()
        })),
    };
    assert_eq!(primary.role(), (Role::Primary, 1));
    let echo = EchoSlot::default();
    // The pod claims to be the primary of epoch 99: ignored.
    let mut peer = Some(pod.clone());
    primary
        .on_frame(&mut peer, hello(&pod, 99, false), "inbound", &echo)
        .unwrap();
    primary
        .on_frame(&mut peer, heartbeat(100), "inbound", &echo)
        .unwrap();
    assert_eq!(
        primary.role(),
        (Role::Primary, 1),
        "a pod can't fence the primary"
    );
    // Claiming eligibility in the same Hello doesn't make it a voter first (review 05-01).
    primary
        .on_frame(&mut peer, hello(&pod, 101, true), "inbound", &echo)
        .unwrap();
    assert_eq!(
        primary.role(),
        (Role::Primary, 1),
        "nor by claiming to be eligible"
    );
    assert!(primary.is_primary());
    // REQ: CLU-005 — an old primary's key (it came back before it learned the newer epoch)
    // is refused without ending the stream: the frame is ignored, nothing is stored.
    let mut peer = Some(pi.clone());
    primary
        .on_frame(&mut peer, hello(&pi, 0, true), "inbound", &echo)
        .unwrap();
    let key = Frame {
        body: Some(Body::KeyShare(crate::wire::KeyShare {
            ca_key_pem: "not a key".into(),
            next_ca_key_pem: String::new(),
        })),
    };
    assert_eq!(primary.on_frame(&mut peer, key, "inbound", &echo), Ok(()));
    // An eligible node announcing epoch 2 (it was promoted): fenced.
    primary
        .on_frame(&mut peer, hello(&pi, 2, false), "inbound", &echo)
        .unwrap();
    assert_eq!(primary.role(), (Role::Replica, 2));
}

// REQ: CLU-001 (review 05-07) — join tokens are listed by ID (never the secret) and can be
// revoked before they expire; a revoked token no longer joins.
#[test]
fn clu_001_join_tokens_can_be_listed_and_revoked() {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::init(
        dir.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    let a = id.create_token(600, None).unwrap();
    let b = id.create_token(60, None).unwrap();
    let id_of = |t: &crate::token::Token| {
        crate::node::token_id(&crate::token::Token::secret_hash(&t.secret)).to_owned()
    };
    let listed: Vec<String> = id.tokens().into_iter().map(|(t, _, _)| t).collect();
    assert_eq!(
        listed,
        vec![id_of(&b), id_of(&a)],
        "soonest to expire first"
    );
    assert!(listed.iter().all(|t| !a.secret.contains(t.as_str())));
    assert!(id.revoke_token("abc").is_err(), "too short to be safe");
    assert_eq!(id.revoke_token(&id_of(&a)).unwrap(), 1);
    assert_eq!(id.revoke_token(&id_of(&a)).unwrap(), 0, "already gone");
    assert_eq!(id.tokens().len(), 1);
    let join = |secret: String| JoinRequest {
        witness: false,
        ephemeral: false,
        secret,
        csr_pem: pki::new_node_key().unwrap().csr_pem,
        advertise: vec![],
        site: "pi".into(),
        eligible: false,
        version: "0.1.0".into(),
        assertion_key: String::new(),
    };
    assert!(
        id.accept_join(&join(a.secret.clone()), None).is_err(),
        "revoked"
    );
    assert!(id.accept_join(&join(b.secret.clone()), None).is_ok());
}

// REQ: CLU-001 (review 05 q1, ADR-051) — a join token says what it may bring: a plain one
// brings a plain member, never an eligible node (which would get the cluster key) or a witness.
#[test]
fn clu_001_a_plain_join_token_brings_a_plain_member() {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::init(
        dir.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    let primary = Cluster::new(id, "0.1.0");
    let plain = primary.identity.create_token(60, None).unwrap();
    let asks_eligible = |secret: String| JoinRequest {
        witness: false,
        ephemeral: false,
        secret,
        csr_pem: pki::new_node_key().unwrap().csr_pem,
        advertise: vec![],
        site: "pi".into(),
        eligible: true,
        version: "0.1.0".into(),
        assertion_key: String::new(),
    };
    let e = primary
        .identity
        .accept_join(&asks_eligible(plain.secret.clone()), Some("s3cret"))
        .unwrap_err();
    assert!(e.contains("--eligible"), "{e}");
    let mut as_witness = asks_eligible(plain.secret);
    as_witness.witness = true;
    assert!(
        primary
            .identity
            .accept_join(&as_witness, None)
            .unwrap_err()
            .contains("--witness")
    );
    let mut plain_member = asks_eligible(primary.identity.create_token(60, None).unwrap().secret);
    plain_member.eligible = false;
    assert!(primary.identity.accept_join(&plain_member, None).is_ok());
}

// REQ: CLU-013 — a node running a canary version counts as at the stable version it would
// replace, so the nodes waiting out the bake aren't behind; without a canary version it's at
// its applied version.
#[test]
fn clu_013_lag_counts_stable_versions_only() {
    assert_eq!(stable_seq(8, 7), 7, "a canary of 7 running 8");
    assert_eq!(stable_seq(8, 0), 8);
    // Plain replicas at 7, a canary and the primary at 8 (of 7): nobody is behind.
    let newest = [stable_seq(7, 0), stable_seq(8, 7), stable_seq(8, 7)]
        .into_iter()
        .max()
        .unwrap();
    assert_eq!(newest, 7);
    // A replica still at 6 is.
    assert!(stable_seq(6, 0) < newest);
}

// REQ: CLU-005, CLU-009 (T10.7, ADR-143) — a member the registry doesn't know (a resolver pod
// that left, or expired, and reconnected with its still-valid certificate) is trusted with
// nothing: its Hello's claim of eligibility doesn't stick, it gets no key share, its higher
// epoch doesn't fence the primary, and its vote requests are refused.
#[test]
fn clu_005_an_unknown_member_is_trusted_with_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::init(
        dir.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    let primary = Cluster::new(id, "0.1.0");
    let key = pki::new_node_key().unwrap();
    let req = JoinRequest {
        witness: false,
        ephemeral: true,
        secret: "s3cret".into(),
        csr_pem: key.csr_pem.clone(),
        advertise: vec![],
        site: "k8s".into(),
        eligible: false,
        version: "0.1.0".into(),
        assertion_key: String::new(),
    };
    let resp = primary.identity.accept_join(&req, Some("s3cret")).unwrap();
    let pod = resp.node_id.clone();
    // It leaves: the registry forgets it, but its certificate still opens a stream.
    primary.remove_ephemeral(&pod).unwrap();
    assert!(!primary.identity.registry().iter().any(|n| n.node_id == pod));
    let before = primary.role();

    let mut peer = Some(pod.clone());
    let hello = Frame {
        body: Some(Body::Hello(Hello {
            protocol: PROTOCOL,
            cluster_id: primary.identity.meta.cluster_id.clone(),
            node_id: pod.clone(),
            version: "0.1.0".into(),
            site: "k8s".into(),
            eligible: true,
            advertise: vec![],
            epoch: before.1 + 50,
            applied_seq: 0,
            primary: false,
            config_source: String::new(),
            instance: String::new(),
            features: Vec::new(),
            api_url: String::new(),
            source_commit: String::new(),
        })),
    };
    primary
        .on_frame(&mut peer, hello, "inbound", &EchoSlot::default())
        .unwrap();
    let rec = primary
        .identity
        .registry()
        .into_iter()
        .find(|n| n.node_id == pod)
        .unwrap();
    assert!(
        rec.ephemeral && !rec.eligible && !rec.witness,
        "back as a plain ephemeral member: {rec:?}"
    );
    assert!(primary.key_share_for(&pod).is_none(), "no cluster key");
    assert!(!primary.may_announce_epoch(&pod));
    assert!(!primary.may_announce_epoch("never-seen"));
    assert_eq!(
        primary.role(),
        before,
        "its epoch doesn't fence the primary"
    );

    let ask = crate::election::Ask {
        epoch: before.1 + 50,
        candidate: pod.clone(),
        round: 1,
        pre: false,
        applied: Default::default(),
        fallback: None,
    };
    let err =
        crate::failover::answer(&primary, &pod, &serde_json::to_vec(&ask).unwrap()).unwrap_err();
    assert!(err.contains("eligible"), "{err}");
    assert_eq!(primary.identity.ballot().epoch, 0, "the ballot didn't move");
}

// REQ: CLU-002 (T10.7) — an RPC answer counts only on the stream of the peer that was asked:
// another member can't answer, or fail, a call made to someone else.
#[test]
fn clu_002_an_answer_counts_only_from_the_peer_asked() {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::init(
        dir.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    let c = Cluster::new(id, "0.1.0");
    let (done, mut answer) = tokio::sync::oneshot::channel();
    c.pending
        .lock()
        .unwrap()
        .insert(7, ("node-a".to_owned(), done));
    let reply = |text: &str| Frame {
        body: Some(Body::RpcResponse(RpcResponse {
            id: 7,
            body: text.as_bytes().to_vec(),
            error: String::new(),
            secret: false,
        })),
    };
    let mut other = Some("node-b".to_owned());
    c.on_frame(&mut other, reply("forged"), "inbound", &EchoSlot::default())
        .unwrap();
    assert!(answer.try_recv().is_err(), "not from node-b");
    let mut before_hello = None;
    c.on_frame(
        &mut before_hello,
        reply("forged"),
        "inbound",
        &EchoSlot::default(),
    )
    .unwrap();
    assert!(answer.try_recv().is_err(), "not before a Hello");
    let mut asked = Some("node-a".to_owned());
    c.on_frame(&mut asked, reply("real"), "inbound", &EchoSlot::default())
        .unwrap();
    assert_eq!(answer.try_recv().unwrap().unwrap().body, b"real");
}

// REQ: CLU-003 (T10.7, ADR-143) — the users and tokens (password hashes, TOTP secrets) aren't
// served to a resolver pod: it fetches everything else in the manifest, and is refused that.
#[tokio::test(flavor = "multi_thread")]
async fn clu_003_users_and_tokens_are_not_served_to_pods() {
    use crate::sync::blob_ref;
    let (pdir, rdir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (addr_l, addr) = bound_port().await;
    let url = format!("https://{addr}");
    let primary = Identity::init(pdir.path(), "home", vec![url.clone()], "k8s").unwrap();
    let primary = Cluster::new(primary, "0.1.0");
    primary.set_bootstrap_secret("s3cret-shared-by-helm".into());
    let (stop_tx, stop) = watch::channel(false);
    tokio::spawn(serve_on(Arc::clone(&primary), addr_l, stop.clone()));
    listening(addr).await;
    let token = bootstrap_token(&url, "s3cret-shared-by-helm")
        .await
        .unwrap();
    let key = pki::new_node_key().unwrap();
    let req = JoinRequest {
        witness: false,
        ephemeral: true,
        secret: token.secret.clone(),
        csr_pem: key.csr_pem.clone(),
        advertise: vec![],
        site: "k8s".into(),
        eligible: false,
        version: "0.1.0".into(),
        assertion_key: String::new(),
    };
    let resp = join(&token, &req).await.unwrap();
    let pod =
        Identity::save_joined(rdir.path(), &key.key_pem, &resp, "k8s", false, vec![]).unwrap();
    let pod = Cluster::new(pod, "0.1.0");
    let (pod_stop_tx, pod_stop) = watch::channel(false);
    tokio::spawn(dial(Arc::clone(&pod), pod_stop));
    let q = Arc::clone(&pod);
    wait_for(|| q.reachable_primary().is_some()).await;

    let ca_key = std::fs::read_to_string(crate::node::dir_of(pdir.path()).join("ca.key")).unwrap();
    let (config, users) = (b"{}".to_vec(), br#"{"users":[]}"#.to_vec());
    let (config_ref, users_ref) = (
        blob_ref("config.json", &config),
        blob_ref("identities.json", &users),
    );
    let mut blobs = HashMap::new();
    blobs.insert(
        config_ref.hash.clone(),
        BlobSource::Bytes(Bytes::from(config)),
    );
    blobs.insert(
        users_ref.hash.clone(),
        BlobSource::Bytes(Bytes::from(users)),
    );
    let m = ClusterManifest {
        cluster_id: primary.identity.meta.cluster_id.clone(),
        epoch: 1,
        seq: 1,
        created_ms: now_ms(),
        primary: primary.identity.meta.node_id.clone(),
        config: config_ref.clone(),
        identities: Some(users_ref.clone()),
        ..ClusterManifest::default()
    };
    primary.publish(Signed::sign(&m, &ca_key).unwrap(), blobs);
    assert_eq!(
        m.blobs_for(true),
        vec![&config_ref],
        "a pod doesn't ask for them"
    );
    assert_eq!(m.blobs_for(false).len(), 2);

    let store = BlobStore::open(rdir.path()).unwrap();
    assert_eq!(pod.fetch(&[config_ref], &store).await.unwrap(), 1);
    let err = pod.fetch(&[users_ref], &store).await.unwrap_err();
    assert!(err.contains("403"), "{err}");
    let _ = pod_stop_tx.send(true);
    let _ = stop_tx.send(true);
}

// REQ: CLU-001 (ADR-051; GitHub issue #4) — a replica that couldn't reach the primary and
// settled on a peer goes back to the primary once it answers. The primary advertises a URL
// that nothing answers on (like an in-cluster Service name seen from outside Kubernetes), and
// a peer replica is another candidate. The stream to that peer used to be kept for good, and
// the primary's URLs were never tried again.
#[tokio::test(flavor = "multi_thread")]
async fn clu_001_a_replica_on_a_peer_goes_back_to_the_primary() {
    replica_with_a_dead_primary_url(Start::After).await;
}

// REQ: CLU-001 (GitHub issue #43) — the same, when the primary has opened its own stream to the
// replica before it answers on its URL (the primary dials eligible nodes too). That stream
// made the replica look attached to the primary, so it stayed on the peer and fetched every
// blob from it: 404 on each new blocklist.
#[tokio::test(flavor = "multi_thread")]
async fn clu_001_a_replica_on_a_peer_goes_back_while_the_primary_dials_it() {
    replica_with_a_dead_primary_url(Start::AfterDialingIn).await;
}

// The same cluster with the primary up from the start: the dead URL is skipped and the
// replica reaches the primary at once. It keeps the test above honest: when that one fails,
// it's the return to the primary that doesn't happen, not the set-up.
#[tokio::test(flavor = "multi_thread")]
async fn clu_001_a_replica_skips_a_dead_primary_url() {
    replica_with_a_dead_primary_url(Start::First).await;
}

/// When the primary of [`replica_with_a_dead_primary_url`] comes up.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Start {
    /// Before the replica starts.
    First,
    /// After the replica has settled on the peer.
    After,
    /// After the replica has settled on the peer, and only once the primary has opened its
    /// own stream to the replica.
    AfterDialingIn,
}

/// One replica, one peer replica, and a primary whose first advertised URL is dead; `start`
/// says when the primary comes up.
#[allow(clippy::too_many_lines)] // one scenario: join, settle on the peer, go back
async fn replica_with_a_dead_primary_url(start: Start) {
    let primary_first = start == Start::First;
    let (pdir, adir, bdir) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let (p_l, p_addr) = bound_port().await;
    let (b_l, b_addr) = bound_port().await;
    // Bound but never listened on: connections are refused, and the port stays ours.
    let dead_port = tokio::net::TcpSocket::new_v4().unwrap();
    dead_port.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let dead = dead_port.local_addr().unwrap();
    let (p_url, b_url) = (format!("https://{p_addr}"), format!("https://{b_addr}"));
    // Where the replica serves, for the primary's own stream to it.
    let (r_l, r_addr) = bound_port().await;
    let primary = Identity::init(
        pdir.path(),
        "home",
        vec![format!("https://{dead}"), p_url.clone()],
        "k8s",
    )
    .unwrap();
    let token = primary
        .create_token_for(
            600,
            Some(vec![p_url.clone()]),
            crate::node::TokenGrants {
                eligible: true,
                witness: false,
            },
        )
        .unwrap();
    let join_node = |dir: &std::path::Path, site: &str, eligible: bool, advertise: Vec<String>| {
        let key = pki::new_node_key().unwrap();
        let req = JoinRequest {
            witness: false,
            ephemeral: false,
            secret: token.secret.clone(),
            csr_pem: key.csr_pem.clone(),
            advertise: advertise.clone(),
            site: site.into(),
            eligible,
            version: "0.1.0".into(),
            assertion_key: String::new(),
        };
        let resp = primary.accept_join(&req, None).unwrap();
        Identity::save_joined(dir, &key.key_pem, &resp, site, eligible, advertise).unwrap()
    };
    let peer = join_node(bdir.path(), "pi", true, vec![b_url.clone()]);
    let replica = join_node(adir.path(), "lxc", false, vec![]);
    // What replication gives a replica: the registry, with the peer in it.
    replica.save_registry(&primary.registry()).unwrap();
    let (primary_id, peer_id) = (primary.meta.node_id.clone(), peer.meta.node_id.clone());

    let (peer, replica) = (Cluster::new(peer, "0.1.0"), Cluster::new(replica, "0.1.0"));
    let (stop_tx, stop) = watch::channel(false);
    tokio::spawn(serve_on(Arc::clone(&peer), b_l, stop.clone()));
    tokio::spawn(serve_on(Arc::clone(&replica), r_l, stop.clone()));
    let mut primary = Some(primary);
    let mut start_primary = || {
        let c = Cluster::new(primary.take().unwrap(), "0.1.0");
        if start == Start::AfterDialingIn {
            // The primary's stream to the replica comes up first; its URL answers later.
            let cfg = client_config(&c.identity.reload()).unwrap();
            let (c2, r_url) = (Arc::clone(&c), format!("https://{r_addr}"));
            tokio::spawn(async move {
                let _ = stream_once(c2, &r_url, cfg, true, Arc::new(Switch::default())).await;
            });
        }
        c
    };
    let mut p_l = Some(p_l);
    let mut serve_primary = |c: &Arc<Cluster>| {
        tokio::spawn(serve_on(Arc::clone(c), p_l.take().unwrap(), stop.clone()));
    };
    let _primary = primary_first.then(|| {
        let c = start_primary();
        serve_primary(&c);
        c
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    tokio::spawn(dial(Arc::clone(&replica), stop.clone()));
    let connected_to = |id: String| {
        let r = Arc::clone(&replica);
        move || r.members().iter().any(|m| m.node_id == id && m.connected)
    };
    if primary_first {
        wait_until("the replica reaches the primary", connected_to(primary_id)).await;
    } else {
        // Nothing but the peer answers: the replica settles on it.
        wait_until("the replica attaches to the peer", connected_to(peer_id)).await;
        // The primary comes up. The replica must find its way back, not stay on the peer.
        let c = start_primary();
        if start == Start::AfterDialingIn {
            let r = Arc::clone(&replica);
            let id = primary_id.clone();
            wait_until("the primary's stream to the replica is up", move || {
                r.members()
                    .iter()
                    .any(|m| m.node_id == id && m.primary && m.connected)
            })
            .await;
            assert_eq!(replica.connected_primary(), Some(b_url.clone()));
            // Its own stream is still to the peer, which serves no blobs: fetches go to the
            // primary's URLs, never the peer's.
            assert!(!replica.main_link_to_primary());
            let urls = replica.fetch_urls();
            assert!(!urls.contains(&b_url), "{urls:?}");
            assert!(urls.contains(&p_url), "{urls:?}");
        }
        serve_primary(&c);
        let (r, p) = (Arc::clone(&replica), p_url.clone());
        // The stream's URL is set before the primary's membership marks it as the primary, so
        // wait for both: the assertion below reads the membership (a CI flake on the base too).
        wait_until(
            "the replica's own stream goes back to the primary",
            move || r.connected_primary().as_ref() == Some(&p) && r.main_link_to_primary(),
        )
        .await;
        assert!(replica.main_link_to_primary());
        // REQ: CLU-005 (T24.38, ADR-1018) - the move back is on purpose: neither the replica nor
        // the fallback peer it left records a link drop. The peer's record is read once it sees
        // the stream gone (the drop is recorded before that is shown).
        let (pe, rid) = (Arc::clone(&peer), replica.identity.meta.node_id.clone());
        wait_until(
            "the fallback peer sees the replica's stream end",
            move || !pe.members().iter().any(|m| m.node_id == rid && m.connected),
        )
        .await;
        let window = Duration::from_secs(600);
        assert!(replica.link_drops(window).is_empty(), "replica drops");
        assert!(
            peer.link_drops(window).is_empty(),
            "peer drops: {:?}",
            peer.link_drops(window)
        );
        let _primary = c;
    }
    assert_eq!(replica.connected_primary(), Some(p_url));
    let _ = stop_tx.send(true);
}

// REQ: CLU-001 (ADR-051; GitHub issue #4) — the URLs a replica looks at for the primary leave out
// the nodes it knows are not primary. A joining URL can belong to an old primary that is a
// replica now: moving to it would only leave the replica to move again.
#[test]
fn clu_001_primary_urls_leave_out_nodes_known_not_to_be_primary() {
    let (pdir, rdir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (old, new) = (
        "https://127.0.0.1:1".to_owned(),
        "https://127.0.0.1:2".to_owned(),
    );
    let primary = Identity::init(pdir.path(), "home", vec![old.clone()], "k8s").unwrap();
    let token = primary
        .create_token_for(
            60,
            None,
            crate::node::TokenGrants {
                eligible: false,
                witness: false,
            },
        )
        .unwrap();
    let key = pki::new_node_key().unwrap();
    let req = JoinRequest {
        witness: false,
        ephemeral: false,
        secret: token.secret.clone(),
        csr_pem: key.csr_pem.clone(),
        advertise: vec![],
        site: "pi".into(),
        eligible: false,
        version: "0.1.0".into(),
        assertion_key: String::new(),
    };
    let resp = primary.accept_join(&req, None).unwrap();
    let replica =
        Identity::save_joined(rdir.path(), &key.key_pem, &resp, "pi", false, vec![]).unwrap();
    assert_eq!(replica.meta.primary_urls, [old.as_str()]);
    let replica = Cluster::new(replica, "0.1.0");
    let hello = |node: &str, url: &str, primary: bool, epoch: u64| Frame {
        body: Some(Body::Hello(Hello {
            protocol: PROTOCOL,
            cluster_id: replica.identity.meta.cluster_id.clone(),
            node_id: node.into(),
            version: "0.1.0".into(),
            site: "k8s".into(),
            eligible: true,
            advertise: vec![url.into()],
            epoch,
            applied_seq: 0,
            primary,
            config_source: String::new(),
            instance: String::new(),
            features: Vec::new(),
            api_url: String::new(),
            source_commit: String::new(),
        })),
    };
    // Nothing is known yet: the URL it joined with.
    assert_eq!(replica.primary_urls(), [old.as_str()]);
    // The old primary says it isn't one any more: its URL is left out.
    let mut peer = None;
    replica
        .on_frame(
            &mut peer,
            hello("old", &old, false, 2),
            "outbound",
            &EchoSlot::default(),
        )
        .unwrap();
    assert!(
        replica.primary_urls().is_empty(),
        "{:?}",
        replica.primary_urls()
    );
    // The new primary says so: its URL is the one to look at.
    let mut peer = None;
    replica
        .on_frame(
            &mut peer,
            hello("new", &new, true, 3),
            "outbound",
            &EchoSlot::default(),
        )
        .unwrap();
    assert_eq!(replica.primary_urls(), [new]);
}

/// REQ: CLU-005 (ADR-154, GitHub issue #3) — a node that isn't Git-managed leaves the election
/// to one that is, only under the `GitOps` authority and only while an eligible Git-managed node
/// is up.
#[test]
fn clu_005_only_a_node_that_isnt_git_managed_defers_to_one_that_is() {
    // (is Git-managed, is up, is an eligible voter)
    let git_up = [(true, true, true)];
    assert!(defers_to_git("gitops", "", git_up));
    assert!(defers_to_git("gitops", "api", git_up));
    // A Git-managed node never defers to another.
    assert!(!defers_to_git("gitops", "gitops", git_up));
    // Outside the GitOps authority nothing changes.
    assert!(!defers_to_git("", "", git_up));
    assert!(!defers_to_git("api", "", git_up));
    // No Git-managed node that could win: down, a witness or not eligible, or not Git-managed.
    assert!(!defers_to_git("gitops", "", [(true, false, true)]));
    assert!(!defers_to_git("gitops", "", [(true, true, false)]));
    assert!(!defers_to_git("gitops", "", [(false, true, true)]));
    assert!(!defers_to_git("gitops", "", []));
    // One usable node among others is enough.
    assert!(defers_to_git(
        "gitops",
        "",
        [(false, true, true), (true, false, true), (true, true, true)]
    ));
}

/// REQ: CLU-005 (ADR-154) — the deference is bounded: a primary being up (the handover window)
/// always defers, but with no primary up it ends after [`DEFER_MAX_MS`], so an emergency primary
/// is still elected when the Git-managed node is up but can't win; and it starts over after.
#[test]
fn clu_005_deference_with_no_primary_is_bounded_in_time() {
    let since = AtomicU64::new(0);
    let t0 = 1_000_000;
    // Not wanting to defer: no, and nothing is remembered.
    assert!(!bounded_deference(false, false, &since, t0));
    assert_eq!(since.load(Ordering::Acquire), 0);
    // A primary is up: it defers for as long as that holds, and nothing is timed.
    assert!(bounded_deference(true, true, &since, t0));
    assert!(bounded_deference(
        true,
        true,
        &since,
        t0 + 10 * DEFER_MAX_MS
    ));
    assert_eq!(since.load(Ordering::Acquire), 0);
    // No primary: it defers for the bound, then stands.
    assert!(bounded_deference(true, false, &since, t0));
    assert!(bounded_deference(
        true,
        false,
        &since,
        t0 + DEFER_MAX_MS - 1
    ));
    assert!(!bounded_deference(true, false, &since, t0 + DEFER_MAX_MS));
    assert!(!bounded_deference(
        true,
        false,
        &since,
        t0 + 5 * DEFER_MAX_MS
    ));
    // A primary appears and goes away again: the clock starts over.
    assert!(bounded_deference(true, true, &since, t0 + 6 * DEFER_MAX_MS));
    assert!(bounded_deference(
        true,
        false,
        &since,
        t0 + 7 * DEFER_MAX_MS
    ));
    assert!(bounded_deference(
        true,
        false,
        &since,
        t0 + 7 * DEFER_MAX_MS + DEFER_MAX_MS - 1
    ));
    // The Git-managed node going down ends the wish: it stands at once, and the clock is reset.
    assert!(!bounded_deference(
        false,
        false,
        &since,
        t0 + 7 * DEFER_MAX_MS + 1
    ));
    assert_eq!(since.load(Ordering::Acquire), 0);
}

// REQ: CLU-005 (ADR-154, GitHub issue #3) — the wiring behind the hold-back: under the GitOps
// authority a node that isn't Git-managed defers to an eligible voter that is (and is up), not
// to a pod that claims it, and a Git-managed node never defers.
#[test]
fn clu_005_a_node_defers_to_an_eligible_git_managed_voter_that_is_up() {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::init(
        dir.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    let c = Cluster::new(id, "0.1.0");
    let join = |eligible: bool, ephemeral: bool, site: &str| {
        let key = pki::new_node_key().unwrap();
        let grants = crate::node::TokenGrants {
            eligible,
            witness: false,
        };
        let token = c.identity.create_token_for(60, None, grants).unwrap();
        c.identity
            .accept_join(
                &JoinRequest {
                    witness: false,
                    ephemeral,
                    secret: token.secret,
                    csr_pem: key.csr_pem,
                    advertise: vec![],
                    site: site.into(),
                    eligible,
                    version: "0.1.0".into(),
                    assertion_key: String::new(),
                },
                None,
            )
            .unwrap()
            .node_id
    };
    let (pod, git) = (join(false, true, "k8s"), join(true, false, "k8s"));
    let hello = |node_id: &str, source: &str| Frame {
        body: Some(Body::Hello(Hello {
            protocol: PROTOCOL,
            cluster_id: c.identity.meta.cluster_id.clone(),
            node_id: node_id.to_owned(),
            version: "0.1.0".into(),
            site: "k8s".into(),
            eligible: false,
            advertise: vec![],
            epoch: 0,
            applied_seq: 0,
            primary: false,
            config_source: source.into(),
            instance: String::new(),
            features: Vec::new(),
            api_url: String::new(),
            source_commit: String::new(),
        })),
    };
    let echo = EchoSlot::default();
    for (n, source) in [(&pod, "gitops"), (&git, "gitops")] {
        let mut peer = Some(n.clone());
        c.on_frame(&mut peer, hello(n, source), "inbound", &echo)
            .unwrap();
    }
    let defers = || c.defers_to_git_node(&c.identity.reload(), false);
    // Configuration from the API: no Git-managed primary can exist, nothing is held back.
    assert!(!defers());
    c.identity.save_authority("gitops").unwrap();
    assert!(defers(), "an eligible Git-managed voter is up");
    // A Git-managed node leaves the election to no one.
    c.set_config_source("gitops");
    assert!(!defers());
}

// REQ: CLU-005 (ADR-154, GitHub issue #3) — a replica's view of "a primary is up" is the lease it
// granted, not a member's Hello flag (stale when a node is elected on a stream that was open):
// while the lease runs it defers however long that lasts, and its clock for "no primary up" starts
// only when the lease has run out.
#[test]
fn clu_005_deference_follows_the_lease_not_a_members_hello_flag() {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::init(
        dir.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    let c = Cluster::new(id, "0.1.0");
    // A Git-managed eligible node is up (its Hello says so); the primary role isn't on any
    // member's flag, as for an emergency primary that was elected on an open stream.
    let key = pki::new_node_key().unwrap();
    let token = c
        .identity
        .create_token_for(
            60,
            None,
            crate::node::TokenGrants {
                eligible: true,
                witness: false,
            },
        )
        .unwrap();
    let git = c
        .identity
        .accept_join(
            &JoinRequest {
                witness: false,
                ephemeral: false,
                secret: token.secret,
                csr_pem: key.csr_pem,
                advertise: vec![],
                site: "k8s".into(),
                eligible: true,
                version: "0.1.0".into(),
                assertion_key: String::new(),
            },
            None,
        )
        .unwrap()
        .node_id;
    let mut peer = Some(git.clone());
    c.on_frame(
        &mut peer,
        Frame {
            body: Some(Body::Hello(Hello {
                protocol: PROTOCOL,
                cluster_id: c.identity.meta.cluster_id.clone(),
                node_id: git,
                version: "0.1.0".into(),
                site: "k8s".into(),
                eligible: false,
                advertise: vec![],
                epoch: 0,
                applied_seq: 0,
                primary: false,
                config_source: "gitops".into(),
                instance: String::new(),
                features: Vec::new(),
                api_url: String::new(),
                source_commit: String::new(),
            })),
        },
        "inbound",
        &EchoSlot::default(),
    )
    .unwrap();
    c.identity.save_authority("gitops").unwrap();
    c.set_role(Role::Replica, 3).unwrap();
    let id = c.identity.reload();
    // With a lease running it defers, for as long as that lasts (the clock never starts).
    c.defer_since_ms.store(1, Ordering::Release);
    assert!(c.defers_to_git_node(&id, true));
    assert_eq!(c.defer_since_ms.load(Ordering::Acquire), 0, "reset");
    // With none it defers for the bound, then stands.
    assert!(c.defers_to_git_node(&id, false));
    c.defer_since_ms
        .store(now_ms() - DEFER_MAX_MS - 1_000, Ordering::Release);
    assert!(!c.defers_to_git_node(&id, false), "the bound is over");
    // A lease again (a new primary) starts it over.
    assert!(c.defers_to_git_node(&id, true));
}

// REQ: CLU-005 (ADR-154) — a handover a Git-managed node asked for runs once, ends with the
// step-down, and leaves a maintenance handover alone (its window ends it).
#[test]
fn clu_005_a_git_node_handover_ends_with_the_step_down() {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::init(
        dir.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    let c = Cluster::new(id, "0.1.0");
    assert!(!c.stepping_down());
    assert!(c.start_handover("git-node"));
    assert!(c.stepping_down());
    assert!(!c.start_handover("another"), "one handover at a time");
    c.end_handover();
    assert!(!c.stepping_down());
    // In maintenance with a handover, the step-down doesn't end it: the window does.
    let now = now_ms();
    c.set_maintenance(
        Some(MaintenanceWindow {
            until_ms: now + 600_000,
            since_ms: now,
            reason: "test".into(),
            by: "test".into(),
            ..MaintenanceWindow::default()
        }),
        true,
    );
    assert!(c.stepping_down());
    c.end_handover();
    assert!(c.stepping_down());
    c.set_maintenance(None, false);
    assert!(!c.stepping_down());
}

// REQ: CLU-902, OPS-010 (T43.5, ADR-1125 point 21m) — the heartbeat names the update rollout that
// owns the node's maintenance window, and nothing for an operator's window.
#[test]
fn clu_902_the_heartbeat_names_the_rollout_owning_the_window() {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::init(
        dir.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    let c = Cluster::new(id, "0.1.0");
    let now = now_ms();
    let beat = |c: &Cluster| match c.heartbeat(&EchoSlot::default()).body {
        Some(Body::Heartbeat(hb)) => hb,
        other => panic!("{other:?}"),
    };
    let window = |update: &str| MaintenanceWindow {
        until_ms: now + 600_000,
        since_ms: now,
        reason: "update to 1.5.0".into(),
        by: "update rollout r1".into(),
        update: update.into(),
    };
    c.set_maintenance(Some(window("r1")), false);
    assert_eq!(beat(&c).maintenance_update.as_deref(), Some("r1"));
    c.set_maintenance(Some(window("")), false);
    let hb = beat(&c);
    assert_eq!(hb.maintenance_update, None);
    assert_eq!(hb.maintenance_by, "update rollout r1");
}

// REQ: CLU-001 (ADR-155, GitHub issue #5) — removing a node: the primary drops it from the
// registry (it stops voting) and adds it to the removed list, a node that is up needs `force`,
// the primary can't be removed, a dry run changes nothing, and a removed node's stream is
// refused even though its certificate is still valid.
#[test]
#[allow(clippy::too_many_lines)] // one story: the refusals, the dry run, the removal, the refusal after
fn clu_001_removing_a_node_drops_it_and_refuses_it() {
    use crate::removal::RemoveError;
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::init(
        dir.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    let c = Cluster::new(id, "0.1.0");
    let join = |eligible: bool, ephemeral: bool, site: &str| {
        let key = pki::new_node_key().unwrap();
        let grants = crate::node::TokenGrants {
            eligible,
            witness: false,
        };
        let token = c.identity.create_token_for(60, None, grants).unwrap();
        c.identity
            .accept_join(
                &JoinRequest {
                    witness: false,
                    ephemeral,
                    secret: token.secret,
                    csr_pem: key.csr_pem,
                    advertise: vec![],
                    site: site.into(),
                    eligible,
                    version: "0.1.0".into(),
                    assertion_key: String::new(),
                },
                None,
            )
            .unwrap()
            .node_id
    };
    let (stale, live, pod) = (
        join(true, false, "pi"),
        join(true, false, "lxc"),
        join(false, true, "k8s"),
    );
    let hello = |node_id: &str| Frame {
        body: Some(Body::Hello(Hello {
            protocol: PROTOCOL,
            cluster_id: c.identity.meta.cluster_id.clone(),
            node_id: node_id.to_owned(),
            version: "0.1.0".into(),
            site: "x".into(),
            eligible: false,
            advertise: vec![],
            epoch: 0,
            applied_seq: 0,
            primary: false,
            config_source: String::new(),
            instance: String::new(),
            features: Vec::new(),
            api_url: String::new(),
            source_commit: String::new(),
        })),
    };
    let echo = EchoSlot::default();
    let registry_ids = || -> Vec<String> {
        c.identity
            .registry()
            .into_iter()
            .map(|n| n.node_id)
            .collect()
    };
    let me = c.identity.meta.node_id.clone();

    // Refusals: no such member, and the primary itself.
    assert_eq!(
        c.remove_member("nobody", false, false, "t"),
        Err(RemoveError::Unknown)
    );
    assert_eq!(
        c.remove_member(&me, true, false, "t"),
        Err(RemoveError::IsSelf)
    );

    // A node that is up needs `force`: its Hello made it up.
    let mut peer = Some(live.clone());
    c.on_frame(&mut peer, hello(&live), "inbound", &echo)
        .unwrap();
    assert_eq!(
        c.remove_member(&live, false, false, "t"),
        Err(RemoveError::Up)
    );
    assert!(registry_ids().contains(&live), "refused: still listed");

    // A dry run says what would happen and changes nothing.
    let plan = c.remove_member(&stale, false, true, "t").unwrap();
    assert!(!plan.removed && plan.eligible && plan.held_cluster_key && !plan.up);
    assert_eq!(
        plan.voters_after, 2,
        "the primary and the other eligible node"
    );
    assert!(
        plan.notes
            .iter()
            .any(|n| n.contains("rotate the cluster CA")),
        "{:?}",
        plan.notes
    );
    assert!(registry_ids().contains(&stale) && !c.is_removed(&stale));

    // The stale record goes: out of the registry, onto the removed list, with an event.
    let done = c.remove_member(&stale, false, false, "alice").unwrap();
    assert!(done.removed && !done.up);
    assert!(!registry_ids().contains(&stale));
    assert!(c.is_removed(&stale) && c.identity.removed() == [stale.clone()]);
    assert!(
        c.events()
            .iter()
            .any(|e| e.kind == "removed" && e.node == stale && e.detail.contains("alice")),
        "{:?}",
        c.events()
    );
    assert_eq!(
        c.remove_member(&stale, false, false, "t"),
        Err(RemoveError::Unknown),
        "gone"
    );

    // Its certificate is still valid, but its stream is refused (a Hello, and a stream that
    // was open before the removal).
    let mut peer = Some(stale.clone());
    let err = c
        .on_frame(&mut peer, hello(&stale), "inbound", &echo)
        .unwrap_err();
    assert!(err.contains("removed"), "{err}");
    let mut open = Some(stale.clone());
    let hb = Frame {
        body: Some(Body::Heartbeat(Heartbeat {
            ts_ms: 1,
            ..Heartbeat::default()
        })),
    };
    assert!(c.on_frame(&mut open, hb, "inbound", &echo).is_err());
    assert!(
        !c.members().iter().any(|m| m.node_id == stale),
        "it isn't listed as a member"
    );

    // A node that is up goes with `force`, and the answer says so.
    let forced = c.remove_member(&live, true, false, "alice").unwrap();
    assert!(forced.up && forced.removed);
    assert!(
        forced.notes.iter().any(|n| n.contains("It was up")),
        "{:?}",
        forced.notes
    );
    assert!(c.is_removed(&live));

    // An ephemeral member (a pod) can be removed too, and doesn't mention the key.
    let p = c.remove_member(&pod, false, false, "t").unwrap();
    assert!(p.ephemeral && !p.held_cluster_key);

    // The removed list is what a replica adopts from the manifest: an empty list (an older
    // primary) leaves it alone.
    let dir2 = tempfile::tempdir().unwrap();
    let id2 = Identity::init(
        dir2.path(),
        "other",
        vec!["https://127.0.0.1:2".into()],
        "k8s",
    )
    .unwrap();
    let r = Cluster::new(id2, "0.1.0");
    r.adopt_removed(&c.identity.removed());
    assert!(r.is_removed(&stale) && r.is_removed(&live));
    r.adopt_removed(&[]);
    assert!(r.is_removed(&stale), "an empty list changes nothing");
}

// REQ: CLU-001 (ADR-155) — the removed list is capped: the oldest entries go first.
#[test]
fn clu_001_the_removed_list_keeps_the_newest() {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::init(
        dir.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    for i in 0..(crate::node::MAX_REMOVED + 5) {
        id.add_removed(&format!("n{i}")).unwrap();
    }
    id.add_removed("n7").unwrap();
    let list = id.removed();
    assert_eq!(list.len(), crate::node::MAX_REMOVED);
    assert_eq!(list.first().map(String::as_str), Some("n5"));
    assert_eq!(
        list.last().cloned(),
        Some(format!("n{}", crate::node::MAX_REMOVED + 4))
    );
}

// REQ: OBS-010 (T24.5, fork #2) — a replica's silence about its primary: no report inside the
// `up` window (three heartbeats), whole seconds after it, and the process start counts while no
// primary has been heard at all.
#[test]
fn obs_010_t24_5_primary_silence_counts_from_the_last_heartbeat() {
    let started = 1_000_000;
    // Heard just now, or within the window: nothing to report, so nothing flaps.
    assert_eq!(
        primary_silence_secs(5_000_000, started, [5_000_000].into_iter()),
        None
    );
    assert_eq!(
        primary_silence_secs(5_015_000, started, [5_000_000].into_iter()),
        None,
        "exactly the window"
    );
    // One millisecond past it, the silence is reported in whole seconds.
    assert_eq!(
        primary_silence_secs(5_015_001, started, [5_000_000].into_iter()),
        Some(15)
    );
    assert_eq!(
        primary_silence_secs(5_059_999, started, [5_000_000].into_iter()),
        Some(59)
    );
    assert_eq!(
        primary_silence_secs(5_060_000, started, [5_000_000].into_iter()),
        Some(60)
    );
}

#[test]
fn obs_010_t24_5_primary_silence_uses_the_newest_primary_and_clears_on_contact() {
    // Two primaries known (a failover in progress): the newest heartbeat decides.
    assert_eq!(
        primary_silence_secs(6_000_000, 0, [1_000_000, 5_990_000].into_iter()),
        None,
        "the newer primary was heard 10 s ago"
    );
    // Silent for 90 s; then a heartbeat from the primary arrives and the report clears.
    let silent = primary_silence_secs(5_090_000, 0, [5_000_000].into_iter());
    assert_eq!(silent, Some(90));
    assert_eq!(
        primary_silence_secs(5_090_500, 0, [5_090_000].into_iter()),
        None,
        "reconnected"
    );
}

// REQ: OBS-010 (T24.5, fork #2) — a primary heard at 1_000_000 that has since left the member list
// (the heard value is kept): the silence counts from when it was last heard, not from start.
#[test]
fn obs_010_t24_5_primary_silence_after_the_primary_left_counts_from_when_last_heard() {
    let started = 0;
    let heard = Some(10_000_000);
    assert_eq!(
        primary_silence_secs(10_045_000, started, heard.into_iter()),
        Some(45),
        "45 s since the primary was last heard, not 10 000 s since start"
    );
    assert_eq!(
        primary_silence_secs(10_010_000, started, heard.into_iter()),
        None
    );
}

#[test]
fn obs_010_t24_5_primary_silence_counts_from_start_when_none_was_heard() {
    // A replica that has never heard a primary since it started: the time since start.
    assert_eq!(
        primary_silence_secs(1_000_000 + 45_000, 1_000_000, std::iter::empty()),
        Some(45)
    );
    assert_eq!(
        primary_silence_secs(1_000_000 + 15_000, 1_000_000, std::iter::empty()),
        None
    );
}

/// REQ: CLU-005 (ADR-051) — a replica that connected before an election learns the new primary
/// from the heartbeats: the Hello's flag is stale after a promotion, so its URL was left out of the
/// fetch list and a replica followed a dead primary (found by the 3-node failover run). An older
/// node's heartbeat has no flag, and leaves the one the replica holds.
// One replica's view through a promotion, then an emergency one: one scenario.
#[test]
#[allow(clippy::too_many_lines)]
fn clu_005_a_promotion_reaches_a_replica_in_the_heartbeats() {
    let (pdir, rdir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let old = "https://127.0.0.1:1".to_owned();
    let new = "https://127.0.0.1:2".to_owned();
    let primary = Identity::init(pdir.path(), "home", vec![old.clone()], "k8s").unwrap();
    let token = primary
        .create_token_for(
            60,
            None,
            crate::node::TokenGrants {
                eligible: true,
                witness: false,
            },
        )
        .unwrap();
    let key = pki::new_node_key().unwrap();
    let req = JoinRequest {
        witness: false,
        ephemeral: false,
        secret: token.secret.clone(),
        csr_pem: key.csr_pem.clone(),
        advertise: vec![],
        site: "pi".into(),
        eligible: true,
        version: "0.1.0".into(),
        assertion_key: String::new(),
    };
    let resp = primary.accept_join(&req, None).unwrap();
    let replica =
        Identity::save_joined(rdir.path(), &key.key_pem, &resp, "pi", true, vec![]).unwrap();
    let replica = Cluster::new(replica, "0.1.0");
    // A replica (epoch 1) that connected to the new primary before it was promoted: the Hello
    // says it isn't primary.
    let hello = Frame {
        body: Some(Body::Hello(Hello {
            protocol: PROTOCOL,
            cluster_id: replica.identity.meta.cluster_id.clone(),
            node_id: "new".into(),
            version: "0.1.0".into(),
            site: "k8s".into(),
            eligible: true,
            advertise: vec![new.clone()],
            epoch: 1,
            applied_seq: 0,
            primary: false,
            config_source: String::new(),
            instance: String::new(),
            features: Vec::new(),
            api_url: String::new(),
            source_commit: String::new(),
        })),
    };
    let beat = |primary: Option<bool>, epoch: u64| Frame {
        body: Some(Body::Heartbeat(Heartbeat {
            ts_ms: 1,
            epoch,
            primary,
            ..Heartbeat::default()
        })),
    };
    let mut peer = None;
    replica
        .on_frame(&mut peer, hello, "outbound", &EchoSlot::default())
        .unwrap();
    assert!(
        !replica.primary_urls().contains(&new),
        "a replica isn't a fetch target: {:?}",
        replica.primary_urls()
    );
    // Promoted (epoch 2): its heartbeat says so, and its URL is the one to fetch from.
    replica
        .on_frame(
            &mut peer,
            beat(Some(true), 2),
            "outbound",
            &EchoSlot::default(),
        )
        .unwrap();
    assert_eq!(
        replica.primary_urls().first().map(String::as_str),
        Some(new.as_str())
    );
    assert!(
        replica
            .members()
            .iter()
            .any(|m| m.node_id == "new" && m.primary && m.epoch == 2)
    );
    // A heartbeat from an older node (no flag) keeps what the replica holds.
    replica
        .on_frame(&mut peer, beat(None, 2), "outbound", &EchoSlot::default())
        .unwrap();
    assert_eq!(
        replica.primary_urls().first().map(String::as_str),
        Some(new.as_str())
    );
    // Stepped down: the flag goes with it.
    replica
        .on_frame(
            &mut peer,
            beat(Some(false), 2),
            "outbound",
            &EchoSlot::default(),
        )
        .unwrap();
    assert!(!replica.primary_urls().contains(&new));

    // REQ: CLU-902 (T43.4, ADR-1125 point 19d) — a promotion to emergency primary after the
    // stream opened reaches the replica in the heartbeats too; an older node's (no flag) keeps it.
    let emergency = |flag: Option<bool>| Frame {
        body: Some(Body::Heartbeat(Heartbeat {
            ts_ms: 1,
            epoch: 3,
            primary: Some(true),
            emergency: flag,
            ..Heartbeat::default()
        })),
    };
    let is_emergency = || {
        replica
            .members()
            .iter()
            .any(|m| m.node_id == "new" && m.emergency)
    };
    assert!(!is_emergency());
    for (flag, want) in [(Some(true), true), (None, true), (Some(false), false)] {
        replica
            .on_frame(&mut peer, emergency(flag), "outbound", &EchoSlot::default())
            .unwrap();
        assert_eq!(is_emergency(), want, "{flag:?}");
    }
}

/// REQ: CLU-001 (ADR-960) — a replica with a stream only to its primary (manual failover) learns
/// that another replica is up from the heartbeats it receives: the primary names the members it
/// hears from and how long ago. Its own entry and the sender's are left out, a report older than
/// the `up` window is no evidence, and a member the replica hears itself is never taken on a
/// relay's word. A node's own heartbeat names only the members it heard within the window.
#[test]
#[allow(clippy::too_many_lines)] // one fixture, then the steps
fn clu_001_a_replica_learns_that_another_replica_is_up_from_the_primarys_heartbeats() {
    let (pdir, rdir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let primary = Identity::init(
        pdir.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    let token = primary
        .create_token_for(
            60,
            None,
            crate::node::TokenGrants {
                eligible: true,
                witness: false,
            },
        )
        .unwrap();
    let key = pki::new_node_key().unwrap();
    let req = JoinRequest {
        witness: false,
        ephemeral: false,
        secret: token.secret.clone(),
        csr_pem: key.csr_pem.clone(),
        advertise: vec![],
        site: "pi".into(),
        eligible: true,
        version: "0.1.0".into(),
        assertion_key: String::new(),
    };
    let resp = primary.accept_join(&req, None).unwrap();
    let replica =
        Identity::save_joined(rdir.path(), &key.key_pem, &resp, "pi", true, vec![]).unwrap();
    let me = replica.meta.node_id.clone();
    let replica = Cluster::new(replica, "0.1.0");
    let hello = Frame {
        body: Some(Body::Hello(Hello {
            protocol: PROTOCOL,
            cluster_id: replica.identity.meta.cluster_id.clone(),
            node_id: "primary".into(),
            version: "0.1.0".into(),
            site: "k8s".into(),
            eligible: true,
            advertise: vec![],
            epoch: 1,
            applied_seq: 0,
            primary: true,
            config_source: String::new(),
            instance: String::new(),
            features: Vec::new(),
            api_url: String::new(),
            source_commit: String::new(),
        })),
    };
    let peer_of = |id: &str, age_ms: u64| crate::wire::PeerHealth {
        node_id: id.into(),
        age_ms,
        ready: true,
        applied_seq: 7,
    };
    let beat = |peers: Vec<crate::wire::PeerHealth>| Frame {
        body: Some(Body::Heartbeat(Heartbeat {
            ts_ms: 1,
            epoch: 1,
            primary: Some(true),
            peers,
            ..Heartbeat::default()
        })),
    };
    let mut link = None;
    replica
        .on_frame(&mut link, hello, "outbound", &EchoSlot::default())
        .unwrap();
    assert_eq!(replica.relayed_members().len(), 0);
    replica
        .on_frame(
            &mut link,
            beat(vec![
                peer_of("replica-b", 1_000),
                peer_of("replica-c", 16_000),
                peer_of("primary", 0),
                peer_of(&me, 0),
            ]),
            "outbound",
            &EchoSlot::default(),
        )
        .unwrap();
    let relayed = replica.relayed_members();
    assert_eq!(
        relayed
            .iter()
            .map(|r| r.node_id.as_str())
            .collect::<Vec<_>>(),
        ["replica-b"],
        "only a fresh member that is neither the sender nor this node"
    );
    assert!(relayed[0].ready && relayed[0].applied_seq == 7);
    // A newer report wins; an older one doesn't move it back.
    let first = relayed[0].heard_ms;
    replica
        .on_frame(
            &mut link,
            beat(vec![peer_of("replica-b", 60_000)]),
            "outbound",
            &EchoSlot::default(),
        )
        .unwrap();
    assert_eq!(replica.relayed_members()[0].heard_ms, first);
    // Its own heartbeat names the members it hears from within the window.
    let named = peer_health(&replica.members(), now_ms());
    assert_eq!(named.len(), 1);
    assert_eq!(named[0].node_id, "primary");
    assert!(named[0].age_ms < 1_000);
    // A member heard directly is never listed as relayed.
    assert!(
        replica
            .relayed_members()
            .iter()
            .all(|r| r.node_id != "primary")
    );
}

/// REQ: CLU-005 (ADR-051) — the primary's key share is sent again after the resend interval, since a
/// peer that refused it (it didn't yet know this node was primary) never acknowledges it.
#[test]
fn clu_005_a_key_share_is_sent_again_after_its_interval() {
    let t = std::time::Instant::now();
    assert!(key_share_due(None, t), "never sent: due");
    assert!(!key_share_due(Some(t), t));
    assert!(!key_share_due(
        Some(t),
        (t + KEY_SHARE_RESEND)
            .checked_sub(Duration::from_secs(1))
            .unwrap()
    ));
    assert!(key_share_due(Some(t), t + KEY_SHARE_RESEND));
}

/// REQ: CLU-005 (ADR-947) — the stream's decision to send the key share: a new frame goes at once,
/// the same frame waits for its interval, and the interval counts from the last send.
#[test]
fn clu_005_c_the_key_share_is_sent_on_change_and_on_the_interval() {
    let t = std::time::Instant::now();
    let a = b"frame-a".as_slice();
    let b = b"frame-b-with-the-next-key".as_slice();
    assert!(key_share_send(None, None, a, t), "first send");
    assert!(
        key_share_send(Some(b), Some(t), a, t),
        "a changed frame goes at once"
    );
    assert!(
        !key_share_send(Some(a), Some(t), a, t),
        "the same frame isn't repeated early"
    );
    assert!(
        !key_share_send(
            Some(a),
            Some(t),
            a,
            (t + KEY_SHARE_RESEND)
                .checked_sub(Duration::from_secs(1))
                .unwrap()
        ),
        "not before the interval"
    );
    assert!(
        key_share_send(Some(a), Some(t), a, t + KEY_SHARE_RESEND),
        "the same frame is repeated once its interval has run (a refused share is sent again)"
    );
}

// REQ: CLU-005 (T24.26 review) — a primary whose lease lapsed and who is then deposed did not
// "resume publishing": it reports no renewal, and the lapse is cleared.
#[test]
fn clu_005_t24_26_a_deposed_primary_reports_no_renewal() {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::init(
        dir.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    let c = Cluster::new(id, "0.1.0");
    assert!(c.is_primary());
    c.set_lease_ok(true);
    c.set_lease_ok(false);
    assert!(c.events().iter().any(|e| e.kind == "lease_lost"));
    c.set_role(Role::Replica, 2).unwrap();
    c.set_lease_ok(true);
    assert!(!c.events().iter().any(|e| e.kind == "lease_renewed"));
    assert!(c.lease_lapsed_at.lock().unwrap().is_none());
}

// REQ: CLU-005 (T24.26) - switching to manual mode while lapsed is not a renewal either.
#[test]
fn clu_005_t24_26_manual_mode_reports_no_renewal() {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::init(
        dir.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    let c = Cluster::new(id, "0.1.0");
    c.set_lease_ok(true);
    c.set_lease_ok(false);
    c.end_lease_lapse_for_manual_mode();
    c.set_lease_ok(true);
    assert!(!c.events().iter().any(|e| e.kind == "lease_renewed"));
    assert!(c.lease_lapsed_at.lock().unwrap().is_none());
}

// REQ: CLU-005 (T24.26) — a primary that regains its lease reports the renewal once.
#[test]
fn clu_005_t24_26_a_primary_reports_its_renewal() {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::init(
        dir.path(),
        "home",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    let c = Cluster::new(id, "0.1.0");
    c.set_lease_ok(true);
    c.set_lease_ok(false);
    c.set_lease_ok(true);
    assert_eq!(
        c.events()
            .iter()
            .filter(|e| e.kind == "lease_renewed")
            .count(),
        1
    );
}

// REQ: CLU-001, CLU-005 (T24.38, ADR-1018) — three eligible voters in automatic failover keep a
// link to each other through a rolling restart (replicas first, then the primary), and no
// replica flaps between the primary and another replica.
mod voters_linked {
    use super::*;

    /// One node of the cluster: its data directory, the port it keeps across restarts, and the
    /// running incarnation.
    struct Node {
        dir: tempfile::TempDir,
        sock: std::net::TcpListener,
        cluster: Option<Arc<Cluster>>,
        /// Its own runtime: dropping it ends every task and connection, as a process exit does.
        rt: Option<tokio::runtime::Runtime>,
        id: String,
    }

    impl Drop for Node {
        fn drop(&mut self) {
            self.stop();
        }
    }

    impl Node {
        fn start(&mut self) {
            let id = Identity::load(self.dir.path()).unwrap().unwrap();
            let c = Cluster::new(id, "0.1.0");
            // Votes are the only RPC (what the binary's handler does for them).
            let hc = Arc::clone(&c);
            c.set_rpc_handler(Arc::new(move |peer, kind, body| {
                let c = Arc::clone(&hc);
                Box::pin(async move {
                    if kind != crate::failover::KIND {
                        return Err("votes only".to_owned());
                    }
                    crate::failover::answer(&c, &peer, &body)
                })
            }));
            let (tx, stop) = watch::channel(false);
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            let sock = self.sock.try_clone().unwrap();
            let c2 = Arc::clone(&c);
            rt.spawn(async move {
                let l = TcpListener::from_std(sock).unwrap();
                tokio::spawn(serve_on(Arc::clone(&c2), l, stop.clone()));
                tokio::spawn(dial(Arc::clone(&c2), stop.clone()));
                tokio::spawn(mesh(Arc::clone(&c2), stop.clone()));
                tokio::spawn(crate::failover::run(c2, stop));
                let _keep = tx;
                std::future::pending::<()>().await;
            });
            self.cluster = Some(c);
            self.rt = Some(rt);
        }
        fn stop(&mut self) {
            if let Some(rt) = self.rt.take() {
                rt.shutdown_background();
            }
            self.cluster = None;
        }
        fn c(&self) -> &Arc<Cluster> {
            self.cluster.as_ref().unwrap()
        }
        /// How many voters this node counts as reachable (the Cluster page's figure).
        fn reachable_voters(&self) -> usize {
            let c = self.c();
            let id = c.identity.reload();
            crate::failover::voters(&id)
                .iter()
                .filter(|v| {
                    **v == id.meta.node_id
                        || c.members().iter().any(|m| m.node_id == **v && m.connected)
                })
                .count()
        }
    }

    /// Three eligible voters, automatic failover; node 0 is the primary.
    fn three() -> [Node; 3] {
        let dirs = [
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
        ];
        let socks: Vec<std::net::TcpListener> = (0..3)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        for s in &socks {
            s.set_nonblocking(true).unwrap();
        }
        let urls: Vec<String> = socks
            .iter()
            .map(|s| format!("https://{}", s.local_addr().unwrap()))
            .collect();
        let primary = Identity::init(dirs[0].path(), "home", vec![urls[0].clone()], "k8s").unwrap();
        let token = primary
            .create_token_for(
                600,
                Some(vec![urls[0].clone()]),
                crate::node::TokenGrants {
                    eligible: true,
                    witness: false,
                },
            )
            .unwrap();
        let mut joined = Vec::new();
        for i in 1..3 {
            let key = pki::new_node_key().unwrap();
            let req = JoinRequest {
                witness: false,
                ephemeral: false,
                secret: token.secret.clone(),
                csr_pem: key.csr_pem.clone(),
                advertise: vec![urls[i].clone()],
                site: format!("n{i}"),
                eligible: true,
                version: "0.1.0".into(),
                assertion_key: String::new(),
            };
            let resp = primary.accept_join(&req, None).unwrap();
            let id = Identity::save_joined(
                dirs[i].path(),
                &key.key_pem,
                &resp,
                &format!("n{i}"),
                true,
                vec![urls[i].clone()],
            )
            .unwrap();
            joined.push(id);
        }
        let reg = primary.registry();
        primary.save_failover("auto").unwrap();
        for id in &joined {
            id.save_registry(&reg).unwrap();
            id.save_failover("auto").unwrap();
        }
        let ids = [
            primary.meta.node_id.clone(),
            joined[0].meta.node_id.clone(),
            joined[1].meta.node_id.clone(),
        ];
        let mut it = dirs
            .into_iter()
            .zip(socks)
            .zip(ids)
            .map(|((dir, sock), id)| Node {
                dir,
                sock,
                cluster: None,
                rt: None,
                id,
            });
        [it.next().unwrap(), it.next().unwrap(), it.next().unwrap()]
    }

    /// Samples for `secs`; returns, per node, the lowest reachable-voter count seen and how
    /// many times the main link moved to another URL.
    async fn watch_for(nodes: &[Node; 3], secs: u64) -> Vec<(usize, usize)> {
        let mut low = vec![3usize; 3];
        let mut moves = vec![0usize; 3];
        let mut last: Vec<Option<String>> = vec![None; 3];
        let mut prev = [3usize; 3];
        let t0 = std::time::Instant::now();
        for _ in 0..secs * 4 {
            for (i, n) in nodes.iter().enumerate() {
                let rv = n.reachable_voters();
                if rv != prev[i] {
                    prev[i] = rv;
                    let ms: Vec<String> = n
                        .c()
                        .members()
                        .iter()
                        .map(|m| {
                            format!(
                                "{}:{}:{}:{}",
                                &m.node_id[..4],
                                m.connected,
                                m.via,
                                m.primary
                            )
                        })
                        .collect();
                    eprintln!(
                        "t={:?} node {i} ({}) reaches {rv}: {ms:?} reachable={:?}",
                        t0.elapsed(),
                        &n.id[..4],
                        n.c().reachable_peers()
                    );
                }
                low[i] = low[i].min(rv);
                let now = n.c().connected_primary();
                if now.is_some() && last[i].is_some() && now != last[i] {
                    moves[i] += 1;
                }
                if now.is_some() {
                    last[i] = now;
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        for (i, n) in nodes.iter().enumerate() {
            let ms: Vec<String> = n
                .c()
                .members()
                .iter()
                .map(|m| {
                    format!(
                        "{}:{}:{}:{}",
                        &m.node_id[..4],
                        m.connected,
                        m.via,
                        m.primary
                    )
                })
                .collect();
            eprintln!(
                "end: node {i} ({}) main={:?} to_primary={} members={ms:?} reachable={:?}",
                &n.id[..4],
                n.c().connected_primary(),
                n.c().main_link_to_primary(),
                n.c()
                    .reachable_peers()
                    .iter()
                    .map(|p| p[..4].to_owned())
                    .collect::<Vec<_>>()
            );
        }
        low.into_iter().zip(moves).collect()
    }

    async fn settled(nodes: &[Node; 3]) {
        let primary_id = nodes[0].id.clone();
        wait_until("every node counts three voters", || {
            nodes.iter().all(|n| n.reachable_voters() == 3)
                && nodes[1..].iter().all(|n| n.c().main_link_to_primary())
                && nodes[0].c().is_primary()
                && !primary_id.is_empty()
        })
        .await;
    }

    /// A rolling restart, replicas then primary (`order`), then a minute of watching: every
    /// node counts every voter and no node's main link moves. Then the primary is killed: a
    /// survivor is elected within the lease time (plus the election's margin) and neither moves
    /// again.
    async fn rolling(order: [usize; 3]) {
        let mut nodes = three();
        for n in &mut nodes {
            n.start();
        }
        settled(&nodes).await;
        for i in order {
            nodes[i].stop();
            tokio::time::sleep(Duration::from_secs(2)).await;
            nodes[i].start();
            tokio::time::sleep(Duration::from_secs(4)).await;
        }
        let r = watch_for(&nodes, 30).await;
        eprintln!("after the restarts (lowest reachable, main-link moves): {r:?}");
        for (i, (low, moves)) in r.iter().enumerate() {
            // The first seconds after a restart may count fewer; what must hold is the end state.
            let _ = low;
            assert_eq!(*moves, 0, "node {i} flapped");
        }
        for (i, n) in nodes.iter().enumerate() {
            assert_eq!(
                n.reachable_voters(),
                3,
                "node {i} doesn't reach every voter"
            );
            assert!(
                n.c()
                    .link_drops(Duration::from_secs(30))
                    .values()
                    .all(|(d, _)| *d <= 1),
                "node {i}: a link dropped more than once after the restarts"
            );
        }
        for (i, n) in nodes.iter().enumerate() {
            eprintln!(
                "before the kill: node {i} role={:?} view={:?} may_publish={}",
                n.c().role(),
                n.c().failover_view(),
                n.c().may_publish()
            );
        }
        // The primary dies: a survivor is elected within the lease time.
        let primary = nodes
            .iter()
            .position(|n| n.c().is_primary())
            .expect("one node is the primary");
        // REQ: CLU-005 (ADR-1130) - the replica the primary names as its fallback, before the kill.
        let named = nodes[primary].c().failover_view().fallback;
        nodes[primary].stop();
        let survivors: Vec<usize> = (0..3).filter(|i| *i != primary).collect();
        let started = std::time::Instant::now();
        while !survivors.iter().any(|i| nodes[*i].c().is_primary()) {
            if started.elapsed() >= Duration::from_secs(60) {
                for i in &survivors {
                    let c = nodes[*i].c();
                    eprintln!(
                        "survivor {i}: holds_ca={} role={:?} view={:?} reachable={:?}",
                        c.identity.reload().holds_ca(),
                        c.role(),
                        c.failover_view(),
                        c.reachable_peers().len()
                    );
                }
                panic!("no survivor was elected within 60 s");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let took = started.elapsed();
        eprintln!("elected after {took:?}");
        // REQ: CLU-005 (ADR-1130) - the bound is derived from the election's constants: the kill to
        // the lapse (at most one lease), one second for the poll and the tick, a fallback that
        // cannot win (a slow runner) adding D (the other replica's wait, here with its `j` of up to
        // 1 s inside the second), then a pre-vote and a vote on loopback (two rounds at most), and
        // one second for the poll. 15 + 2.5 + 1 + 4 + 1 = 23.5 s. It catches a return of the
        // split that issue 260 reported, which the earlier bound (lease + 20 s) hid.
        let bound = Duration::from_millis(
            crate::election::LEASE_MS
                + crate::election::FALLBACK_WAIT_MS
                + 1_000
                + 2 * crate::election::ROUND_MS
                + 1_000,
        );
        assert!(took < bound, "the election took {took:?}, bound {bound:?}");
        // The winner is normally the node the primary named; on a slow runner the other replica
        // can win in its own right, so this only logs.
        let winner = survivors.iter().find(|i| nodes[**i].c().is_primary());
        eprintln!(
            "the primary named {named:?}; the winner was {:?} (node ids of the winner: {:?})",
            winner,
            winner.map(|i| nodes[*i].c().identity.meta.node_id.clone())
        );
        let r = watch_for_two(&nodes, &survivors, 15).await;
        eprintln!("after the election (main-link moves): {r:?}");
        let new = survivors
            .iter()
            .find(|i| nodes[**i].c().is_primary())
            .copied();
        let other = survivors.iter().find(|i| Some(**i) != new).copied();
        // The other survivor follows the new primary and still reaches both of the two voters
        // that are up.
        if let Some(o) = other {
            assert!(
                nodes[o]
                    .c()
                    .members()
                    .iter()
                    .any(|m| m.primary && m.connected),
                "the other survivor isn't attached to the new primary"
            );
        }
    }

    /// Like [`watch_for`], over the nodes in `which`; returns each one's main-link moves.
    async fn watch_for_two(nodes: &[Node; 3], which: &[usize], secs: u64) -> Vec<usize> {
        let mut moves = vec![0usize; which.len()];
        let mut last: Vec<Option<String>> = vec![None; which.len()];
        for _ in 0..secs * 4 {
            for (k, i) in which.iter().enumerate() {
                let now = nodes[*i].c().connected_primary();
                if now.is_some() && last[k].is_some() && now != last[k] {
                    moves[k] += 1;
                }
                if now.is_some() {
                    last[k] = now;
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        moves
    }

    // REQ: CLU-001, CLU-005 (T24.38, ADR-1018) — the documented upgrade order.
    #[tokio::test(flavor = "multi_thread")]
    async fn clu_005_t24_38_replicas_then_primary_restart_keeps_every_voter_linked() {
        rolling([1, 2, 0]).await;
    }

    // The old order too: primary first, then the replicas.
    #[tokio::test(flavor = "multi_thread")]
    async fn clu_005_t24_38_primary_then_replicas_restart_keeps_every_voter_linked() {
        rolling([0, 1, 2]).await;
    }

    // REQ: CLU-001, CLU-005 (T24.38) — one drop of a replica's main link to the primary is
    // followed by a redial of the primary, not a detour through the other replica (which
    // `primary_is_back` would have to undo: the reported "linked, leaving this node, linked").
    #[tokio::test(flavor = "multi_thread")]
    async fn clu_005_t24_38_one_drop_of_the_primary_link_does_not_detour_through_a_replica() {
        let mut nodes = three();
        for n in &mut nodes {
            n.start();
        }
        settled(&nodes).await;
        // Past the "up for a while" threshold.
        tokio::time::sleep(Duration::from_secs(5)).await;
        let detours_before = nodes[1]
            .c()
            .detours
            .load(std::sync::atomic::Ordering::SeqCst);
        for round in 0..3 {
            // The main link to the primary ends once (cut at node 1's end).
            nodes[1].c().sever_main.notify_one();
            tokio::time::sleep(Duration::from_secs(4)).await;
            // Counted, not sampled: a detour is undone within ~100 ms in test builds.
            assert_eq!(
                nodes[1]
                    .c()
                    .detours
                    .load(std::sync::atomic::Ordering::SeqCst),
                detours_before,
                "round {round}: node 1 dialed a replica after one drop of the primary link"
            );
            assert_eq!(
                nodes[1]
                    .c()
                    .severed
                    .load(std::sync::atomic::Ordering::SeqCst),
                round + 1,
                "round {round}: the cut never took effect"
            );
            wait_until("node 1 is linked to the primary again", || {
                nodes[1].c().main_link_to_primary()
            })
            .await;
            tokio::time::sleep(Duration::from_secs(4)).await;
        }
    }

    // REQ: CLU-004, CLU-005 (#39, T24.38) — when the node holding the lowest ID steps down after
    // another voter wins a higher epoch and the third voter moves away, all three voters stay
    // linked and direct RPCs between the stepped-down node and the third voter still succeed.
    #[tokio::test(flavor = "multi_thread")]
    async fn clu_005_t24_38_lowest_id_old_primary_redials_mesh_after_step_down() {
        let mut nodes = three();
        for n in &mut nodes {
            n.start();
        }
        settled(&nodes).await;
        let lowest = (0..3)
            .min_by(|a, b| nodes[*a].id.cmp(&nodes[*b].id))
            .unwrap();
        let others: Vec<usize> = (0..3).filter(|i| *i != lowest).collect();
        let new_primary = others[0];
        let third = others[1];
        nodes[lowest].c().set_role(Role::Primary, 2).unwrap();
        nodes[third].c().set_role(Role::Replica, 2).unwrap();
        nodes[new_primary].c().set_role(Role::Primary, 3).unwrap();
        nodes[third].c().sever_main.notify_one();

        wait_until("lowest-ID old primary steps down", || {
            nodes[lowest].c().role() == (Role::Replica, 3)
        })
        .await;
        wait_until("every voter reaches all three voters", || {
            nodes.iter().all(|n| n.reachable_voters() == 3)
        })
        .await;
        let third_id = nodes[third].id.clone();
        let lowest_c = Arc::clone(nodes[lowest].c());
        // Votes-only handler rejects non-vote RPCs with an app error (proving the stream worked).
        let res = lowest_c
            .call(&third_id, "ping", Vec::new(), Duration::from_secs(2))
            .await;
        assert_eq!(res.unwrap_err(), "votes only");
    }

    // REQ: CLU-004, CLU-005 (#39, T24.38) — a restarted old primary (still `(Primary, 1)` on disk)
    // fences cleanly when another voter has won a higher epoch, and all three nodes reach 3 of 3
    // voters without flapping.
    #[tokio::test(flavor = "multi_thread")]
    async fn clu_005_t24_38_restarted_primary_fenced_during_election_reaches_all_voters() {
        let mut nodes = three();
        for n in &mut nodes {
            n.start();
        }
        settled(&nodes).await;
        wait_until(
            "primary holds lease and replicas hold CA key and saw the lease",
            || {
                nodes[0].c().may_publish()
                    && nodes[1..].iter().all(|n| {
                        let id = n.c().identity.reload();
                        id.holds_ca() && id.ballot().epoch >= 1
                    })
            },
        )
        .await;
        nodes[0].stop();
        let elect_wait = std::time::Instant::now();
        while !nodes[1].c().is_primary() && !nodes[2].c().is_primary() {
            if elect_wait.elapsed() >= Duration::from_secs(60) {
                for (i, node) in nodes.iter().enumerate().skip(1) {
                    let c = node.c();
                    let id = c.identity.reload();
                    eprintln!(
                        "survivor {i}: holds_ca={} ballot={:?} role={:?} view={:?} reachable={:?}",
                        id.holds_ca(),
                        id.ballot(),
                        c.role(),
                        c.failover_view(),
                        c.reachable_peers().len()
                    );
                }
                panic!("no survivor won an election while primary was stopped");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let winner_epoch = nodes[1].c().role().1.max(nodes[2].c().role().1);
        nodes[0].start();
        wait_until("restarted old primary steps down to winner epoch", || {
            !nodes[0].c().is_primary() && nodes[0].c().role().1 >= winner_epoch
        })
        .await;
        wait_until(
            "every node reaches all three voters and replicas link to primary",
            || {
                nodes.iter().all(|n| n.reachable_voters() == 3)
                    && nodes
                        .iter()
                        .all(|n| n.c().is_primary() || n.c().main_link_to_primary())
            },
        )
        .await;
        let r = watch_for(&nodes, 10).await;
        for (i, (low, moves)) in r.iter().enumerate() {
            assert_eq!(
                *low, 3,
                "node {i} dropped below 3 voters after old primary returned"
            );
            assert_eq!(*moves, 0, "node {i} flapped after old primary returned");
        }
    }

    // REQ: CLU-005 (T24.38, ADR-1018) — a stream that never got a Hello accepted (a peer refused
    // for its protocol) is not a link that dropped, and a heartbeat marks its peer connected.
    #[test]
    fn clu_005_t24_38_a_refused_hello_records_no_drop_and_heartbeat_reconnects() {
        let dir = tempfile::tempdir().unwrap();
        let id = Identity::init(
            dir.path(),
            "home",
            vec!["https://127.0.0.1:1".into()],
            "k8s",
        )
        .unwrap();
        let c = Cluster::new(id, "0.1.0");
        let mut peer = Some("peer".to_owned());
        let refused = c.on_frame(
            &mut peer,
            Frame {
                body: Some(Body::Hello(Hello {
                    protocol: PROTOCOL + 50,
                    cluster_id: c.identity.meta.cluster_id.clone(),
                    node_id: "peer".into(),
                    ..Hello::default()
                })),
            },
            "inbound",
            &EchoSlot::default(),
        );
        assert!(refused.is_err());
        drop(StreamCount::new(&c));
        assert_eq!(c.link_drops(Duration::from_secs(60)).len(), 0);
        // Accepted, then a stale end of an older stream clears `connected`: a heartbeat sets it.
        let mut peer = None;
        c.on_frame(
            &mut peer,
            Frame {
                body: Some(Body::Hello(Hello {
                    protocol: PROTOCOL,
                    cluster_id: c.identity.meta.cluster_id.clone(),
                    node_id: "peer".into(),
                    ..Hello::default()
                })),
            },
            "inbound",
            &EchoSlot::default(),
        )
        .unwrap();
        c.members.lock().unwrap().get_mut("peer").unwrap().connected = false;
        c.on_frame(
            &mut peer,
            Frame {
                body: Some(Body::Heartbeat(Heartbeat::default())),
            },
            "inbound",
            &EchoSlot::default(),
        )
        .unwrap();
        assert!(c.members().iter().all(|m| m.connected));
    }

    // REQ: CLU-005 (T24.38) — the drop record forgets peers whose newest drop is old, and a
    // removed node's record goes with it.
    #[test]
    fn clu_005_t24_38_link_drops_are_pruned() {
        let dir = tempfile::tempdir().unwrap();
        let id = Identity::init(
            dir.path(),
            "home",
            vec!["https://127.0.0.1:1".into()],
            "k8s",
        )
        .unwrap();
        let c = Cluster::new(id, "0.1.0");
        let old = std::time::Instant::now()
            .checked_sub(Duration::from_hours(2))
            .unwrap();
        c.link_drops.lock().unwrap().drops.insert(
            "stale".into(),
            std::collections::VecDeque::from([LinkDrop {
                at: old,
                instance: String::new(),
                settled: true,
            }]),
        );
        c.note_link_drop("fresh");
        let map = c.link_drops.lock().unwrap();
        assert!(!map.drops.contains_key("stale"));
        assert!(map.drops.contains_key("fresh"));
        drop(map);
        c.adopt_removed(&["fresh".to_owned()]);
        assert!(c.link_drops.lock().unwrap().drops.is_empty());
    }

    // REQ: CLU-005 (T24.38, ADR-1018) — a peer's streams are listed side by side: one ending
    // leaves the peer reachable and connected, and only the last one's end disconnects it and
    // counts as a link drop.
    #[test]
    fn clu_005_t24_38_a_peer_with_two_streams_stays_linked_until_the_last_ends() {
        let dir = tempfile::tempdir().unwrap();
        let id = Identity::init(
            dir.path(),
            "home",
            vec!["https://127.0.0.1:1".into()],
            "k8s",
        )
        .unwrap();
        let c = Cluster::new(id, "0.1.0");
        let mut peer = None;
        c.on_frame(
            &mut peer,
            Frame {
                body: Some(Body::Hello(Hello {
                    protocol: PROTOCOL,
                    cluster_id: c.identity.meta.cluster_id.clone(),
                    node_id: "peer".into(),
                    ..Hello::default()
                })),
            },
            "inbound",
            &EchoSlot::default(),
        )
        .unwrap();
        assert!(c.members().iter().all(|m| m.connected));
        let listed = |c: &Arc<Cluster>| {
            let (l, rx, crx, drx) = register_stream_lanes(c, Some("peer"));
            (l.unwrap(), (rx, crx, drx))
        };
        let ((a, _ra), (b, _rb)) = (listed(&c), listed(&c));
        let mut ca = StreamCount::new(&c);
        let mut cb = StreamCount::new(&c);
        ca.count("peer");
        cb.count("peer");
        // The newer stream ends: the older one still carries the peer.
        drop(b);
        drop(cb);
        assert_eq!(c.reachable_peers(), vec!["peer".to_owned()]);
        assert!(c.members().iter().all(|m| m.connected));
        assert_eq!(c.link_drops(Duration::from_secs(60)).len(), 0);
        drop(a);
        drop(ca);
        assert_eq!(c.reachable_peers().len(), 0);
        assert!(c.members().iter().all(|m| !m.connected));
        assert_eq!(c.link_drops(Duration::from_secs(60))["peer"].0, 1);
    }
    /// One link from `peer` as process `instance`: its Hello is accepted, the stream is counted,
    /// and the returned guard ends it (one drop, the peer's last stream) when dropped.
    fn t24_38_link(c: &Arc<Cluster>, peer: &str, instance: &str) -> StreamCount {
        let mut id = None;
        c.on_frame(
            &mut id,
            Frame {
                body: Some(Body::Hello(Hello {
                    protocol: PROTOCOL,
                    cluster_id: c.identity.meta.cluster_id.clone(),
                    node_id: peer.into(),
                    instance: instance.into(),
                    ..Hello::default()
                })),
            },
            "inbound",
            &EchoSlot::default(),
        )
        .unwrap();
        let mut count = StreamCount::new(c);
        count.count(peer);
        count
    }

    fn t24_38_cluster(dir: &std::path::Path) -> Arc<Cluster> {
        let id = Identity::init(dir, "home", vec!["https://127.0.0.1:1".into()], "k8s").unwrap();
        Cluster::new(id, "0.1.0")
    }

    // REQ: CLU-005 (T24.38, ADR-1018) — a peer restarted three times in ten minutes (a rolling
    // upgrade, a graceful shutdown) comes back as another process each time: no drop counts, so
    // it is not an unstable voter. One it hasn't come back from yet counts until it does.
    #[test]
    fn clu_005_t24_38_a_restarted_peer_is_not_an_unstable_link() {
        let dir = tempfile::tempdir().unwrap();
        let c = t24_38_cluster(dir.path());
        for i in 0..3 {
            drop(t24_38_link(&c, "peer", &format!("proc-{i}")));
            // Down now (stopped, not back yet): the drop counts until its Hello says otherwise.
            assert_eq!(c.link_drops(Duration::from_secs(600))["peer"].0, 1);
        }
        let up = t24_38_link(&c, "peer", "proc-3");
        assert_eq!(c.link_drops(Duration::from_secs(600)).len(), 0);
        // An upgrade from a peer older than the instance field ("" then an id) is a restart too.
        drop(t24_38_link(&c, "old", ""));
        let _old = t24_38_link(&c, "old", "new-proc");
        assert_eq!(c.link_drops(Duration::from_secs(600)).len(), 0);
        drop(up);
    }

    // REQ: CLU-005 (T24.38, ADR-1018) — a live peer (the same process) whose link drops three
    // times counts three drops; an older peer without the instance field counts as before.
    #[test]
    fn clu_005_t24_38_three_drops_of_a_live_peer_are_an_unstable_link() {
        let dir = tempfile::tempdir().unwrap();
        let c = t24_38_cluster(dir.path());
        for _ in 0..3 {
            drop(t24_38_link(&c, "peer", "same-proc"));
        }
        let up = t24_38_link(&c, "peer", "same-proc");
        assert_eq!(c.link_drops(Duration::from_secs(600))["peer"].0, 3);
        for _ in 0..3 {
            drop(t24_38_link(&c, "legacy", ""));
        }
        let _legacy = t24_38_link(&c, "legacy", "");
        assert_eq!(c.link_drops(Duration::from_secs(600))["legacy"].0, 3);
        // A settled drop stays counted when the peer later restarts: only the drop it came back
        // from as another process is forgotten.
        drop(up);
        let _restarted = t24_38_link(&c, "peer", "next-proc");
        assert_eq!(c.link_drops(Duration::from_secs(600))["peer"].0, 3);
    }

    // REQ: CLU-005 (T24.38, ADR-1018) - a link this node ends on purpose (a main link moved to
    // the primary, or away from a fallback node) is not a drop; one that ends any other way is.
    #[test]
    fn clu_005_t24_38_a_switch_this_node_makes_records_no_drop() {
        let dir = tempfile::tempdir().unwrap();
        let c = t24_38_cluster(dir.path());
        for _ in 0..3 {
            let mut link = t24_38_link(&c, "peer", "same-proc");
            let switch = Arc::new(Switch::default());
            link.switch = Some(Arc::clone(&switch));
            switch.fire();
            drop(link);
        }
        assert_eq!(c.link_drops(Duration::from_secs(600)).len(), 0);
        // A stream that carries a switch which never fired ends as a loss.
        let mut link = t24_38_link(&c, "peer", "same-proc");
        link.switch = Some(Arc::new(Switch::default()));
        drop(link);
        assert_eq!(c.link_drops(Duration::from_secs(600))["peer"].0, 1);
    }

    // REQ: CLU-005 (T24.38, ADR-1018) - a peer that says `Leaving` before its stream ends (it
    // switched its main link) is not a drop; the same end without it (a crash, a timeout, a
    // reset) is. Three such ends within the window still reach the count the check reads.
    #[test]
    fn clu_005_t24_38_a_peer_that_said_leaving_records_no_drop_and_a_loss_does() {
        let dir = tempfile::tempdir().unwrap();
        let c = t24_38_cluster(dir.path());
        let mut left = t24_38_link(&c, "peer", "same-proc");
        left.peer_left = true;
        drop(left);
        assert_eq!(c.link_drops(Duration::from_secs(600)).len(), 0);
        for n in 1..=3 {
            drop(t24_38_link(&c, "peer", "same-proc"));
            assert_eq!(c.link_drops(Duration::from_secs(600))["peer"].0, n);
        }
        // A later end on purpose adds nothing.
        let mut left = t24_38_link(&c, "peer", "same-proc");
        left.peer_left = true;
        drop(left);
        assert_eq!(c.link_drops(Duration::from_secs(600))["peer"].0, 3);
    }

    // REQ: CLU-005 (T24.38, ADR-1018) - a peer restarted three times, each time linking first to
    // this node and then switching its main link elsewhere, leaves the count at zero.
    #[test]
    fn clu_005_t24_38_three_restarts_each_followed_by_a_switch_count_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let c = t24_38_cluster(dir.path());
        for i in 0..3 {
            let mut link = t24_38_link(&c, "peer", &format!("proc-{i}"));
            link.peer_left = true;
            drop(link);
            assert_eq!(c.link_drops(Duration::from_secs(600)).len(), 0);
        }
        assert_eq!(c.link_drops(Duration::from_secs(600)).len(), 0);
    }

    fn t24_38_frames(frames: &[Frame]) -> Vec<u8> {
        frames.iter().flat_map(wire::encode).collect()
    }

    // REQ: CLU-005 (T24.38, ADR-1018) - `Leaving` before a Hello is ignored (the stream goes on,
    // nothing is flagged); after a Hello it ends the stream, and nothing after it is processed.
    #[test]
    fn clu_005_t24_38_leaving_needs_a_hello_and_ends_the_stream() {
        let dir = tempfile::tempdir().unwrap();
        let c = t24_38_cluster(dir.path());
        let hello = |instance: &str| Frame {
            body: Some(Body::Hello(Hello {
                protocol: PROTOCOL,
                cluster_id: c.identity.meta.cluster_id.clone(),
                node_id: "peer".into(),
                instance: instance.into(),
                ..Hello::default()
            })),
        };
        // The certificate names the peer before any Hello: that is not enough.
        let mut peer = Some("peer".to_owned());
        let mut count = StreamCount::new(&c);
        let mut buf = t24_38_frames(&[leaving_frame()]);
        let ended = handle_frames(
            &c,
            &mut buf,
            &mut peer,
            "inbound",
            &EchoSlot::default(),
            &mut count,
        )
        .unwrap();
        assert!(!ended && !count.peer_left);
        // Hello, Leaving, then a Hello from another process: the last is never applied.
        let mut buf = t24_38_frames(&[hello("a"), leaving_frame(), hello("b")]);
        let ended = handle_frames(
            &c,
            &mut buf,
            &mut peer,
            "inbound",
            &EchoSlot::default(),
            &mut count,
        )
        .unwrap();
        assert!(ended && count.peer_left);
        assert_eq!(c.link_drops.lock().unwrap().instance["peer"], "a");
        drop(count);
        assert_eq!(c.link_drops(Duration::from_secs(600)).len(), 0);
    }

    // REQ: CLU-005 (T24.38, ADR-1018) - a loss of one of a peer's streams while another stays up
    // is remembered: when the last one ends on purpose, the one drop still counts.
    #[test]
    fn clu_005_t24_38_a_loss_on_one_stream_counts_when_the_last_ends_on_purpose() {
        let dir = tempfile::tempdir().unwrap();
        let c = t24_38_cluster(dir.path());
        let mut kept = t24_38_link(&c, "peer", "same-proc");
        drop(t24_38_link(&c, "peer", "same-proc"));
        assert_eq!(c.link_drops(Duration::from_secs(600)).len(), 0);
        kept.peer_left = true;
        drop(kept);
        assert_eq!(c.link_drops(Duration::from_secs(600))["peer"].0, 1);
        // Remembered once: a later purposeful end alone counts nothing more.
        let mut again = t24_38_link(&c, "peer", "same-proc");
        again.peer_left = true;
        drop(again);
        assert_eq!(c.link_drops(Duration::from_secs(600))["peer"].0, 1);
    }

    // REQ: CLU-005 (T24.38, ADR-1018) - `Leaving` round-trips on the wire, and a build that does
    // not know field 7 reads the frame with no body (so it counts the end as before).
    #[test]
    fn clu_005_t24_38_leaving_frame_round_trips_and_is_skipped_by_an_older_peer() {
        #[derive(Clone, PartialEq, prost::Oneof)]
        enum OldBody {
            #[prost(message, tag = "1")]
            Hello(wire::Hello),
        }
        #[derive(Clone, PartialEq, prost::Message)]
        struct OldFrame {
            #[prost(oneof = "OldBody", tags = "1")]
            body: Option<OldBody>,
        }
        let bytes = wire::encode(&leaving_frame());
        let mut buf = bytes.clone();
        let frames = wire::decode_all(&mut buf).unwrap();
        assert!(matches!(frames[0].body, Some(Body::Leaving(_))));
        let old = <OldFrame as prost::Message>::decode(&bytes[4..]).unwrap();
        assert!(old.body.is_none());
    }
}

// REQ: CLU-001 (ADR-1028) — a peer whose certificate carries the cluster name in its new
// spelling is accepted: the client tries the name issued today, then the next one.
#[tokio::test]
async fn clu_001_a_certificate_with_the_next_cluster_name_is_accepted() {
    let ck = rcgen::generate_simple_self_signed(vec![pki::CLUSTER_NAME_NEXT.to_owned()]).unwrap();
    let der = ck.cert.der().clone();
    let key = PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap();
    let p = provider();
    let server = rustls::ServerConfig::builder_with_provider(Arc::clone(&p))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let (listener, addr) = bound_port().await;
    tokio::spawn(async move {
        // The first handshake (the name issued today) fails; the second succeeds.
        for _ in 0..2 {
            if let Ok((tcp, _)) = listener.accept().await
                && let Ok(s) = acceptor.accept(tcp).await
            {
                let _keep = s;
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    });
    let mut roots = RootCertStore::empty();
    roots.add(der).unwrap();
    let client = ClientConfig::builder_with_provider(p)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let s = tls_connect(&format!("https://{addr}"), Arc::new(client)).await;
    assert!(s.is_ok(), "{:?}", s.err());
}

// REQ: CLU-001 (ADR-1028) — a handshake that fails for a reason other than the name (here an
// untrusted CA) is not dialled a second time with the other spelling.
#[tokio::test]
async fn clu_001_only_a_name_mismatch_is_retried_with_the_other_spelling() {
    let ck = rcgen::generate_simple_self_signed(vec![pki::CLUSTER_NAME.to_owned()]).unwrap();
    let der = ck.cert.der().clone();
    let key = PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap();
    let p = provider();
    let server = rustls::ServerConfig::builder_with_provider(Arc::clone(&p))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let (listener, addr) = bound_port().await;
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            drop(acceptor.accept(tcp).await);
        }
    });
    // No trusted roots: the certificate's issuer is unknown, whatever the name.
    let client = ClientConfig::builder_with_provider(p)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    assert!(
        tls_connect(&format!("https://{addr}"), Arc::new(client))
            .await
            .is_err()
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
}

async fn join_eligible_peer(
    primary: &Cluster,
    token: &Token,
    dir: &std::path::Path,
    advertise: Vec<String>,
) -> Arc<Cluster> {
    let key = pki::new_node_key().unwrap();
    let req = JoinRequest {
        witness: false,
        ephemeral: false,
        secret: token.secret.clone(),
        csr_pem: key.csr_pem.clone(),
        advertise: advertise.clone(),
        site: "lan".into(),
        eligible: true,
        version: "0.1.0".into(),
        assertion_key: String::new(),
    };
    let resp = join(token, &req).await.unwrap();
    let id = Identity::save_joined(dir, &key.key_pem, &resp, "lan", true, advertise).unwrap();
    let c = Cluster::new(id, "0.1.0");
    // Copy the primary's updated registry so peers see each other in manual mode too.
    c.identity
        .save_registry(&primary.identity.registry())
        .unwrap();
    c
}

async fn next_dhcp_frame(rx: &mut tokio::sync::mpsc::Receiver<InboundDhcp>) -> (String, DhcpFrame) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match rx.recv().await {
                Some(InboundDhcp::Frame { peer, frame }) => return (peer, frame),
                Some(InboundDhcp::PeerConnected { .. }) => {}
                None => panic!("dhcp inbox closed"),
            }
        }
    })
    .await
    .expect("timed out waiting for DHCP frame")
}

// REQ: CLU-903 (T51.6; ADR-1132) — a DHCP replication frame carrying a higher epoch from an
// eligible voter fences a stale primary BEFORE the frame is delivered to the DHCP inbox, while a
// non-voter cannot fence the primary.
#[tokio::test(flavor = "multi_thread")]
async fn clu_903_dhcp_frame_fences_primary_before_delivery() {
    let (pdir, rdir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (addr_l, addr) = bound_port().await;
    let url = format!("https://{addr}");
    let primary_id = Identity::init(pdir.path(), "home", vec![url.clone()], "lan").unwrap();
    let token = primary_id
        .create_token_for(
            600,
            Some(vec![url.clone()]),
            crate::node::TokenGrants {
                eligible: true,
                witness: false,
            },
        )
        .unwrap();
    let primary = Cluster::new(primary_id, "0.1.0");
    primary.set_role(Role::Primary, 2).unwrap();
    let (stop_tx, stop) = watch::channel(false);
    tokio::spawn(serve_on(Arc::clone(&primary), addr_l, stop.clone()));
    listening(addr).await;

    let replica = join_eligible_peer(&primary, &token, rdir.path(), vec![]).await;
    let (in_tx, mut in_rx) = tokio::sync::mpsc::channel(16);
    primary.set_dhcp_inbox(Some(in_tx));
    tokio::spawn(dial(Arc::clone(&replica), stop.clone()));

    let pid = primary.identity.meta.node_id.clone();
    let rid = replica.identity.meta.node_id.clone();
    let (p, r) = (Arc::clone(&primary), Arc::clone(&replica));
    wait_until("pair linked", || {
        p.reachable_peers().contains(&rid) && r.reachable_peers().contains(&pid)
    })
    .await;

    // A non-voter (unknown / resolver pod) cannot fence the primary via `observe_peer_epoch`.
    assert!(!primary.observe_peer_epoch("ephemeral-pod", 99));
    assert_eq!(primary.role(), (Role::Primary, 2));
    assert!(primary.is_primary());

    // A DHCP frame at higher epoch 5 from the eligible replica fences the primary before delivery.
    let frame = DhcpFrame {
        epoch: 5,
        kind: "dhcp.lease".into(),
        payload: b"row-1".to_vec(),
    };
    assert!(replica.send_dhcp(&pid, frame.clone()));

    let received = next_dhcp_frame(&mut in_rx).await;

    assert_eq!(received.0, rid);
    assert_eq!(received.1, frame);
    // Already fenced before the DHCP thread even saw the frame.
    assert_eq!(primary.role(), (Role::Replica, 5));
    assert!(!primary.is_primary());
    assert!(primary.events().iter().any(|e| e.kind == "fenced"));

    let _ = stop_tx.send(true);
}

// REQ: CLU-903, CLU-005 (T51.6 AC5; ADR-1132) — DHCP replication uses its own bounded per-peer
// lane (`DHCP_LANE_CAP`) and yields to control traffic, so a DHCP burst drops excess DHCP frames
// without ever blocking or starving `elect.ask` RPCs.
#[tokio::test(flavor = "multi_thread")]
async fn clu_903_dhcp_lane_cap_never_starves_rpc_or_elect_ask() {
    let (pdir, rdir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (addr_l, addr) = bound_port().await;
    let url = format!("https://{addr}");
    let primary_id = Identity::init(pdir.path(), "home", vec![url.clone()], "lan").unwrap();
    let token = primary_id
        .create_token_for(
            600,
            Some(vec![url.clone()]),
            crate::node::TokenGrants {
                eligible: true,
                witness: false,
            },
        )
        .unwrap();
    let primary = Cluster::new(primary_id, "0.1.0");
    let (stop_tx, stop) = watch::channel(false);
    tokio::spawn(serve_on(Arc::clone(&primary), addr_l, stop.clone()));
    listening(addr).await;

    let replica = join_eligible_peer(&primary, &token, rdir.path(), vec![]).await;
    replica.set_rpc_handler(Arc::new(|_peer, kind, body| {
        Box::pin(async move {
            assert_eq!(kind, crate::failover::KIND);
            Ok(body)
        })
    }));
    tokio::spawn(dial(Arc::clone(&replica), stop.clone()));

    let pid = primary.identity.meta.node_id.clone();
    let rid = replica.identity.meta.node_id.clone();
    let (p, r) = (Arc::clone(&primary), Arc::clone(&replica));
    wait_until("pair linked", || {
        p.reachable_peers().contains(&rid) && r.reachable_peers().contains(&pid)
    })
    .await;

    // Oversize payloads are rejected immediately without touching the wire.
    let before = primary.dhcp_outbox_dropped();
    assert!(!primary.send_dhcp(
        &rid,
        DhcpFrame {
            epoch: 1,
            kind: "dhcp.pull".into(),
            payload: vec![0u8; MAX_DHCP_FRAME_PAYLOAD + 1],
        },
    ));
    assert_eq!(primary.dhcp_outbox_dropped(), before + 1);

    // Flood the dedicated DHCP lane from a background task while sending `elect.ask` RPCs.
    let p_flood = Arc::clone(&primary);
    let rid_flood = rid.clone();
    let flood = tokio::spawn(async move {
        let payload = vec![0xABu8; 8 * 1024];
        let mut dropped = 0u64;
        for seq in 0..400u32 {
            if !p_flood.send_dhcp(
                &rid_flood,
                DhcpFrame {
                    epoch: 1,
                    kind: format!("dhcp.lease.{seq}"),
                    payload: payload.clone(),
                },
            ) {
                dropped += 1;
            }
            if seq % 32 == 0 {
                tokio::task::yield_now().await;
            }
        }
        dropped
    });

    for round in 0..10u32 {
        let started = std::time::Instant::now();
        let req = format!("round-{round}").into_bytes();
        let resp = primary
            .call(
                &rid,
                crate::failover::KIND,
                req.clone(),
                Duration::from_secs(2),
            )
            .await
            .expect("elect.ask RPC must not be starved by DHCP lane flood");
        assert_eq!(resp, req);
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "elect.ask took too long under DHCP flood: {:?}",
            started.elapsed()
        );
    }

    let _ = flood.await.unwrap();
    let _ = stop_tx.send(true);
}

// REQ: CLU-903 (T51.6; ADR-1132) — when the DHCP thread's bounded inbox is full, inbound DHCP
// frames are dropped non-blockingly (`dhcp_inbox_dropped` increments) and stream control traffic
// keeps flowing normally.
#[tokio::test(flavor = "multi_thread")]
async fn clu_903_dhcp_inbox_full_drops_without_blocking() {
    let (pdir, rdir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (addr_l, addr) = bound_port().await;
    let url = format!("https://{addr}");
    let primary_id = Identity::init(pdir.path(), "home", vec![url.clone()], "lan").unwrap();
    let token = primary_id
        .create_token_for(
            600,
            Some(vec![url.clone()]),
            crate::node::TokenGrants {
                eligible: true,
                witness: false,
            },
        )
        .unwrap();
    let primary = Cluster::new(primary_id, "0.1.0");
    primary.set_rpc_handler(Arc::new(|_peer, _kind, body| {
        Box::pin(async move { Ok(body) })
    }));
    // Deliberately tiny inbox that is NOT drained so overflow must drop cleanly.
    let (in_tx, _in_rx) = tokio::sync::mpsc::channel(2);
    primary.set_dhcp_inbox(Some(in_tx));
    let (stop_tx, stop) = watch::channel(false);
    tokio::spawn(serve_on(Arc::clone(&primary), addr_l, stop.clone()));
    listening(addr).await;

    let replica = join_eligible_peer(&primary, &token, rdir.path(), vec![]).await;
    tokio::spawn(dial(Arc::clone(&replica), stop.clone()));

    let pid = primary.identity.meta.node_id.clone();
    let rid = replica.identity.meta.node_id.clone();
    let (p, r) = (Arc::clone(&primary), Arc::clone(&replica));
    wait_until("pair linked", || {
        p.reachable_peers().contains(&rid) && r.reachable_peers().contains(&pid)
    })
    .await;

    for i in 0..24u32 {
        let _ = replica.send_dhcp(
            &pid,
            DhcpFrame {
                epoch: 1,
                kind: "dhcp.lease".into(),
                payload: i.to_be_bytes().to_vec(),
            },
        );
    }

    let p2 = Arc::clone(&primary);
    wait_until("inbox drop counted", || p2.dhcp_inbox_dropped() > 0).await;

    // Even with the DHCP inbox completely full, RPCs on the same stream answer promptly.
    let resp = replica
        .call(&pid, "ping", b"ok".to_vec(), Duration::from_secs(2))
        .await
        .expect("RPC must succeed even when DHCP inbox is full");
    assert_eq!(resp, b"ok");

    let _ = stop_tx.send(true);
}

// REQ: CLU-903 (T51.6; rule 6) — `mesh` runs in manual mode too once `set_dhcp_mesh(true)` is
// set on eligible non-witness members, linking replicas directly so they can compare heads and
// replicate without automatic failover; witnesses and ephemeral nodes stay out of the DHCP mesh.
#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)]
async fn clu_903_mesh_connects_manual_eligible_peers_when_dhcp_mesh_on() {
    let (pdir, adir, bdir) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let (pl, paddr) = bound_port().await;
    let (al, aaddr) = bound_port().await;
    let (bl, baddr) = bound_port().await;
    let (purl, aurl, burl) = (
        format!("https://{paddr}"),
        format!("https://{aaddr}"),
        format!("https://{baddr}"),
    );

    let primary_id = Identity::init(pdir.path(), "home", vec![purl.clone()], "lan").unwrap();
    assert_eq!(primary_id.meta.failover, "manual");
    let token = primary_id
        .create_token_for(
            600,
            Some(vec![purl.clone()]),
            crate::node::TokenGrants {
                eligible: true,
                witness: false,
            },
        )
        .unwrap();
    let primary = Cluster::new(primary_id, "0.1.0");
    let (stop_tx, stop) = watch::channel(false);
    tokio::spawn(serve_on(Arc::clone(&primary), pl, stop.clone()));
    listening(paddr).await;

    let rep_a = join_eligible_peer(&primary, &token, adir.path(), vec![aurl.clone()]).await;
    let rep_b = join_eligible_peer(&primary, &token, bdir.path(), vec![burl.clone()]).await;
    // Share the complete 3-node manual registry with both replicas (as manifest sync does).
    let reg = primary.identity.registry();
    rep_a.identity.save_registry(&reg).unwrap();
    rep_b.identity.save_registry(&reg).unwrap();

    // Unit check of `should_mesh_peer`: off in manual mode without dhcp_mesh, on for eligible
    // non-witness peers with higher node_id when dhcp_mesh is true, never for witness/ephemeral.
    let witness_rec = crate::node::NodeRecord {
        node_id: "zzzz-witness".into(),
        site: "lan".into(),
        eligible: false,
        witness: true,
        ephemeral: false,
        advertise: vec![],
        joined: 0,
        assertion_key: String::new(),
    };
    let pod_rec = crate::node::NodeRecord {
        node_id: "zzzz-pod".into(),
        site: "lan".into(),
        eligible: false,
        witness: false,
        ephemeral: true,
        advertise: vec![],
        joined: 0,
        assertion_key: String::new(),
    };
    let peer_rec = crate::node::NodeRecord {
        node_id: "zzzz-eligible".into(),
        site: "lan".into(),
        eligible: true,
        witness: false,
        ephemeral: false,
        advertise: vec![],
        joined: 0,
        assertion_key: String::new(),
    };
    assert!(!should_mesh_peer(&rep_a.identity, &peer_rec, false, false));
    assert!(should_mesh_peer(&rep_a.identity, &peer_rec, false, true));
    assert!(!should_mesh_peer(
        &rep_a.identity,
        &witness_rec,
        false,
        true
    ));
    assert!(!should_mesh_peer(&rep_a.identity, &pod_rec, false, true));
    assert!(should_mesh_peer(&rep_a.identity, &witness_rec, true, false));

    tokio::spawn(serve_on(Arc::clone(&rep_a), al, stop.clone()));
    tokio::spawn(serve_on(Arc::clone(&rep_b), bl, stop.clone()));
    listening(aaddr).await;
    listening(baddr).await;

    let (b_tx, mut b_rx) = tokio::sync::mpsc::channel(16);
    rep_b.set_dhcp_inbox(Some(b_tx));

    tokio::spawn(mesh(Arc::clone(&rep_a), stop.clone()));
    tokio::spawn(mesh(Arc::clone(&rep_b), stop.clone()));

    let aid = rep_a.identity.meta.node_id.clone();
    let bid = rep_b.identity.meta.node_id.clone();
    // With dhcp_mesh off in manual mode, replicas do not connect to each other.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!rep_a.reachable_peers().contains(&bid));
    assert!(!rep_b.reachable_peers().contains(&aid));

    // Enabling DHCP mesh connects the two manual-mode replicas directly.
    rep_a.set_dhcp_mesh(true);
    rep_b.set_dhcp_mesh(true);
    let (a_chk, b_chk) = (Arc::clone(&rep_a), Arc::clone(&rep_b));
    wait_until("manual replicas meshed for DHCP", || {
        a_chk.reachable_peers().contains(&bid) && b_chk.reachable_peers().contains(&aid)
    })
    .await;

    // And a DHCP frame travels directly between the two replicas in manual mode.
    let msg = DhcpFrame {
        epoch: 1,
        kind: "dhcp.heads".into(),
        payload: b"heads".to_vec(),
    };
    assert!(rep_a.send_dhcp(&bid, msg.clone()));
    let got = next_dhcp_frame(&mut b_rx).await;
    assert_eq!(got, (aid, msg));

    let _ = stop_tx.send(true);
}

/// A cluster of one node for the tests of what a stream may ask: `peer` has a stream whose
/// answers go to the returned receivers (the first channel and the election's).
fn stream_from(
    peer: &str,
) -> (
    Arc<Cluster>,
    tempfile::TempDir,
    Listed,
    tokio::sync::mpsc::Receiver<Frame>,
    tokio::sync::mpsc::Receiver<Frame>,
) {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::init(
        dir.path(),
        "node-a",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    let c = Cluster::new(id, "0.1.0");
    let (listed, rx, crx, _drx) = register_stream_lanes(&c, Some(peer));
    (c, dir, listed.unwrap(), rx, crx)
}

/// A request frame from a peer.
fn request(id: u64, kind: &str) -> Frame {
    Frame {
        body: Some(Body::RpcRequest(RpcRequest {
            id,
            kind: kind.to_owned(),
            body: Vec::new(),
        })),
    }
}

/// The answer in `f`: `(request ID, error)`.
fn answered(f: Frame) -> (u64, String) {
    match f.body {
        Some(Body::RpcResponse(r)) => (r.id, r.error.clone()),
        other => panic!("expected an RPC answer, got {other:?}"),
    }
}

/// The next answer to request `id` on `rx`, as its error text.
async fn answer_to(rx: &mut tokio::sync::mpsc::Receiver<Frame>, id: u64) -> String {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (got, error) = answered(rx.recv().await.expect("the stream is open"));
            if got == id {
                return error;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("request {id} wasn't answered"))
}

// REQ: CLU-002, CLU-004 (ADR-1141; upstream 07a779ce8) — a stream with a lot of requests in
// flight is told the node is busy for the rest (and each refusal is counted), and a vote request
// on the same stream is still answered, on the election's channel.
#[tokio::test]
async fn clu_004_a_stream_with_many_requests_in_flight_is_told_busy_and_votes_still_answer() {
    let (c, _dir, _listed, mut rx, mut crx) = stream_from("peer");
    let (open, gate) = watch::channel(false);
    let started = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = Arc::clone(&started);
    c.set_rpc_handler(Arc::new(move |_peer, kind, _body| {
        let (seen, mut gate) = (Arc::clone(&seen), gate.clone());
        Box::pin(async move {
            if kind == crate::failover::KIND {
                return Ok(b"vote".to_vec());
            }
            seen.fetch_add(1, Ordering::SeqCst);
            let _ = gate.wait_for(|open| *open).await;
            Ok(b"read".to_vec())
        })
    }));
    let mut peer = Some("peer".to_owned());
    let echo = EchoSlot::default();
    for id in 1..=2000 {
        c.on_frame(&mut peer, request(id, "api.read"), "inbound", &echo)
            .unwrap();
    }
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        started.load(Ordering::SeqCst),
        RPC_STREAM_READS,
        "handlers started of 2000 requests"
    );
    let refused = u64::try_from(2000 - RPC_STREAM_READS).unwrap();
    assert_eq!(c.rpc_busy()[0], ("reads", refused), "counted");
    assert_eq!(c.rpc_busy()[1], ("control", 0));
    // What fit on the stream's channel is the busy answer, which a caller can tell.
    let (_, error) = answered(rx.try_recv().expect("a busy answer"));
    assert!(is_rpc_busy(&error), "{error}");
    // A vote request still goes through while the reads are held.
    c.on_frame(
        &mut peer,
        request(9000, crate::failover::KIND),
        "inbound",
        &echo,
    )
    .unwrap();
    assert_eq!(answer_to(&mut crx, 9000).await, "", "the vote was served");
    // Once the reads end, their room is free again.
    let _ = open.send(true);
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    while rx.try_recv().is_ok() {}
    c.on_frame(&mut peer, request(9001, "api.read"), "inbound", &echo)
        .unwrap();
    assert_eq!(
        answer_to(&mut rx, 9001).await,
        "",
        "served after the others ended"
    );
}

// REQ: CLU-002, CLU-004 (ADR-1141) — the node's own room is shared by every stream and the lanes
// do not hold each other: with every read place taken a read is told busy and a vote is answered;
// with every control place taken a vote is told busy and a read is answered; a leave has its own.
#[tokio::test]
async fn clu_004_the_nodes_room_is_shared_by_streams_and_the_lanes_do_not_hold_each_other() {
    let (c, _dir, _listed, mut rx, mut crx) = stream_from("peer");
    c.set_rpc_handler(Arc::new(|_peer, _kind, _body| {
        Box::pin(async { Ok(b"ok".to_vec()) })
    }));
    let mut peer = Some("peer".to_owned());
    let echo = EchoSlot::default();
    let vote = crate::failover::KIND;
    macro_rules! ask {
        ($id:expr, $kind:expr) => {{
            c.on_frame(&mut peer, request($id, $kind), "inbound", &echo)
                .unwrap();
            if $kind == vote {
                answer_to(&mut crx, $id).await
            } else {
                answer_to(&mut rx, $id).await
            }
        }};
    }
    assert_eq!(ask!(1, "api.read"), "");
    assert_eq!(ask!(2, vote), "");

    let all_reads = u32::try_from(RPC_NODE_READS).unwrap();
    let held = Arc::clone(&c.rpc_node.reads)
        .try_acquire_many_owned(all_reads)
        .unwrap();
    assert!(is_rpc_busy(&ask!(3, "api.read")));
    assert_eq!(ask!(5, vote), "", "a vote while every read place is taken");
    drop(held);
    assert_eq!(ask!(7, "api.read"), "");

    let all_control = u32::try_from(RPC_NODE_CONTROL).unwrap();
    let held = Arc::clone(&c.rpc_node.control)
        .try_acquire_many_owned(all_control)
        .unwrap();
    assert!(is_rpc_busy(&ask!(8, vote)));
    assert_eq!(
        ask!(10, "api.read"),
        "",
        "a read while the control places are taken"
    );
    drop(held);
    assert_eq!(ask!(11, vote), "");
    assert_eq!(c.rpc_busy()[1], ("control", 1));
}

// REQ: CLU-004 (ADR-1141) — the log line for refused requests is due for the first and then once
// a minute for each lane, with the count since the last line; every refusal is counted.
#[test]
fn clu_004_busy_log_lines_are_due_once_a_minute_per_lane() {
    let b = RpcBusy::default();
    assert_eq!(b.record(RpcLane::Reads, 1_000), Some(1));
    assert_eq!(b.record(RpcLane::Reads, 2_000), None);
    assert_eq!(b.record(RpcLane::Reads, 30_000), None);
    assert_eq!(b.record(RpcLane::Control, 30_000), Some(1), "another lane");
    assert_eq!(b.record(RpcLane::Reads, 61_000), Some(3));
    assert_eq!(b.counts()[0], ("reads", 4));
    assert_eq!(b.counts()[1], ("control", 1));
    assert_eq!(b.counts()[2], ("leave", 0));
    assert_eq!(b.counts()[3], ("orders", 0));
    assert_eq!(RpcLane::of(LEAVE), RpcLane::Leave);
    assert_eq!(RpcLane::of(crate::failover::KIND), RpcLane::Control);
    assert_eq!(
        RpcLane::of(crate::failover::HANDOVER_KIND),
        RpcLane::Control
    );
    for kind in [
        "api.write",
        "update.step",
        "cluster.remove",
        crate::renew::KIND,
    ] {
        assert_eq!(RpcLane::of(kind), RpcLane::Orders, "{kind}");
    }
    assert_eq!(RpcLane::of("api.read"), RpcLane::Reads);
}

// REQ: CLU-005 (ADR-1141; upstream 4c0073f70) — a vote request this node makes goes out on the
// stream's election channel, not behind the first channel's frames.
#[tokio::test]
async fn clu_005_a_vote_request_goes_out_on_the_election_channel() {
    let (c, _dir, _listed, mut rx, mut crx) = stream_from("peer");
    let call = {
        let c = Arc::clone(&c);
        tokio::spawn(async move {
            c.call(
                "peer",
                crate::failover::KIND,
                Vec::new(),
                Duration::from_millis(200),
            )
            .await
        })
    };
    let f = tokio::time::timeout(Duration::from_secs(5), crx.recv())
        .await
        .unwrap()
        .expect("the election channel is open");
    assert!(matches!(f.body, Some(Body::RpcRequest(_))));
    assert!(rx.try_recv().is_err(), "nothing on the first channel");
    let _ = call.await;
    // A read goes out on the first channel.
    let call = {
        let c = Arc::clone(&c);
        tokio::spawn(async move {
            c.call("peer", "api.read", Vec::new(), Duration::from_millis(200))
                .await
        })
    };
    let f = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .expect("the first channel is open");
    assert!(matches!(f.body, Some(Body::RpcRequest(_))));
    assert!(crx.try_recv().is_err());
    let _ = call.await;
}

// REQ: CLU-003 (ADR-045 amended 2026-12-19) — a failed identity call says what is known of the
// request: never sent, refused by the peer, or on its way with no answer.
#[tokio::test]
async fn clu_003_a_failed_identity_call_says_whether_it_was_sent() {
    let (c, _dir, listed, mut rx, _crx) = stream_from("peer");
    let body = zeroize::Zeroizing::new(b"secret".to_vec());
    let short = Duration::from_millis(100);
    assert!(matches!(
        c.call_secret("nobody", &body, short).await,
        Err(CallError::NotSent(_))
    ));
    // Queued, never answered.
    assert!(matches!(
        c.call_secret("peer", &body, short).await,
        Err(CallError::NoAnswer(_))
    ));
    next_request(&mut rx).await;
    // Refused by the peer, and answered: the answer is marked secret on the wire.
    for (error, body2) in [("no", &b""[..]), ("", &b"new token"[..])] {
        let call = {
            let (c, body) = (Arc::clone(&c), body.clone());
            tokio::spawn(async move { c.call_secret("peer", &body, Duration::from_secs(5)).await })
        };
        let id = next_request(&mut rx).await;
        let mut peer = Some("peer".to_owned());
        c.on_frame(
            &mut peer,
            response(id, error, body2),
            "inbound",
            &EchoSlot::default(),
        )
        .unwrap();
        match call.await.unwrap() {
            Ok(b) => assert_eq!(&b[..], b"new token"),
            Err(e) => assert_eq!(e, CallError::Refused("no".into())),
        }
    }
    // The queue is full: the request never left.
    let mut sent = 0;
    while let Some(tx) = c.rpc_lane_sender("peer", false) {
        if tx.try_send(request(1, "api.read")).is_err() {
            break;
        }
        sent += 1;
    }
    assert!(sent > 0);
    assert!(matches!(
        c.call_secret("peer", &body, short).await,
        Err(CallError::NotSent(_))
    ));
    // The stream closes while the request is on its queue or behind it.
    drop(rx);
    assert!(c.call_secret("peer", &body, short).await.is_err());
    drop(listed);
}

// REQ: CLU-003 — the answer to an identity change is marked, so both nodes wipe it.
#[tokio::test]
async fn clu_003_an_identity_answer_is_marked_secret() {
    let (c, _dir, _listed, mut rx, _crx) = stream_from("peer");
    c.set_rpc_handler(Arc::new(|_peer, _kind, _body| {
        Box::pin(async { Ok(b"ok".to_vec()) })
    }));
    let mut peer = Some("peer".to_owned());
    for (kind, secret) in [(wire::IDENTITY_KIND, true), ("api.write", false)] {
        c.on_frame(&mut peer, request(1, kind), "inbound", &EchoSlot::default())
            .unwrap();
        let f = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        match &f.body {
            Some(Body::RpcResponse(r)) => assert_eq!(r.secret, secret, "{kind}"),
            other => panic!("expected an answer, got {other:?}"),
        }
    }
}

// REQ: CLU-009 (ADR-1141; upstream 07a779ce8) — host samples are kept for at most 256 nodes (the
// one heard from longest ago goes first) and are dropped with the node they belong to.
#[test]
fn clu_009_host_samples_are_bounded_by_node_and_dropped_with_the_node() {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::init(
        dir.path(),
        "node-a",
        vec!["https://127.0.0.1:1".into()],
        "k8s",
    )
    .unwrap();
    let c = Cluster::new(id, "0.1.0");
    let sample = |ts_ms| crate::wire::HostStats {
        ts_ms,
        ..crate::wire::HostStats::default()
    };
    for n in 0..HOST_HISTORY_NODES + 40 {
        c.record_host(&format!("pod-{n}"), &sample(1));
        // The clock has a resolution: make "heard" strictly increasing.
        std::thread::sleep(Duration::from_millis(1));
    }
    let kept = |c: &Cluster| c.host_history.lock().unwrap().len();
    assert_eq!(kept(&c), HOST_HISTORY_NODES);
    assert!(c.host_history("pod-0").is_empty(), "the stalest went first");
    assert_eq!(
        c.host_history(&format!("pod-{}", HOST_HISTORY_NODES + 39))
            .len(),
        1
    );
    // The same sample again isn't recorded twice.
    c.record_host("pod-299", &sample(1));
    assert_eq!(c.host_history("pod-299").len(), 1);
    c.forget_host("pod-299");
    assert_eq!(c.host_history("pod-299").len(), 0);
    assert_eq!(kept(&c), HOST_HISTORY_NODES - 1);
}

/// What a peer sends back for request `id`.
fn response(id: u64, error: &str, body: &[u8]) -> Frame {
    Frame {
        body: Some(Body::RpcResponse(RpcResponse {
            id,
            error: error.to_owned(),
            body: body.to_vec(),
            secret: false,
        })),
    }
}

/// The ID of the request frame next on `rx`.
async fn next_request(rx: &mut tokio::sync::mpsc::Receiver<Frame>) -> u64 {
    let f = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("a request was sent")
        .expect("the stream is open");
    match f.body {
        Some(Body::RpcRequest(r)) => r.id,
        other => panic!("expected a request, got {other:?}"),
    }
}

// REQ: CLU-002, CLU-004 (ADR-1141) — the orders lane is its own: with every read place taken an
// order is still answered, and with every order place taken a read is, and the election's lane
// does not hold either. A certificate renewal is an order, not the election's.
#[tokio::test]
async fn clu_004_orders_have_their_own_lane() {
    let (c, _dir, _listed, mut rx, mut crx) = stream_from("peer");
    c.set_rpc_handler(Arc::new(|_peer, _kind, _body| {
        Box::pin(async { Ok(b"ok".to_vec()) })
    }));
    let mut peer = Some("peer".to_owned());
    let echo = EchoSlot::default();
    macro_rules! ask {
        ($id:expr, $kind:expr) => {{
            c.on_frame(&mut peer, request($id, $kind), "inbound", &echo)
                .unwrap();
            answer_to(&mut rx, $id).await
        }};
    }
    let reads = u32::try_from(RPC_NODE_READS).unwrap();
    let held = Arc::clone(&c.rpc_node.reads)
        .try_acquire_many_owned(reads)
        .unwrap();
    assert!(is_rpc_busy(&ask!(1, "api.read")));
    assert_eq!(
        ask!(2, "api.write"),
        "",
        "an order while every read place is taken"
    );
    assert_eq!(ask!(3, "update.step"), "");
    drop(held);
    let orders = u32::try_from(RPC_NODE_ORDERS).unwrap();
    let held = Arc::clone(&c.rpc_node.orders)
        .try_acquire_many_owned(orders)
        .unwrap();
    assert!(is_rpc_busy(&ask!(4, "api.write")));
    assert!(
        is_rpc_busy(&ask!(5, crate::renew::KIND)),
        "a renewal is an order"
    );
    assert_eq!(
        ask!(6, "api.read"),
        "",
        "a read while the order places are taken"
    );
    c.on_frame(
        &mut peer,
        request(7, crate::failover::KIND),
        "inbound",
        &echo,
    )
    .unwrap();
    assert_eq!(
        answer_to(&mut crx, 7).await,
        "",
        "a vote while the order places are taken"
    );
    drop(held);
    assert_eq!(ask!(8, "api.write"), "");
    assert_eq!(c.rpc_busy()[3], ("orders", 2));
}

// REQ: CLU-004 (ADR-1141) — a handler's bound: the long kinds (an update step installs a build, a
// guarded change probes listeners, a read may build a backup) get a longer one.
#[test]
fn clu_004_a_handler_has_a_bound_and_the_long_kinds_a_longer_one() {
    assert_eq!(handler_limit("api.write"), HANDLER_LIMIT);
    assert_eq!(handler_limit("cluster.remove"), HANDLER_LIMIT);
    // REQ: CLU-003 — the primary answers a forwarded identity change before its caller gives up.
    assert!(handler_limit(wire::IDENTITY_KIND) < IDENTITY_DEADLINE);
    for kind in [
        "update.step",
        "guarded.forward",
        "rollout.call",
        "sim.run",
        "api.read",
    ] {
        assert_eq!(handler_limit(kind), HANDLER_LIMIT_LONG, "{kind}");
    }
    assert!(HANDLER_LIMIT_LONG > HANDLER_LIMIT);
}

// REQ: CLU-004 (ADR-1141) — a handler that hangs is answered with an error and gives its places
// back (the test shortens the bound to 200 ms).
#[tokio::test]
async fn clu_004_a_hung_handler_gives_its_places_back() {
    let (c, _dir, _listed, mut rx, _crx) = stream_from("peer");
    c.set_handler_limit_ms(200);
    c.set_rpc_handler(Arc::new(|_peer, _kind, _body| {
        Box::pin(async {
            std::future::pending::<()>().await;
            Ok(Vec::new())
        })
    }));
    let mut peer = Some("peer".to_owned());
    let echo = EchoSlot::default();
    c.on_frame(&mut peer, request(1, "api.write"), "inbound", &echo)
        .unwrap();
    tokio::task::yield_now().await;
    assert_eq!(c.rpc_node.orders.available_permits(), RPC_NODE_ORDERS - 1);
    let error = answer_to(&mut rx, 1).await;
    assert!(error.contains("took longer"), "{error}");
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(c.rpc_node.orders.available_permits(), RPC_NODE_ORDERS);
}

// REQ: CLU-004 (ADR-1141) — an order answered "busy" was not handled, so `call` sends it again
// (a doubling wait, inside the call's timeout); a read answered busy is not sent again; and
// after the retries the caller gets the busy error.
#[tokio::test]
async fn clu_004_a_busy_order_is_sent_again_and_a_busy_read_is_not() {
    let (c, _dir, _listed, mut rx, _crx) = stream_from("peer");
    let mut peer = Some("peer".to_owned());
    let echo = EchoSlot::default();

    let call = {
        let c = Arc::clone(&c);
        tokio::spawn(async move {
            c.call("peer", "api.write", vec![1], Duration::from_secs(10))
                .await
        })
    };
    let first = next_request(&mut rx).await;
    c.on_frame(&mut peer, response(first, RPC_BUSY, &[]), "inbound", &echo)
        .unwrap();
    let second = next_request(&mut rx).await;
    assert_ne!(first, second, "the order was sent again");
    c.on_frame(&mut peer, response(second, "", b"done"), "inbound", &echo)
        .unwrap();
    assert_eq!(call.await.unwrap(), Ok(b"done".to_vec()));

    // A peer that stays busy: the first send and three more, then the busy error.
    let call = {
        let c = Arc::clone(&c);
        tokio::spawn(async move {
            c.call("peer", "maint.set", Vec::new(), Duration::from_secs(10))
                .await
        })
    };
    for _ in 0..=ORDER_BUSY_RETRIES {
        let id = next_request(&mut rx).await;
        c.on_frame(&mut peer, response(id, RPC_BUSY, &[]), "inbound", &echo)
            .unwrap();
    }
    let e = call.await.unwrap().unwrap_err();
    assert!(is_rpc_busy(&e), "{e}");
    assert!(rx.try_recv().is_err(), "no fifth send");

    // A read is asked once.
    let call = {
        let c = Arc::clone(&c);
        tokio::spawn(async move {
            c.call("peer", "api.read", Vec::new(), Duration::from_secs(10))
                .await
        })
    };
    let id = next_request(&mut rx).await;
    c.on_frame(&mut peer, response(id, RPC_BUSY, &[]), "inbound", &echo)
        .unwrap();
    assert!(is_rpc_busy(&call.await.unwrap().unwrap_err()));
    assert!(rx.try_recv().is_err(), "a read is not sent again");
}

// REQ: CLU-001, CLU-009 (T5.4c, ADR-1143; upstream 3cdda4a9d) — a join accepted after a CA
// rotation's switch is signed by the CA now in use: the certificate verifies against the new CA
// (the first of the bundle) and the answer's bundle is `ca.crt` as it is now. The listener's
// identity was loaded at start, when the old CA still came first.
#[tokio::test(flavor = "multi_thread")]
async fn clu_009_a_join_after_a_ca_switch_is_signed_by_the_ca_now_in_use() {
    let (pdir, rdir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (addr_l, addr) = bound_port().await;
    let url = format!("https://{addr}");
    let id = Identity::init(pdir.path(), "home", vec![url.clone()], "lab").unwrap();
    let token = id.create_token(600, None).unwrap();
    let primary = Cluster::new(id, "0.1.0");
    let (stop_tx, stop) = watch::channel(false);
    tokio::spawn(serve_on(Arc::clone(&primary), addr_l, stop.clone()));
    listening(addr).await;
    crate::rotation::start(&primary.identity, "next").unwrap();
    let said = crate::rotation::step(&primary).unwrap_or_default();
    assert!(said.contains("now signs"), "{said}");
    let now = primary.identity.reload().ca_pem;
    let cas = pki::certs_of(&now);
    assert_eq!(cas.len(), 2, "the new CA and the old one");

    let key = pki::new_node_key().unwrap();
    let req = JoinRequest {
        witness: false,
        ephemeral: false,
        secret: token.secret.clone(),
        csr_pem: key.csr_pem.clone(),
        advertise: vec![],
        site: "lab".into(),
        eligible: false,
        version: "0.1.0".into(),
        assertion_key: String::new(),
    };
    let resp = join(&token, &req).await.unwrap();
    assert_eq!(
        pki::certs_of(&resp.ca_pem),
        cas,
        "the answer's bundle is ca.crt now"
    );
    assert!(
        pki::verify_issued(&resp.cert_pem, &cas[0]).is_ok(),
        "not signed by the new CA"
    );
    assert!(pki::verify_issued(&resp.cert_pem, &resp.ca_pem).is_ok());
    drop(rdir);
    let _ = stop_tx.send(true);
}

// REQ: CLU-005 (#39) — when two peers both claim `primary: true`, `reachable_primary`,
// `primary_urls`, and `main_link_to_primary` select only the highest-epoch primary.
#[test]
fn clu_005_highest_epoch_primary_wins_in_urls_and_main_link() {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::init(dir.path(), "home", vec!["https://self:8443".into()], "lab").unwrap();
    let mut reg = id.registry();
    for (node_id, url) in [
        ("old-p", "https://old-p:8443"),
        ("new-p", "https://new-p:8443"),
    ] {
        reg.push(crate::node::NodeRecord {
            node_id: node_id.into(),
            site: node_id.into(),
            eligible: true,
            advertise: vec![url.into()],
            joined: 0,
            witness: false,
            ephemeral: false,
            assertion_key: String::new(),
        });
    }
    id.save_registry(&reg).unwrap();
    let c = Cluster::new(id, "0.1.0");
    c.set_role(Role::Replica, 2).unwrap();
    let cid = c.identity.meta.cluster_id.clone();
    let hello = |node_id: &str, url: &str, epoch: u64| Frame {
        body: Some(Body::Hello(Hello {
            protocol: PROTOCOL,
            cluster_id: cid.clone(),
            node_id: node_id.to_owned(),
            version: "0.1.0".into(),
            site: node_id.to_owned(),
            eligible: true,
            advertise: vec![url.to_owned()],
            epoch,
            applied_seq: 0,
            primary: true,
            config_source: String::new(),
            instance: String::new(),
            features: Vec::new(),
            api_url: String::new(),
            source_commit: String::new(),
        })),
    };
    let echo = EchoSlot::default();
    let (tx_old, _rx_old) = tokio::sync::mpsc::channel(4);
    let (tx_new, _rx_new) = tokio::sync::mpsc::channel(4);
    c.outbox
        .lock()
        .unwrap()
        .insert("old-p".into(), vec![tx_old]);
    c.outbox
        .lock()
        .unwrap()
        .insert("new-p".into(), vec![tx_new]);

    let mut p_old = Some("old-p".to_owned());
    c.on_frame(
        &mut p_old,
        hello("old-p", "https://old-p:8443", 2),
        "outbound",
        &echo,
    )
    .unwrap();
    let mut p_new = Some("new-p".to_owned());
    c.on_frame(
        &mut p_new,
        hello("new-p", "https://new-p:8443", 3),
        "outbound",
        &echo,
    )
    .unwrap();

    assert_eq!(c.reachable_primary().as_deref(), Some("new-p"));
    assert_eq!(c.primary_urls(), vec!["https://new-p:8443".to_owned()]);
    *c.connected.lock().unwrap() = Some(MainLink {
        url: "https://old-p:8443".into(),
        node: Some("old-p".into()),
    });
    assert!(
        !c.main_link_to_primary(),
        "stale epoch-2 primary must not satisfy main_link_to_primary"
    );
    *c.connected.lock().unwrap() = Some(MainLink {
        url: "https://new-p:8443".into(),
        node: Some("new-p".into()),
    });
    assert!(c.main_link_to_primary());
}

// REQ: CLU-004, CLU-005 (#39) — a peer that finishes TLS but stalls before answering HTTP/2
// stream open causes `stream_once` to time out and cleans up the peer's outbox entry.
#[tokio::test(flavor = "multi_thread")]
async fn clu_005_stream_once_times_out_stalled_handshake_and_cleans_outbox() {
    let (pdir, rdir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (listener, addr) = bound_port().await;
    let url = format!("https://{addr}");
    let p_id = Identity::init(pdir.path(), "home", vec![url.clone()], "p").unwrap();
    let token = p_id
        .create_token_for(
            600,
            Some(vec![url.clone()]),
            crate::node::TokenGrants {
                eligible: true,
                witness: false,
            },
        )
        .unwrap();
    let key = pki::new_node_key().unwrap();
    let resp = p_id
        .accept_join(
            &JoinRequest {
                witness: false,
                ephemeral: false,
                secret: token.secret,
                csr_pem: key.csr_pem,
                advertise: vec!["https://127.0.0.1:1".into()],
                site: "r".into(),
                eligible: true,
                version: "0.1.0".into(),
                assertion_key: String::new(),
            },
            None,
        )
        .unwrap();
    let r_id = Identity::save_joined(
        rdir.path(),
        &key.key_pem,
        &resp,
        "r",
        true,
        vec!["https://127.0.0.1:1".into()],
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(server_config(&p_id).unwrap());
    let server = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let _tls = acceptor.accept(sock).await.unwrap();
        // Hold TLS open without sending HTTP/2 SETTINGS or stream response.
        tokio::time::sleep(CONNECT_TIMEOUT + Duration::from_secs(5)).await;
    });

    let client = Cluster::new(r_id, "0.1.0");
    let cfg = client_config(&client.identity).unwrap();
    let started = std::time::Instant::now();
    let err = stream_once(
        Arc::clone(&client),
        &url,
        cfg,
        false,
        Arc::new(Switch::default()),
    )
    .await
    .unwrap_err();
    let elapsed = started.elapsed();
    assert!(err.contains("timed out"), "unexpected error: {err}");
    assert!(
        elapsed < CONNECT_TIMEOUT + Duration::from_secs(3),
        "stream_once took {elapsed:?}"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(client.reachable_peers(), Vec::<String>::new());
    server.abort();
}

// REQ: API-902, CLU-001 (T27.19; ADR-1163) — KeyShare only carries CA keys (never assertion.key),
// and record_member (Hello) preserves a member's registered assertion_key verbatim.
#[test]
fn clu_001_t27_19_key_share_omits_assertion_key_and_hello_preserves_it() {
    let pdir = tempfile::tempdir().unwrap();
    let p_id = Identity::init(
        pdir.path(),
        "home",
        vec!["https://127.0.0.1:8443".into()],
        "p",
    )
    .unwrap();
    let p_assert_pem = p_id.assertion_key_pem().unwrap();
    let p_ca_pem = p_id.ca_key_pem().unwrap();
    let token = p_id
        .create_token_for(
            600,
            None,
            crate::node::TokenGrants {
                eligible: true,
                witness: false,
            },
        )
        .unwrap();
    let nk = pki::new_node_key().unwrap();
    let ak = pki::new_assertion_key().unwrap();
    let resp = p_id
        .accept_join(
            &JoinRequest {
                secret: token.secret,
                csr_pem: nk.csr_pem,
                advertise: vec!["https://127.0.0.1:8444".into()],
                site: "r".into(),
                eligible: true,
                version: "1.1.0".into(),
                witness: false,
                ephemeral: false,
                assertion_key: ak.public_hex.clone(),
            },
            None,
        )
        .unwrap();

    let primary = Cluster::new(p_id, "1.1.0");
    let frame = primary
        .key_share_for(&resp.node_id)
        .expect("eligible key share");
    match frame.body {
        Some(Body::KeyShare(ks)) => {
            assert_eq!(ks.ca_key_pem, p_ca_pem);
            assert_ne!(ks.ca_key_pem, p_assert_pem);
            assert!(!ks.next_ca_key_pem.contains(&p_assert_pem));
        }
        other => panic!("unexpected frame: {other:?}"),
    }

    // Seed a Hello-derived member entry and invoke record_member: assertion_key must stay intact.
    primary.members.lock().unwrap().insert(
        resp.node_id.clone(),
        Member {
            node_id: resp.node_id.clone(),
            site: "r-renamed".into(),
            advertise: vec!["https://127.0.0.1:8445".into()],
            connected: true,
            ..Member::default()
        },
    );
    primary.record_member(&resp.node_id);
    let rec = primary
        .identity
        .registry()
        .into_iter()
        .find(|n| n.node_id == resp.node_id)
        .unwrap();
    assert_eq!(rec.site, "r-renamed");
    assert_eq!(rec.assertion_key, ak.public_hex);
}
