// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-902, CLU-001, CLU-010 (T27.19; ADR-1163) — integration tests for per-node guarded
//! assertion keys: CA-holding replica forgery refusal (including a forged mTLS certificate carrying
//! the primary's node ID), failover without stranding a pending window change, N-1 rolling upgrade
//! interop, and `ClusterView` fingerprint exposure.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::watch;
use wrendns_api::BoxFuture;
use wrendns_api::auth::{Actor, Auth};
use wrendns_api::guarded::{GuardedApplyRequest, GuardedCaller, GuardedPreviewRequest, Supervisor};
use wrendns_api::problem::{Code, Problem};
use wrendns_cluster::gate::Feature;
use wrendns_cluster::net::{self, Cluster, Member};
use wrendns_cluster::node::{Identity, JoinRequest, Role, TokenGrants};
use wrendns_cluster::pki;
use wrendns_config::Config;
use wrendns_config::guarded::{Mode, Proof, Row};
use wrendns_store::state::State;

use super::assertion::{
    ASSERTION_SECS, Assertion, Forwarded, ForwardedAnswer, ForwardedOp, RELAY_PURPOSE, RELAY_SECS,
    RelayAssertion, RelayToken, Signed, SignedRelay,
};
use super::engine::{Applier, CheckCx, Checked, Engine, RowDef, Staged, WindowGuard};
use super::host::Host;
use super::prod::{self, ProdHost};
use crate::http::Sources;

struct NodeRig {
    _dir: tempfile::TempDir,
    cluster: Arc<Cluster>,
    src: Arc<Sources>,
    state: Arc<State>,
    host: Arc<ProdHost>,
    engine: Arc<Engine>,
    addr: SocketAddr,
    stop_tx: watch::Sender<bool>,
}

impl Drop for NodeRig {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}

fn admin_caller() -> GuardedCaller {
    GuardedCaller {
        actor: Actor {
            name: "alice".into(),
            kind: "session",
            remote: Some("192.0.2.10".into()),
            reason: None,
            relay: None,
        },
        username: "alice".into(),
        session: Some("sess-alice".into()),
        signed_in_at: Some(super::now_secs()),
        arrived_on: None,
        remote: Some("192.0.2.10".parse().unwrap()),
        remote_under_pending: None,
        peer: None,
        tls: true,
    }
}

struct FakeGuard {
    committed: Arc<AtomicBool>,
    aborted: Arc<AtomicBool>,
}

impl WindowGuard for FakeGuard {
    fn commit(&self) -> BoxFuture<Result<(), Problem>> {
        self.committed.store(true, Ordering::SeqCst);
        Box::pin(std::future::ready(Ok(())))
    }
    fn abort(&self) -> BoxFuture<()> {
        self.aborted.store(true, Ordering::SeqCst);
        Box::pin(std::future::ready(()))
    }
}

struct TestWindowApplier {
    committed: Arc<AtomicBool>,
    aborted: Arc<AtomicBool>,
}

impl Applier for TestWindowApplier {
    fn current(&self, _cfg: &Config) -> Value {
        json!({"v": 0})
    }
    fn check(&self, _cx: &CheckCx<'_>) -> Result<Checked, Problem> {
        Ok(Checked {
            effect: "updates test window setting".into(),
            ..Checked::default()
        })
    }
    fn stage(
        &self,
        _host: Arc<dyn Host>,
        _node: String,
        _value: Value,
        _access: Option<Value>,
        _facts: Option<wrendns_config::HostFacts>,
    ) -> BoxFuture<Result<Staged, Problem>> {
        let guard = Arc::new(FakeGuard {
            committed: Arc::clone(&self.committed),
            aborted: Arc::clone(&self.aborted),
        });
        Box::pin(std::future::ready(Ok(Staged {
            guard,
            proof_addr: Some("127.0.0.1:18053".parse().unwrap()),
            new_address: Some("http://127.0.0.1:18053".into()),
            pending_proxies: None,
            dns_probes: Vec::new(),
        })))
    }
}

fn test_window_rows(committed: Arc<AtomicBool>, aborted: Arc<AtomicBool>) -> Vec<RowDef> {
    let mut rows = super::appliers::rows();
    rows.push(RowDef {
        row: Row {
            id: "test-window",
            label: "Test window",
            paths: &[],
            mode: Mode::Window,
            proof: Some(Proof::NewSocket),
            weakens: |_, _| false,
            test_only: false,
        },
        applier: Arc::new(TestWindowApplier { committed, aborted }),
    });
    rows
}

async fn free_port() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap()
}

fn build_rig(dir: tempfile::TempDir, id: Identity, addr: SocketAddr, rows: Vec<RowDef>) -> NodeRig {
    let cluster = Cluster::new(id, "1.1.0");
    let state = Arc::new(State::open(&dir.path().join("state.db")).unwrap());
    let auth = Arc::new(Auth::new(
        Arc::clone(&state),
        wrendns_api::auth::Settings::default(),
    ));
    let mut src = crate::http::tests::sources_in(dir.path());
    src.cluster = Some(Arc::clone(&cluster));
    let _ = src.auth.set(Arc::clone(&auth));
    let src = Arc::new(src);
    let host = ProdHost::new(Arc::clone(&src), axum::Router::new(), &auth);
    let node_id = cluster.identity.meta.node_id.clone();
    let engine = Engine::new(
        node_id,
        Arc::clone(&state),
        Arc::clone(&host) as Arc<dyn Host>,
        rows,
        Supervisor {
            kind: "none".into(),
            how: "test".into(),
        },
    );
    host.set_engine(&engine);
    let _ = src.guarded.set(Arc::clone(&engine));

    let src_rpc = Arc::clone(&src);
    let cluster_rpc = Arc::clone(&cluster);
    cluster.set_rpc_handler(Arc::new(move |peer, kind, body| {
        let src = Arc::clone(&src_rpc);
        let cluster = Arc::clone(&cluster_rpc);
        Box::pin(async move {
            if kind == prod::KIND_FORWARD {
                prod::handle_forward(src, cluster, peer, body).await
            } else if kind == prod::KIND_ENTRY {
                prod::handle_entry(&src, &cluster, &peer, &body)
            } else {
                Err(format!("unknown kind: {kind}"))
            }
        })
    }));

    let (stop_tx, stop_rx) = watch::channel(false);
    tokio::spawn(net::serve(Arc::clone(&cluster), addr, stop_rx.clone()));
    tokio::spawn(net::dial(Arc::clone(&cluster), stop_rx.clone()));
    tokio::spawn(net::mesh(Arc::clone(&cluster), stop_rx));

    NodeRig {
        _dir: dir,
        cluster,
        src,
        state,
        host,
        engine,
        addr,
        stop_tx,
    }
}

async fn setup_three_nodes(rows_for_target: Vec<RowDef>) -> (NodeRig, NodeRig, NodeRig) {
    let p_dir = tempfile::tempdir().unwrap();
    let r1_dir = tempfile::tempdir().unwrap();
    let r2_dir = tempfile::tempdir().unwrap();
    let (p_addr, r1_addr, r2_addr) = (free_port().await, free_port().await, free_port().await);
    let (p_url, r1_url, r2_url) = (
        format!("https://{p_addr}"),
        format!("https://{r1_addr}"),
        format!("https://{r2_addr}"),
    );

    let p_id = Identity::init(p_dir.path(), "t2719", vec![p_url.clone()], "primary").unwrap();
    let grants = TokenGrants {
        eligible: true,
        witness: false,
    };
    let token = p_id
        .create_token_for(600, Some(vec![p_url]), grants)
        .unwrap();
    let ca_key_pem = p_id.ca_key_pem().unwrap();

    let join_one = |dir: &tempfile::TempDir, site: &str, url: &str| -> Identity {
        let nk = pki::new_node_key().unwrap();
        let ak = pki::new_assertion_key().unwrap();
        let req = JoinRequest {
            secret: token.secret.clone(),
            csr_pem: nk.csr_pem.clone(),
            advertise: vec![url.to_owned()],
            site: site.to_owned(),
            eligible: true,
            version: "1.1.0".into(),
            witness: false,
            ephemeral: false,
            assertion_key: ak.public_hex.clone(),
        };
        let resp = p_id.accept_join(&req, None).unwrap();
        let id = Identity::save_joined_with_assertion_key(
            dir.path(),
            &nk.key_pem,
            Some(&ak.key_pem),
            &resp,
            site,
            true,
            vec![url.to_owned()],
        )
        .unwrap();
        assert!(id.store_ca_key(&ca_key_pem).unwrap());
        id
    };

    let r1_id = join_one(&r1_dir, "replica-1", &r1_url);
    let r2_id = join_one(&r2_dir, "replica-2", &r2_url);
    let reg = p_id.registry();
    r1_id.save_registry(&reg).unwrap();
    r2_id.save_registry(&reg).unwrap();
    p_id.save_failover("auto").unwrap();
    r1_id.save_failover("auto").unwrap();
    r2_id.save_failover("auto").unwrap();

    let p = build_rig(p_dir, p_id, p_addr, super::appliers::rows());
    let r1 = build_rig(r1_dir, r1_id, r1_addr, super::appliers::rows());
    let r2 = build_rig(r2_dir, r2_id, r2_addr, rows_for_target);

    // Wait for both replicas to connect to the primary.
    let p_node = p.cluster.identity.meta.node_id.clone();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        if r1.cluster.reachable_primary().as_deref() == Some(p_node.as_str())
            && r2.cluster.reachable_primary().as_deref() == Some(p_node.as_str())
            && p.cluster.reachable_peers().len() == 2
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        r2.cluster.reachable_primary().as_deref(),
        Some(p_node.as_str()),
        "target replica must connect to primary"
    );
    (p, r1, r2)
}

/// Mints a valid cluster-CA-signed certificate carrying `impersonated_node_id` in its SAN using a
/// compromised eligible replica's copy of `ca.key`.
fn forge_cert_for_node(
    ca_cert_pem: &str,
    ca_key_pem: &str,
    impersonated_node_id: &str,
) -> (String, String) {
    let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut csr_params = CertificateParams::new(vec![pki::CLUSTER_NAME.to_owned()]).unwrap();
    csr_params.subject_alt_names = vec![
        SanType::DnsName(pki::CLUSTER_NAME.try_into().unwrap()),
        SanType::DnsName(
            format!("{impersonated_node_id}.node.telltale.invalid") // rebrand:keep
                .try_into()
                .unwrap(),
        ),
    ];
    let mut dn = DistinguishedName::new();
    dn.push(
        DnType::CommonName,
        format!("{impersonated_node_id}.node.telltale.invalid"), // rebrand:keep
    );
    csr_params.distinguished_name = dn;
    csr_params.is_ca = IsCa::ExplicitNoCa;
    csr_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    csr_params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let now = OffsetDateTime::now_utc();
    csr_params.not_before = now - time::Duration::hours(1);
    csr_params.not_after = now + time::Duration::days(7);
    let ca_kp = KeyPair::from_pem(ca_key_pem).unwrap();
    let issuer = Issuer::from_ca_cert_pem(ca_cert_pem, ca_kp).unwrap();
    let cert = csr_params.signed_by(&key, &issuer).unwrap();
    (key.serialize_pem(), cert.pem())
}

// REQ: API-902, CLU-001 (T27.19; ADR-1163) — a compromised eligible replica holding `ca.key` can
// mint a valid certificate carrying the primary's node ID, yet its guarded assertions (signed with
// `ca.key` or its own `assertion.key`) and relayed confirms are refused by the target over both
// direct engine handling and a live mTLS cluster link.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_902_t27_19_ca_holding_replica_forged_cert_and_assertion_refused() {
    let (primary, rogue, target) = setup_three_nodes(super::appliers::rows()).await;
    let p_id = primary.cluster.identity.meta.node_id.clone();
    let t_id = target.cluster.identity.meta.node_id.clone();

    // Happy path: real primary forwards `node_api` over mTLS and target accepts it.
    let ok = primary
        .engine
        .node_api(&admin_caller(), &t_id)
        .await
        .unwrap();
    assert_eq!(ok.node, t_id);

    // Rogue eligible replica holds ca.key and mints a valid cert carrying the primary's node ID.
    let ca_key_pem = rogue.cluster.identity.ca_key_pem().unwrap();
    let (forged_key_pem, forged_cert_pem) =
        forge_cert_for_node(&rogue.cluster.identity.ca_pem, &ca_key_pem, &p_id);
    assert!(pki::verify_issued(&forged_cert_pem, &target.cluster.identity.ca_pem).is_ok());
    let forged_der =
        rustls::pki_types::CertificateDer::from(pki::der_of(&forged_cert_pem).unwrap());
    assert_eq!(
        net::peer_node_id(&forged_der).as_deref(),
        Some(p_id.as_str())
    );

    let now = super::now_secs();
    let make_assertion = |nonce: &str, signer_pem: &str| {
        let a = Assertion {
            admin: "alice".into(),
            actor: "alice".into(),
            role: "admin".into(),
            signed_in_at: Some(now),
            remote: Some("192.0.2.10".into()),
            issuer: p_id.clone(),
            node: t_id.clone(),
            action: "node_api".into(),
            setting: "api".into(),
            preview_id: String::new(),
            nonce: nonce.into(),
            expires: now + ASSERTION_SECS,
        };
        let sig = wrendns_cluster::sync::sign_bytes(&a.canonical(), signer_pem).unwrap();
        Forwarded {
            op: ForwardedOp::NodeApi,
            assertion: Some(Signed { assertion: a, sig }),
        }
    };

    // 1. Forged assertion signed with ca.key -> refused (BadSignature).
    let ca_forged = make_assertion("forged-ca-1", &ca_key_pem);
    match target
        .engine
        .handle_forwarded(&p_id, ca_forged.clone())
        .await
    {
        ForwardedAnswer::Refused { code, detail, .. } => {
            assert_eq!(code, Code::Forbidden);
            assert!(detail.contains("signature"), "{detail}");
        }
        other => panic!("ca.key forged assertion must be refused, got {other:?}"),
    }

    // 2. Forged assertion signed with the rogue replica's own assertion.key -> refused.
    let rogue_ak = rogue.cluster.identity.assertion_key_pem().unwrap();
    let ak_forged = make_assertion("forged-ak-1", &rogue_ak);
    match target.engine.handle_forwarded(&p_id, ak_forged).await {
        ForwardedAnswer::Refused { code, detail, .. } => {
            assert_eq!(code, Code::Forbidden);
            assert!(detail.contains("signature"), "{detail}");
        }
        other => panic!("rogue assertion.key must be refused, got {other:?}"),
    }

    // 3. Forged relayed confirm signed with ca.key -> refused.
    let relay_a = RelayAssertion {
        purpose: RELAY_PURPOSE.into(),
        setting: wrendns_config::guarded::LISTEN.into(),
        node: t_id.clone(),
        pending_id: "pend-1".into(),
        preview_id: "prev-1".into(),
        value_digest: "deadbeef".into(),
        admin: "alice".into(),
        role: "admin".into(),
        session_digest: "0123456789abcdef".into(),
        signed_in_at: Some(now),
        remote: Some("192.0.2.10".into()),
        issuer: p_id.clone(),
        issued_at: now,
        expires_at: now + RELAY_SECS,
        nonce: "relay-forged-1".into(),
    };
    let relay_sig = wrendns_cluster::sync::sign_bytes(&relay_a.canonical(), &ca_key_pem).unwrap();
    let relay_fwd = Forwarded {
        op: ForwardedOp::ConfirmRelay {
            pending: "pend-1".into(),
            token: RelayToken("tok-1".into()),
            relay: SignedRelay {
                assertion: relay_a,
                sig: relay_sig,
            },
        },
        assertion: None,
    };
    match target.engine.handle_forwarded(&p_id, relay_fwd).await {
        ForwardedAnswer::RelayRefused { detail, .. } => {
            assert!(detail.contains("signature"), "{detail}");
        }
        other => panic!("ca.key forged relay must be refused, got {other:?}"),
    }

    // 4. Live mTLS dial using the forged primary-ID cert + ca.key-signed assertion over KIND_FORWARD.
    let evil_dir = tempfile::tempdir().unwrap();
    let evil_cluster_dir = wrendns_cluster::node::dir_of(evil_dir.path());
    std::fs::create_dir_all(&evil_cluster_dir).unwrap();
    let mut evil_meta = primary.cluster.identity.meta.clone();
    evil_meta.primary_urls = vec![format!("https://{}", target.addr)];
    evil_meta.advertise = Vec::new();
    std::fs::write(
        evil_cluster_dir.join("cluster.json"),
        serde_json::to_vec(&evil_meta).unwrap(),
    )
    .unwrap();
    std::fs::write(evil_cluster_dir.join("node.key"), forged_key_pem).unwrap();
    std::fs::write(evil_cluster_dir.join("node.crt"), forged_cert_pem).unwrap();
    std::fs::write(
        evil_cluster_dir.join("ca.crt"),
        &target.cluster.identity.ca_pem,
    )
    .unwrap();
    let evil_id = Identity::load(evil_dir.path()).unwrap().unwrap();
    let target_only: Vec<_> = primary
        .cluster
        .identity
        .registry()
        .into_iter()
        .filter(|n| n.node_id == t_id)
        .collect();
    evil_id.save_registry(&target_only).unwrap();
    let evil_cluster = Cluster::new(evil_id, "1.1.0");
    let (evil_stop_tx, evil_stop_rx) = watch::channel(false);
    tokio::spawn(net::dial(Arc::clone(&evil_cluster), evil_stop_rx));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if evil_cluster.reachable_peers().contains(&t_id) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        evil_cluster.reachable_peers().contains(&t_id),
        "forged cert authenticates at mTLS layer"
    );
    let body = serde_json::to_vec(&make_assertion("forged-live-1", &ca_key_pem)).unwrap();
    let raw_ans = evil_cluster
        .call(&t_id, prod::KIND_FORWARD, body, Duration::from_secs(5))
        .await
        .unwrap();
    let ans: ForwardedAnswer = serde_json::from_slice(&raw_ans).unwrap();
    match ans {
        ForwardedAnswer::Refused { code, detail, .. } => {
            assert_eq!(code, Code::Forbidden);
            assert!(detail.contains("signature"), "{detail}");
        }
        other => panic!("live forged mTLS KIND_FORWARD must be refused, got {other:?}"),
    }
    let _ = evil_stop_tx.send(true);
}

// REQ: API-902, CLU-001 (T27.19; ADR-1163) — failing over from primary P1 to eligible replica P2
// never strands a pending window change on target T: direct confirm succeeds and persists to P2,
// old P1's forwarded cancel is refused, and P2's forwarded cancel (signed with P2's own registered
// assertion key) succeeds.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_902_t27_19_failover_hands_over_without_stranding_pending_change() {
    let committed = Arc::new(AtomicBool::new(false));
    let aborted = Arc::new(AtomicBool::new(false));
    let (p1, p2, target) = setup_three_nodes(test_window_rows(
        Arc::clone(&committed),
        Arc::clone(&aborted),
    ))
    .await;
    let p1_id = p1.cluster.identity.meta.node_id.clone();
    let p2_id = p2.cluster.identity.meta.node_id.clone();
    let t_id = target.cluster.identity.meta.node_id.clone();
    let caller = admin_caller();

    // Ensure target also dials p2 by recording p2's advertise URL as a peer via promotion path.
    let preview = p1
        .engine
        .preview(
            &caller,
            "test-window",
            GuardedPreviewRequest {
                node: Some(t_id.clone()),
                value: json!({"v": 1}),
                options: Value::Null,
            },
        )
        .await
        .unwrap();
    let applied = p1
        .engine
        .apply(
            &caller,
            "test-window",
            GuardedApplyRequest {
                node: Some(t_id.clone()),
                preview_id: preview.preview_id.clone(),
                confirm: preview.phrase.clone(),
                value: json!({"v": 1}),
                reason: Some("failover test".into()),
                options: Value::Null,
                acknowledge: Vec::new(),
            },
        )
        .await
        .unwrap();
    let pending_id = applied.pending_id.expect("window change is pending");
    let token = applied.confirm_token.expect("confirm token returned");

    // Promote P2 to epoch 2 and demote P1; mesh links P2 <-> target.
    p1.cluster.set_role(Role::Replica, 2).unwrap();
    let _ = p1.stop_tx.send(true);
    p2.cluster.set_role(Role::Primary, 2).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        if target.cluster.reachable_primary().as_deref() == Some(p2_id.as_str())
            && p2.cluster.reachable_peers().contains(&t_id)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        target.host.primary_name().as_deref(),
        Some(p2_id.as_str()),
        "target must recognize promoted P2 as primary"
    );

    // Scenario A: direct confirm on target succeeds and writes through KIND_ENTRY to P2's state.db.
    let mut direct_caller = caller.clone();
    direct_caller.arrived_on = Some("127.0.0.1:18053".parse().unwrap());
    let done = target
        .engine
        .confirm(&direct_caller, &pending_id, Some(token))
        .await
        .unwrap();
    assert_eq!(done.outcome, "confirmed");
    assert!(committed.load(Ordering::SeqCst));
    assert!(
        super::store::for_node(p2.src.auth.get().unwrap().state(), &t_id)
            .iter()
            .any(|e| e.id == "test-window"),
        "confirmed entry must persist on new primary P2"
    );

    // Scenario B: P2 starts a pending change on target, then P1 re-promotes at epoch 3 (simulating
    // failover of a P2-originated pending change): old P2's cancel is refused, new P1's cancel
    // (signed with P1's own registered assertion key) succeeds!
    let preview2 = p2
        .engine
        .preview(
            &caller,
            "test-window",
            GuardedPreviewRequest {
                node: Some(t_id.clone()),
                value: json!({"v": 2}),
                options: Value::Null,
            },
        )
        .await
        .unwrap();
    let applied2 = p2
        .engine
        .apply(
            &caller,
            "test-window",
            GuardedApplyRequest {
                node: Some(t_id.clone()),
                preview_id: preview2.preview_id.clone(),
                confirm: preview2.phrase.clone(),
                value: json!({"v": 2}),
                reason: Some("failover cancel test".into()),
                options: Value::Null,
                acknowledge: Vec::new(),
            },
        )
        .await
        .unwrap();
    let pending_id2 = applied2
        .pending_id
        .expect("second window change is pending");

    // Promote P1 back at epoch 3 and demote P2 (simulating another failover while pending_id2 lives).
    let (p1_restart_tx, p1_restart_rx) = watch::channel(false);
    tokio::spawn(net::serve(
        Arc::clone(&p1.cluster),
        p1.addr,
        p1_restart_rx.clone(),
    ));
    tokio::spawn(net::mesh(Arc::clone(&p1.cluster), p1_restart_rx));
    p2.cluster.set_role(Role::Replica, 3).unwrap();
    p1.cluster.set_role(Role::Primary, 3).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        if target.cluster.reachable_primary().as_deref() == Some(p1_id.as_str())
            && p1.cluster.reachable_peers().contains(&t_id)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        target.host.primary_name().as_deref(),
        Some(p1_id.as_str()),
        "target must recognize promoted P1 (epoch 3) as primary"
    );

    // Old P2's cancel (signed with P2's assertion key) is refused.
    let now = super::now_secs();
    let stale_a = Assertion {
        admin: "alice".into(),
        actor: "alice".into(),
        role: "admin".into(),
        signed_in_at: Some(now),
        remote: Some("192.0.2.10".into()),
        issuer: p2_id.clone(),
        node: t_id.clone(),
        action: "cancel".into(),
        setting: pending_id2.clone(),
        preview_id: String::new(),
        nonce: "stale-p2-cancel".into(),
        expires: now + ASSERTION_SECS,
    };
    let stale_sig = wrendns_cluster::sync::sign_bytes(
        &stale_a.canonical(),
        &p2.cluster.identity.assertion_key_pem().unwrap(),
    )
    .unwrap();
    match target
        .engine
        .handle_forwarded(
            &p2_id,
            Forwarded {
                op: ForwardedOp::Cancel {
                    pending: pending_id2.clone(),
                },
                assertion: Some(Signed {
                    assertion: stale_a,
                    sig: stale_sig,
                }),
            },
        )
        .await
    {
        ForwardedAnswer::Refused { code, .. } => assert_eq!(code, Code::Forbidden),
        other => panic!("old primary cancel must be refused, got {other:?}"),
    }
    assert!(!aborted.load(Ordering::SeqCst));

    // New P1 forwards cancel for P2-initiated pending change using P1's own registered assertion key!
    let cancelled = p1
        .engine
        .forward_cancel(&caller, &t_id, &pending_id2)
        .await
        .unwrap();
    assert_eq!(cancelled.outcome, "rolled_back");
    assert!(aborted.load(Ordering::SeqCst));
    let _ = p1_restart_tx.send(true);
}

// REQ: CLU-010, API-902 (T27.19; ADR-1163) — N-1 rolling upgrade interop: `sign_for` falls back
// to `ca.key` only for targets not announcing `per_node_assertion_keys`, and `verify` falls back to
// `ca.crt` only when the sender has no registered key AND does not announce
// `per_node_assertion_keys`.
#[test]
fn clu_010_t27_19_n_minus_1_rolling_upgrade_interop() {
    let p_dir = tempfile::tempdir().unwrap();
    let p_id = Identity::init(
        p_dir.path(),
        "interop",
        vec!["https://127.0.0.1:8443".into()],
        "p",
    )
    .unwrap();
    let old_key = pki::new_node_key().unwrap();
    let t = p_id.create_token(600, None).unwrap();
    let old_resp = p_id
        .accept_join(
            &JoinRequest {
                secret: t.secret,
                csr_pem: old_key.csr_pem,
                advertise: vec![],
                site: "old".into(),
                eligible: false,
                version: "1.0.0".into(),
                witness: false,
                ephemeral: false,
                assertion_key: String::new(),
            },
            None,
        )
        .unwrap();
    let old_dir = tempfile::tempdir().unwrap();
    let old_id = Identity::save_joined(
        old_dir.path(),
        &old_key.key_pem,
        &old_resp,
        "old",
        false,
        vec![],
    )
    .unwrap();
    old_id.save_registry(&p_id.registry()).unwrap();

    let p_cluster = Cluster::new(p_id.clone(), "1.1.0");
    let old_member = Member {
        node_id: old_resp.node_id.clone(),
        site: "old".into(),
        features: Vec::new(),
        connected: true,
        ..Member::default()
    };
    let payload = b"guarded-payload";
    let sig_for_old =
        prod::sign_for_members(&p_cluster, &[old_member], &old_resp.node_id, payload).unwrap();
    assert!(
        wrendns_cluster::sync::verify_bytes(payload, &sig_for_old, &p_id.ca_pem),
        "N-1 target gets ca.key signature"
    );
    let sig_for_new = prod::sign_for_members(&p_cluster, &[], "unknown-or-new", payload).unwrap();
    assert!(
        wrendns_cluster::sync::verify_ed25519_hex(
            payload,
            &sig_for_new,
            &p_id.assertion_public_key().unwrap()
        ),
        "non-N-1 target gets assertion.key signature"
    );

    // Verification side: pre-T27.19 primary with empty assertion_key and no feature falls back.
    let old_cluster = Cluster::new(old_id.clone(), "1.1.0");
    let mut reg_empty = p_id.registry();
    reg_empty[0].assertion_key.clear();
    old_id.save_registry(&reg_empty).unwrap();
    let ca_sig = wrendns_cluster::sync::sign_bytes(payload, &p_id.ca_key_pem().unwrap()).unwrap();
    assert!(prod::verify_for_members(
        &old_cluster,
        &[],
        &p_id.meta.node_id,
        payload,
        &ca_sig
    ));

    // Once the sender announces PerNodeAssertionKeys, an empty registered key fails closed.
    let t2719_sender = Member {
        node_id: p_id.meta.node_id.clone(),
        site: "p".into(),
        features: vec![Feature::PerNodeAssertionKeys.name().to_owned()],
        connected: true,
        ..Member::default()
    };
    assert!(!prod::verify_for_members(
        &old_cluster,
        &[t2719_sender],
        &p_id.meta.node_id,
        payload,
        &ca_sig
    ));
}

// REQ: API-902, CLU-001 (T27.19; ADR-1163) — `cluster::view` exposes the 64-hex SHA-256
// fingerprint of each member's registered assertion key and omits it when unregistered.
#[test]
fn api_902_t27_19_cluster_view_exposes_assertion_key_fingerprints() {
    let dir = tempfile::tempdir().unwrap();
    let p_id = Identity::init(
        dir.path(),
        "view",
        vec!["https://127.0.0.1:8443".into()],
        "p",
    )
    .unwrap();
    let p_pub = p_id.assertion_public_key().unwrap();
    let expected_fp = pki::assertion_key_fingerprint(&p_pub).unwrap();
    assert_eq!(expected_fp.len(), 64);

    let cluster = Cluster::new(p_id.clone(), "1.1.0");
    let host = crate::host::HostMonitor::default();
    let view = crate::cluster::view(&cluster, &host);
    let me = view.nodes.iter().find(|n| n.this_node).unwrap();
    assert_eq!(
        me.assertion_key_fingerprint.as_deref(),
        Some(expected_fp.as_str())
    );

    // Simulate an N-1 primary with no assertion.key and empty registry entry -> None.
    std::fs::remove_file(p_id.dir.join("assertion.key")).unwrap();
    let mut reg = p_id.registry();
    reg[0].assertion_key.clear();
    p_id.save_registry(&reg).unwrap();
    let view_old = crate::cluster::view(&cluster, &host);
    let me_old = view_old.nodes.iter().find(|n| n.this_node).unwrap();
    assert_eq!(me_old.assertion_key_fingerprint, None);
}
