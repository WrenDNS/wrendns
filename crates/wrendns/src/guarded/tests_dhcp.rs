// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-905, CLU-903, API-902 (T51.3 stage 3; ADR-1132, ADR-956) — tests for the three DHCP
//! guarded rows: switch-on (`dhcp-serve`), lease store restored (`dhcp-store-restored`), and
//! early end of `Wl` (`dhcp-wait-end`).

#![allow(clippy::too_many_lines)]

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use serde_json::{Value, json};
use wrendns_api::auth::{Actor, Role};
use wrendns_api::dhcp_api::{DhcpClusterResponse, DhcpRecordView};
use wrendns_api::guarded::{GuardedApplyRequest, GuardedCaller, GuardedPreviewRequest, Supervisor};
use wrendns_api::model::RouterStatus;
use wrendns_api::problem::Code;
use wrendns_config::guarded::{
    self, DHCP_MEMBER_REMOVE_STATEMENT, DHCP_RECORD_NEW, DHCP_SERVE, DHCP_STORE_RESTORED,
    DHCP_V6_SERVE, DHCP_WAIT_END,
};
use wrendns_config::{Config, DhcpConfig, DhcpPoolConfig, RouterConfig, RouterKind, SafeString};
use wrendns_dhcp::control::Command;
use wrendns_dhcp::rules::guard::{GatewayReadStatus, RouterDhcpRange, UnreadablePolicy};
use wrendns_dhcp::status::{PoolState, PoolStatus, PoolUse, ServerSeen, Status, WaitStatus};
use wrendns_dhcp::types::{BootMs, MIN, WaitCause, WaitKind};
use wrendns_store::state::State;

use super::dhcp::{
    DhcpMemberRemoveStatement, DhcpRecordNew, DhcpServe, DhcpStoreRestored, DhcpWaitEnd,
    build_router_view,
};
use super::engine::{Engine, RowDef};
use super::host::{DhcpRouterView, Host, StubHost};
use crate::credential_tests::harness;
use crate::dhcp::observe::{ClaimRecord, ObservationSnapshot};
use crate::routers::{Network, unifi_networks_checked};
use crate::settings_kinds_tests::{call_as, token};

/// Host wrapper around `StubHost` that also captures audit records for verification.
#[derive(Default)]
struct AuditStubHost {
    inner: StubHost,
    audits: Mutex<Vec<(String, String, Value)>>,
}

impl Host for AuditStubHost {
    fn running_config(&self) -> Arc<Config> {
        self.inner.running_config()
    }
    fn file_config(&self) -> Arc<Config> {
        self.inner.file_config()
    }
    fn reload(&self) -> wrendns_api::BoxFuture<bool> {
        self.inner.reload()
    }
    fn write_entry(
        &self,
        node: &str,
        id: &str,
        entry: Option<super::store::Stored>,
        by: &str,
    ) -> wrendns_api::BoxFuture<Result<(), wrendns_api::problem::Problem>> {
        self.inner.write_entry(node, id, entry, by)
    }
    fn is_primary(&self) -> bool {
        true
    }
    fn clustered(&self) -> bool {
        false
    }
    fn members(&self) -> Vec<super::host::Member> {
        Vec::new()
    }
    fn primary_name(&self) -> Option<String> {
        None
    }
    fn primary_url(&self) -> Option<String> {
        None
    }
    fn sign(&self, _bytes: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn verify(&self, _node: &str, _bytes: &[u8], _sig: &[u8]) -> bool {
        false
    }
    fn forward(
        &self,
        _node: &str,
        _req: super::assertion::Forwarded,
    ) -> wrendns_api::BoxFuture<
        Result<super::assertion::ForwardedAnswer, wrendns_api::problem::Problem>,
    > {
        Box::pin(std::future::ready(Err(
            wrendns_api::problem::Problem::unavailable("stub"),
        )))
    }
    fn audit(
        &self,
        _actor: &Actor,
        action: &str,
        target: &str,
        detail: &Value,
    ) -> Result<(), String> {
        self.audits
            .lock()
            .unwrap()
            .push((action.to_owned(), target.to_owned(), detail.clone()));
        Ok(())
    }
    fn restart(&self) -> wrendns_api::BoxFuture<()> {
        Box::pin(std::future::ready(()))
    }
    fn proof_socket(
        &self,
        addr: std::net::SocketAddr,
    ) -> wrendns_api::BoxFuture<Result<Arc<dyn super::host::ProofSocket>, String>> {
        self.inner.proof_socket(addr)
    }
    fn dhcp_router_view(&self) -> DhcpRouterView {
        self.inner.dhcp_router_view()
    }
    fn dhcp_status(&self) -> Status {
        self.inner.dhcp_status()
    }
    fn dhcp_observations(&self) -> ObservationSnapshot {
        self.inner.dhcp_observations()
    }
    fn dhcp6_guard(&self, cfg: &Config) -> crate::dhcp6_answer::GuardView {
        self.inner.dhcp6_guard(cfg)
    }
    fn dhcp_boot_now(&self) -> BootMs {
        self.inner.dhcp_boot_now()
    }
    fn dhcp_command(&self, cmd: Command) -> Result<(), wrendns_api::problem::Problem> {
        self.inner.dhcp_command(cmd)
    }
    fn dhcp_cluster_info(&self) -> DhcpClusterResponse {
        self.inner.dhcp_cluster_info()
    }
    fn dhcp_remove_by_statement(
        &self,
        node: String,
    ) -> wrendns_api::BoxFuture<Result<(), wrendns_api::problem::Problem>> {
        self.inner.dhcp_remove_by_statement(node)
    }
    fn dhcp_new_record(&self) -> wrendns_api::BoxFuture<Result<(), wrendns_api::problem::Problem>> {
        self.inner.dhcp_new_record()
    }
}

fn dhcp_config() -> Arc<Config> {
    Arc::new(Config {
        dhcp: DhcpConfig {
            enabled: true,
            eligible_nodes: Vec::new(),
            pool: vec![DhcpPoolConfig {
                name: SafeString::new("lan").unwrap(),
                network: SafeString::new("192.0.2.0/24").unwrap(),
                range_start: Ipv4Addr::new(192, 0, 2, 100),
                range_end: Ipv4Addr::new(192, 0, 2, 199),
                router: Some(Ipv4Addr::new(192, 0, 2, 1)),
                dns: Vec::new(),
                domain: None,
                search: Vec::new(),
                ntp: Vec::new(),
                lease_time_secs: 86_400,
                t1_secs: None,
                t2_secs: None,
                mclt_secs: 900,
                previous_lease_time_secs: None,
                previous_mclt_secs: None,
                exclusions: Vec::new(),
                listen_only_min_secs: 600,
                relay_agents: Vec::new(),
                boot: Vec::new(),
                vendor: Vec::new(),
            }],
            reservation: Vec::new(),
            v6: wrendns_config::DhcpV6Config::default(),
        },
        ..Default::default()
    })
}

fn ready_pool_status(listen_since: BootMs) -> PoolStatus {
    PoolStatus {
        pool: "lan".to_owned(),
        state: PoolState::ListenOnly,
        range_start: Ipv4Addr::new(192, 0, 2, 100),
        range_end: Ipv4Addr::new(192, 0, 2, 199),
        usage: PoolUse {
            active: 0,
            total: 100,
        },
        active_node: Some(1),
        wait: None,
        asked_unanswered: 0,
        renewed_in_wait: 0,
        servers_seen: Vec::new(),
        conflicts: 0,
        listen_only_since: Some(listen_since),
        held_back: None,
        unifi_unreadable: false,
    }
}

fn admin_caller() -> GuardedCaller {
    GuardedCaller {
        actor: Actor {
            name: "admin".to_owned(),
            kind: "session",
            remote: Some("192.0.2.10".to_owned()),
            reason: None,
            relay: None,
        },
        username: "admin".to_owned(),
        session: Some("sess-admin".to_owned()),
        signed_in_at: Some(super::now_secs()),
        arrived_on: None,
        remote: Some("192.0.2.10".parse().unwrap()),
        remote_under_pending: None,
        peer: None,
        tls: false,
    }
}

fn dhcp_engine(host: Arc<AuditStubHost>, policy: UnreadablePolicy) -> Arc<Engine> {
    let state = Arc::new(State::in_memory().unwrap());
    let defs = vec![
        RowDef {
            row: *guarded::row(DHCP_SERVE).unwrap(),
            applier: Arc::new(DhcpServe::with_policy(policy)),
        },
        RowDef {
            row: *guarded::row(DHCP_V6_SERVE).unwrap(),
            applier: Arc::new(super::dhcp6::DhcpV6Serve),
        },
        RowDef {
            row: *guarded::row(DHCP_STORE_RESTORED).unwrap(),
            applier: Arc::new(DhcpStoreRestored),
        },
        RowDef {
            row: *guarded::row(DHCP_WAIT_END).unwrap(),
            applier: Arc::new(DhcpWaitEnd),
        },
        RowDef {
            row: *guarded::row(DHCP_MEMBER_REMOVE_STATEMENT).unwrap(),
            applier: Arc::new(DhcpMemberRemoveStatement),
        },
        RowDef {
            row: *guarded::row(DHCP_RECORD_NEW).unwrap(),
            applier: Arc::new(DhcpRecordNew),
        },
    ];
    Engine::new(
        "node-a".to_owned(),
        state,
        host as Arc<dyn Host>,
        defs,
        Supervisor {
            kind: "systemd".to_owned(),
            how: "test".to_owned(),
        },
    )
}

fn preview_req(value: Value) -> GuardedPreviewRequest {
    GuardedPreviewRequest {
        node: None,
        value,
        options: Value::Null,
    }
}

#[tokio::test]
async fn ops_905_switch_on_refused_other_server_seen() {
    let host = Arc::new(AuditStubHost::default());
    *host.inner.cfg.lock().unwrap() = Some(dhcp_config());
    let mut pool = ready_pool_status(BootMs::new(1_000));
    pool.servers_seen.push(ServerSeen {
        addr: Ipv4Addr::new(192, 0, 2, 1),
        last_seen: BootMs::new(5 * MIN),
    });
    *host.inner.dhcp_status.lock().unwrap() = Some(Status { pools: vec![pool] });
    *host.inner.dhcp_boot_now.lock().unwrap() = Some(BootMs::new(15 * MIN));

    let eng = dhcp_engine(Arc::clone(&host), UnreadablePolicy::Refuse);
    let err = eng
        .preview(
            &admin_caller(),
            DHCP_SERVE,
            preview_req(json!({"serve": true})),
        )
        .await
        .unwrap_err();
    assert!(
        err.detail.contains("192.0.2.1"),
        "expected foreign server IP in refusal, got: {}",
        err.detail
    );
}

#[tokio::test]
async fn ops_905_switch_on_refused_unifi_overlap_names_network() {
    let host = Arc::new(AuditStubHost::default());
    *host.inner.cfg.lock().unwrap() = Some(dhcp_config());
    *host.inner.dhcp_status.lock().unwrap() = Some(Status {
        pools: vec![ready_pool_status(BootMs::new(1_000))],
    });
    *host.inner.dhcp_boot_now.lock().unwrap() = Some(BootMs::new(15 * MIN));
    *host.inner.dhcp_routers.lock().unwrap() = Some(DhcpRouterView {
        ranges: vec![RouterDhcpRange {
            router: "udm".to_owned(),
            network_name: "Default".to_owned(),
            start: Ipv4Addr::new(192, 0, 2, 150),
            end: Ipv4Addr::new(192, 0, 2, 250),
        }],
        gateway_status: GatewayReadStatus::ReadOk,
    });

    let eng = dhcp_engine(Arc::clone(&host), UnreadablePolicy::Refuse);
    let err = eng
        .preview(
            &admin_caller(),
            DHCP_SERVE,
            preview_req(json!({"serve": true})),
        )
        .await
        .unwrap_err();
    assert!(
        err.detail.contains("Default") && err.detail.contains("udm"),
        "expected UniFi network name and router in refusal, got: {}",
        err.detail
    );
}

#[tokio::test]
async fn ops_905_switch_on_allowed_unifi_no_overlap() {
    let host = Arc::new(AuditStubHost::default());
    *host.inner.cfg.lock().unwrap() = Some(dhcp_config());
    *host.inner.dhcp_status.lock().unwrap() = Some(Status {
        pools: vec![ready_pool_status(BootMs::new(1_000))],
    });
    *host.inner.dhcp_boot_now.lock().unwrap() = Some(BootMs::new(15 * MIN));
    *host.inner.dhcp_observations.lock().unwrap() = Some(ObservationSnapshot {
        claims: vec![ClaimRecord {
            pool: "lan".to_owned(),
            ip: Ipv4Addr::new(192, 0, 2, 120),
            client: "aa:bb:cc:dd:ee:01".to_owned(),
            kind: "rebinding".to_owned(),
            last_seen: BootMs::new(10 * MIN),
        }],
        ..Default::default()
    });
    *host.inner.dhcp_routers.lock().unwrap() = Some(DhcpRouterView {
        ranges: vec![RouterDhcpRange {
            router: "udm".to_owned(),
            network_name: "Guest".to_owned(),
            start: Ipv4Addr::new(198, 51, 100, 50),
            end: Ipv4Addr::new(198, 51, 100, 200),
        }],
        gateway_status: GatewayReadStatus::ReadOk,
    });

    let eng = dhcp_engine(Arc::clone(&host), UnreadablePolicy::Refuse);
    let caller = admin_caller();
    let prev = eng
        .preview(&caller, DHCP_SERVE, preview_req(json!({"serve": true})))
        .await
        .expect("non-overlapping UniFi network must allow switch-on");
    let joined = prev.warnings.join("\n");
    assert!(
        joined.contains("192.0.2.120"),
        "preview must list seen pool IP: {joined}"
    );
    assert!(
        joined.contains("Static devices"),
        "preview must include static-device warning: {joined}"
    );
    assert!(
        joined.contains("section 1.1"),
        "preview must state single-node section 1.1 row: {joined}"
    );

    let applied = eng
        .apply(
            &caller,
            DHCP_SERVE,
            GuardedApplyRequest {
                preview_id: prev.preview_id,
                confirm: prev.phrase.clone(),
                reason: Some("enable lan dhcp".to_owned()),
                value: json!({"serve": true}),
                options: Value::Null,
                node: None,
                acknowledge: prev.acknowledgements,
            },
        )
        .await
        .expect("apply should succeed");
    assert_eq!(applied.status, "applied");
    let audits = host.audits.lock().unwrap();
    assert!(
        audits
            .iter()
            .any(|(action, _, detail)| action == "dhcp.serving.enable"
                && detail["typedPhrase"] == prev.phrase),
        "expected dhcp.serving.enable audit with typedPhrase: {audits:?}"
    );
}

#[tokio::test]
async fn ops_905_switch_on_refused_under_listen_minimum() {
    let host = Arc::new(AuditStubHost::default());
    *host.inner.cfg.lock().unwrap() = Some(dhcp_config());
    *host.inner.dhcp_status.lock().unwrap() = Some(Status {
        pools: vec![ready_pool_status(BootMs::new(1_000))],
    });
    // Only 5 minutes elapsed (< 10-minute default minimum).
    *host.inner.dhcp_boot_now.lock().unwrap() = Some(BootMs::new(5 * MIN));

    let eng = dhcp_engine(Arc::clone(&host), UnreadablePolicy::Refuse);
    let err = eng
        .preview(
            &admin_caller(),
            DHCP_SERVE,
            preview_req(json!({"serve": true})),
        )
        .await
        .unwrap_err();
    assert!(
        err.detail.contains("listen-only"),
        "expected listen-only minimum refusal, got: {}",
        err.detail
    );
}

#[tokio::test]
async fn ops_905_unreadable_gateway_policy() {
    // Part 1: rest/networkconf failure / unparsable DHCP range counts as unreadable, not empty.
    let (nets, bad) = unifi_networks_checked(
        &json!({
            "data": [{
                "name": "LAN",
                "ip_subnet": "192.0.2.1/24",
                "dhcpd_enabled": true,
                "dhcpd_start": "not-an-ip",
                "dhcpd_stop": "192.0.2.200"
            }]
        }),
        "udm",
    );
    assert_eq!(nets.len(), 1);
    assert!(bad, "unparsable dhcpd_start must mark router unreadable");

    let unifi_cfg = vec![RouterConfig {
        name: SafeString::new("udm").unwrap(),
        kind: RouterKind::Unifi,
        url: SafeString::new("https://192.0.2.1").unwrap(),
        site: None,
        api_key_file: None,
        api_key_ref: None,
        api_secret_file: None,
        api_secret_ref: None,
        username: None,
        password_file: None,
        password_ref: None,
        tls_ca: None,
        tls_ca_pem: None,
        tls_server_name: None,
        tls_insecure_skip_verify: false,
        interval_secs: 60,
        offline_days: 0,
        config_backup: false,
    }];
    let mut statuses = HashMap::new();
    statuses.insert(
        "udm".to_owned(),
        RouterStatus {
            polled_by: "this node".to_owned(),
            state: "ok".to_owned(),
            last_poll: Some(1),
            error: None,
            devices: 3,
            networks: 0,
            interval_secs: 60,
            read_by: None,
        },
    );
    // Even with state == "ok", a rest/networkconf failure marks the gateway Unreadable.
    let rv = build_router_view(
        &unifi_cfg,
        &[Network {
            router: "udm".to_owned(),
            name: "LAN".to_owned(),
            vlan: None,
            subnet: Ipv4Addr::new(192, 0, 2, 0),
            prefix: 24,
            gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
            dhcp_start: None,
            dhcp_stop: None,
            domain: None,
            purpose: Some("corporate".to_owned()),
            dns_servers: Vec::new(),
        }],
        &statuses,
        &["udm".to_owned()],
        None,
    );
    assert_eq!(
        rv.gateway_status,
        GatewayReadStatus::Unreadable {
            routers: vec!["udm".to_owned()]
        }
    );

    // Part 2: Conservative Q1 default (`Refuse`) rejects switch-on and names the router.
    let host = Arc::new(AuditStubHost::default());
    *host.inner.cfg.lock().unwrap() = Some(dhcp_config());
    *host.inner.dhcp_status.lock().unwrap() = Some(Status {
        pools: vec![ready_pool_status(BootMs::new(1_000))],
    });
    *host.inner.dhcp_boot_now.lock().unwrap() = Some(BootMs::new(15 * MIN));
    *host.inner.dhcp_routers.lock().unwrap() = Some(rv);

    let eng_refuse = dhcp_engine(Arc::clone(&host), UnreadablePolicy::Refuse);
    let err = eng_refuse
        .preview(
            &admin_caller(),
            DHCP_SERVE,
            preview_req(json!({"serve": true})),
        )
        .await
        .unwrap_err();
    assert!(
        err.detail.contains("udm"),
        "expected unreadable gateway name in refusal, got: {}",
        err.detail
    );

    // Part 3: Owner Q1 Option B (`WarnAndAudit`, the default) allows preview with a warning and
    // extra acknowledgement naming the unreadable gateway, rejects apply without that
    // acknowledgement, and records it in the `dhcp.serving.enable` audit entry on apply.
    let eng_warn = dhcp_engine(Arc::clone(&host), DhcpServe::default().unreadable_policy);
    let caller = admin_caller();
    let prev = eng_warn
        .preview(&caller, DHCP_SERVE, preview_req(json!({"serve": true})))
        .await
        .expect("WarnAndAudit should allow preview with warning");
    assert!(
        prev.warnings.iter().any(|w| w.contains("udm")),
        "expected warning naming udm: {:?}",
        prev.warnings
    );
    assert!(
        prev.acknowledgements.iter().any(|a| a.contains("udm")),
        "expected extra acknowledgement naming udm: {:?}",
        prev.acknowledgements
    );
    // Applying without the extra acknowledgement must be refused.
    let missing_ack = eng_warn
        .apply(
            &caller,
            DHCP_SERVE,
            GuardedApplyRequest {
                preview_id: prev.preview_id.clone(),
                confirm: prev.phrase.clone(),
                reason: Some("enable with unreadable gateway".to_owned()),
                value: json!({"serve": true}),
                options: Value::Null,
                node: None,
                acknowledge: Vec::new(),
            },
        )
        .await;
    assert!(
        missing_ack.is_err(),
        "apply without unreadable-gateway acknowledgement must be refused"
    );
    // Applying with the extra acknowledgement succeeds and audits the acknowledgement.
    let applied = eng_warn
        .apply(
            &caller,
            DHCP_SERVE,
            GuardedApplyRequest {
                preview_id: prev.preview_id,
                confirm: prev.phrase.clone(),
                reason: Some("enable with unreadable gateway".to_owned()),
                value: json!({"serve": true}),
                options: Value::Null,
                node: None,
                acknowledge: prev.acknowledgements.clone(),
            },
        )
        .await
        .expect("apply with unreadable-gateway acknowledgement should succeed");
    assert_eq!(applied.status, "applied");
    let audits = host.audits.lock().unwrap();
    assert!(
        audits.iter().any(|(action, _, detail)| {
            action == "dhcp.serving.enable"
                && detail["acknowledged"].as_array().is_some_and(|arr| {
                    arr.iter()
                        .any(|v| v.as_str().is_some_and(|s| s.contains("udm")))
                })
        }),
        "expected dhcp.serving.enable audit recording unreadable gateway ack: {audits:?}"
    );
}

#[tokio::test]
async fn api_902_dhcp_rows_refuse_agent_tokens() {
    let h = harness("");
    let _node = super::tests::install(&h);
    let agent = token(
        &h,
        "dhcp-agent",
        Role::Admin,
        Some("config:read,config:write,cluster:admin"),
    );
    for id in [
        DHCP_SERVE,
        DHCP_STORE_RESTORED,
        DHCP_WAIT_END,
        DHCP_MEMBER_REMOVE_STATEMENT,
        DHCP_RECORD_NEW,
    ] {
        for (method, path, body) in [
            (
                "POST",
                format!("/api/v1/guarded/{id}/preview"),
                json!({"value": {"serve": true}}),
            ),
            (
                "POST",
                format!("/api/v1/guarded/{id}"),
                json!({"previewId": "p", "confirm": "x", "value": {"serve": true}}),
            ),
        ] {
            let (status, _, val) = call_as(&h, &agent, method, &path, Some(&body), &[]).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {val}");
            assert_eq!(val["code"], "agent_not_allowed", "{path}: {val}");
        }
    }
}

#[tokio::test]
async fn clu_903_restored_action_starts_wl() {
    let host = Arc::new(AuditStubHost::default());
    *host.inner.cfg.lock().unwrap() = Some(dhcp_config());
    let eng = dhcp_engine(Arc::clone(&host), UnreadablePolicy::Refuse);
    let caller = admin_caller();

    let prev = eng
        .preview(&caller, DHCP_STORE_RESTORED, preview_req(Value::Null))
        .await
        .expect("restored preview should succeed");
    let applied = eng
        .apply(
            &caller,
            DHCP_STORE_RESTORED,
            GuardedApplyRequest {
                preview_id: prev.preview_id,
                confirm: prev.phrase.clone(),
                reason: Some("restored disk image".to_owned()),
                value: Value::Null,
                options: Value::Null,
                node: None,
                acknowledge: prev.acknowledgements,
            },
        )
        .await
        .expect("restored apply should succeed");
    assert_eq!(applied.status, "applied");
    assert_eq!(
        *host.inner.dhcp_commands.lock().unwrap(),
        vec![Command::StoreRestored]
    );
    let audits = host.audits.lock().unwrap();
    assert!(
        audits
            .iter()
            .any(|(action, _, detail)| action == "dhcp.store.restored"
                && detail["typedPhrase"] == prev.phrase),
        "expected dhcp.store.restored audit with typedPhrase: {audits:?}"
    );
}

#[tokio::test]
async fn clu_903_wait_end_audits_typed_text() {
    let host = Arc::new(AuditStubHost::default());
    *host.inner.cfg.lock().unwrap() = Some(dhcp_config());
    let mut pool = ready_pool_status(BootMs::new(1_000));
    pool.wait = Some(WaitStatus {
        kind: WaitKind::Wl,
        cause: WaitCause::StoreRestored,
        ends: BootMs::new(86_400_000),
    });
    pool.renewed_in_wait = 4;
    *host.inner.dhcp_status.lock().unwrap() = Some(Status { pools: vec![pool] });
    *host.inner.dhcp_observations.lock().unwrap() = Some(ObservationSnapshot {
        claims: vec![ClaimRecord {
            pool: "lan".to_owned(),
            ip: Ipv4Addr::new(192, 0, 2, 130),
            client: "aa:bb:cc:dd:ee:02".to_owned(),
            kind: "rebinding".to_owned(),
            last_seen: BootMs::new(20_000),
        }],
        ..Default::default()
    });

    let eng = dhcp_engine(Arc::clone(&host), UnreadablePolicy::Refuse);
    let caller = admin_caller();

    let prev = eng
        .preview(&caller, DHCP_WAIT_END, preview_req(Value::Null))
        .await
        .expect("wait-end preview should succeed");
    assert!(
        prev.effect.contains("192.0.2.130") && prev.effect.contains('4'),
        "preview must list seen addresses and renewed count: {}",
        prev.effect
    );

    let applied = eng
        .apply(
            &caller,
            DHCP_WAIT_END,
            GuardedApplyRequest {
                preview_id: prev.preview_id,
                confirm: prev.phrase.clone(),
                reason: Some("fresh install verified".to_owned()),
                value: Value::Null,
                options: Value::Null,
                node: None,
                acknowledge: prev.acknowledgements,
            },
        )
        .await
        .expect("wait-end apply should succeed");
    assert_eq!(applied.status, "applied");
    assert_eq!(
        *host.inner.dhcp_commands.lock().unwrap(),
        vec![Command::EndWait]
    );
    let audits = host.audits.lock().unwrap();
    assert!(
        audits
            .iter()
            .any(|(action, _, detail)| action == "dhcp.wait.end"
                && detail["typedPhrase"] == prev.phrase),
        "expected dhcp.wait.end audit with typedPhrase: {audits:?}"
    );
}

#[tokio::test]
async fn clu_010_dhcp_serve_refused_when_member_missing_replication_capability() {
    let host = Arc::new(AuditStubHost::default());
    *host.inner.cfg.lock().unwrap() = Some(dhcp_config());
    *host.inner.dhcp_status.lock().unwrap() = Some(Status {
        pools: vec![ready_pool_status(BootMs::new(1_000))],
    });
    *host.inner.dhcp_boot_now.lock().unwrap() = Some(BootMs::new(15 * MIN));
    *host.inner.dhcp_cluster.lock().unwrap() = Some(DhcpClusterResponse {
        enabled: true,
        clustered: true,
        own_node_id: "node-a".to_owned(),
        old_nodes: vec!["node-old".to_owned()],
        serving_refused_reason: Some("upgrade node-old first".to_owned()),
        ..DhcpClusterResponse::default()
    });

    let eng = dhcp_engine(Arc::clone(&host), UnreadablePolicy::Refuse);
    let err = eng
        .preview(
            &admin_caller(),
            DHCP_SERVE,
            preview_req(json!({"serve": true})),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::MembersTooOld);
    assert!(
        err.detail.contains("node-old"),
        "expected old member name in refusal, got: {}",
        err.detail
    );
}

#[tokio::test]
async fn clu_903_dhcp_serve_refused_when_cluster_has_multiple_eligible_nodes() {
    let host = Arc::new(AuditStubHost::default());
    *host.inner.cfg.lock().unwrap() = Some(dhcp_config());
    *host.inner.dhcp_status.lock().unwrap() = Some(Status {
        pools: vec![ready_pool_status(BootMs::new(1_000))],
    });
    *host.inner.dhcp_boot_now.lock().unwrap() = Some(BootMs::new(15 * MIN));
    *host.inner.dhcp_cluster.lock().unwrap() = Some(DhcpClusterResponse {
        enabled: true,
        clustered: true,
        own_node_id: "node-a".to_owned(),
        eligible_count: 2,
        voter_count: 2,
        witness_count: 0,
        serving_refused_reason: Some(
            "DHCP serving on a cluster requires at least three voters (three eligible nodes, or two serving nodes plus a witness); this cluster has 2 eligible node(s) and 0 witness(es) (2 voters total), so a manual pair cannot serve DHCP (ADR-1132 decision 2a)."
                .to_owned(),
        ),
        ..DhcpClusterResponse::default()
    });

    let eng = dhcp_engine(Arc::clone(&host), UnreadablePolicy::Refuse);
    let err = eng
        .preview(
            &admin_caller(),
            DHCP_SERVE,
            preview_req(json!({"serve": true})),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::InvalidConfig);
    assert!(
        err.detail.contains("three voters") && err.detail.contains("manual pair"),
        "expected manual-pair cluster serving refusal, got: {}",
        err.detail
    );

    // Once a witness joins (3 voters), preview succeeds and reports cluster mode + W/Wl.
    *host.inner.dhcp_cluster.lock().unwrap() = Some(DhcpClusterResponse {
        enabled: true,
        clustered: true,
        own_node_id: "node-a".to_owned(),
        eligible_count: 2,
        voter_count: 3,
        witness_count: 1,
        automatic: true,
        serving_refused_reason: None,
        service_impact: Some(wrendns_api::dhcp_api::DhcpServiceImpactView {
            mode_key: "pair_witness".to_owned(),
            mode_label: "Automatic failover (pair with a witness)".to_owned(),
            w_secs: 930,
            wl_secs: 87_300,
            current_summary: "Healthy (pair with a witness).".to_owned(),
            rows: Vec::new(),
            previews: wrendns_api::dhcp_api::DhcpActionPreviews::default(),
        }),
        ..DhcpClusterResponse::default()
    });
    let ok_prev = eng
        .preview(
            &admin_caller(),
            DHCP_SERVE,
            preview_req(json!({"serve": true})),
        )
        .await
        .expect("3-voter pair+witness cluster serving preview must succeed");
    assert!(
        ok_prev.effect.contains("pair with a witness")
            && ok_prev.effect.contains("W 930s")
            && ok_prev.effect.contains("Wl 87300s"),
        "unexpected cluster preview effect: {}",
        ok_prev.effect
    );
}

#[tokio::test]
async fn clu_903_member_remove_statement_previews_applies_and_audits() {
    let host = Arc::new(AuditStubHost::default());
    *host.inner.cfg.lock().unwrap() = Some(dhcp_config());
    *host.inner.dhcp_cluster.lock().unwrap() = Some(DhcpClusterResponse {
        enabled: true,
        clustered: true,
        own_node_id: "node-a".to_owned(),
        record: Some(DhcpRecordView {
            epoch: 2,
            version: 3,
            writer: "node-a".to_owned(),
            active: "node-a".to_owned(),
            set: vec!["node-b".to_owned()],
            nonserving: Vec::new(),
            removed: Vec::new(),
            automatic: false,
            voters: vec!["node-a".to_owned(), "node-b".to_owned()],
            mclt_secs: 900,
            lease_secs: 86_400,
            pending_removal: None,
            confirm_by: Vec::new(),
        }),
        ..DhcpClusterResponse::default()
    });

    let eng = dhcp_engine(Arc::clone(&host), UnreadablePolicy::Refuse);
    let caller = admin_caller();

    // Too-short statement is rejected.
    let bad = eng
        .preview(
            &caller,
            DHCP_MEMBER_REMOVE_STATEMENT,
            preview_req(json!({"node": "node-b", "statement": "off"})),
        )
        .await
        .unwrap_err();
    assert_eq!(bad.code, Code::InvalidConfig);

    // Non-member is rejected.
    let missing = eng
        .preview(
            &caller,
            DHCP_MEMBER_REMOVE_STATEMENT,
            preview_req(json!({
                "node": "node-ghost",
                "statement": "node-ghost is permanently powered off and will not serve again"
            })),
        )
        .await
        .unwrap_err();
    assert_eq!(missing.code, Code::InvalidConfig);

    let val = json!({
        "node": "node-b",
        "statement": "node-b is powered off permanently and will not serve DHCP again"
    });
    let prev = eng
        .preview(
            &caller,
            DHCP_MEMBER_REMOVE_STATEMENT,
            preview_req(val.clone()),
        )
        .await
        .expect("removal-by-statement preview should succeed");
    assert!(prev.effect.contains("node-b") && prev.effect.contains("Wl"));

    let applied = eng
        .apply(
            &caller,
            DHCP_MEMBER_REMOVE_STATEMENT,
            GuardedApplyRequest {
                preview_id: prev.preview_id,
                confirm: prev.phrase.clone(),
                reason: Some("hardware retired".to_owned()),
                value: val,
                options: Value::Null,
                node: None,
                acknowledge: prev.acknowledgements,
            },
        )
        .await
        .expect("removal-by-statement apply should succeed");
    assert_eq!(applied.status, "applied");
    assert_eq!(
        *host.inner.dhcp_removed_by_statement.lock().unwrap(),
        vec!["node-b".to_owned()]
    );
    let audits = host.audits.lock().unwrap();
    assert!(
        audits.iter().any(|(action, _, detail)| {
            action == "dhcp.member.remove_statement" && detail["typedPhrase"] == prev.phrase
        }),
        "expected dhcp.member.remove_statement audit with typedPhrase: {audits:?}"
    );
}

#[tokio::test]
async fn clu_903_record_new_previews_applies_and_audits() {
    let host = Arc::new(AuditStubHost::default());
    *host.inner.cfg.lock().unwrap() = Some(dhcp_config());
    *host.inner.dhcp_cluster.lock().unwrap() = Some(DhcpClusterResponse {
        enabled: true,
        clustered: true,
        own_node_id: "node-a".to_owned(),
        old_nodes: vec!["node-old".to_owned()],
        ..DhcpClusterResponse::default()
    });

    let eng = dhcp_engine(Arc::clone(&host), UnreadablePolicy::Refuse);
    let caller = admin_caller();

    // Old node without replication capability refuses new record (`CLU-010`).
    let err = eng
        .preview(&caller, DHCP_RECORD_NEW, preview_req(Value::Null))
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::MembersTooOld);

    // Clear old_nodes -> preview & apply succeed and audit under `dhcp.record.new`.
    *host.inner.dhcp_cluster.lock().unwrap() = Some(DhcpClusterResponse {
        enabled: true,
        clustered: true,
        own_node_id: "node-a".to_owned(),
        ..DhcpClusterResponse::default()
    });
    let prev = eng
        .preview(&caller, DHCP_RECORD_NEW, preview_req(Value::Null))
        .await
        .expect("new-record preview should succeed");
    assert!(prev.effect.contains("Wl"));

    let applied = eng
        .apply(
            &caller,
            DHCP_RECORD_NEW,
            GuardedApplyRequest {
                preview_id: prev.preview_id,
                confirm: prev.phrase.clone(),
                reason: Some("recover cluster serving record".to_owned()),
                value: Value::Null,
                options: Value::Null,
                node: None,
                acknowledge: prev.acknowledgements,
            },
        )
        .await
        .expect("new-record apply should succeed");
    assert_eq!(applied.status, "applied");
    assert_eq!(
        host.inner
            .dhcp_new_record_calls
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    let audits = host.audits.lock().unwrap();
    assert!(
        audits.iter().any(|(action, _, detail)| {
            action == "dhcp.record.new" && detail["typedPhrase"] == prev.phrase
        }),
        "expected dhcp.record.new audit with typedPhrase: {audits:?}"
    );
}

/// The `[dhcp.v6]` switch-on with `view`, on a node that listens.
async fn preview_v6(
    view: crate::dhcp6_answer::GuardView,
    enabled: bool,
) -> Result<wrendns_api::guarded::GuardedPreview, wrendns_api::problem::Problem> {
    let host = Arc::new(AuditStubHost::default());
    let mut cfg = Config::default();
    cfg.dhcp.v6.enabled = enabled;
    *host.inner.cfg.lock().unwrap() = Some(Arc::new(cfg));
    *host.inner.dhcp6.lock().unwrap() = view;
    dhcp_engine(host, UnreadablePolicy::Refuse)
        .preview(
            &admin_caller(),
            DHCP_V6_SERVE,
            preview_req(json!({"serve": true})),
        )
        .await
}

/// REQ: OPS-908, OPS-905, API-902 (T52.5 AC1) - each reason alone refuses the switch-on, and without
/// one the preview says what devices get.
#[tokio::test]
async fn ops_908_the_v6_switch_on_is_refused_for_each_reason() {
    use crate::dhcp6_answer::GuardView;
    let ready = || GuardView {
        listening_ms: Some(10 * MIN),
        dns: vec![("eth0".to_owned(), vec!["fd00::53".parse().unwrap()])],
        router_flags: vec![("eth0".to_owned(), "not_set")],
        ..GuardView::default()
    };
    let ok = preview_v6(ready(), true).await.unwrap();
    assert!(ok.effect.contains("fd00::53"), "{}", ok.effect);
    assert!(ok.warnings.iter().any(|w| w.contains("will not ask")));
    assert!(preview_v6(ready(), false).await.is_err(), "not enabled");

    for (view, word) in [
        (
            GuardView {
                listening_ms: Some(10 * MIN - 1),
                ..ready()
            },
            "10 minutes",
        ),
        (
            GuardView {
                servers: vec!["00040909".to_owned()],
                servers_count: 1,
                ..ready()
            },
            "00040909",
        ),
        (
            GuardView {
                dns: vec![("eth0".to_owned(), vec![])],
                ..ready()
            },
            "no DNS server to give",
        ),
        (
            GuardView {
                cluster: Some("needs three voters".to_owned()),
                ..ready()
            },
            "three voters",
        ),
    ] {
        let e = preview_v6(view, true).await.unwrap_err();
        assert!(e.detail.contains(word), "{}", e.detail);
    }
}

#[test]
fn ops_908_the_v6_switch_has_its_own_audit_actions() {
    use super::dhcp::domain_audit_action;
    let action = |on: bool| domain_audit_action(DHCP_V6_SERVE, &json!({"serve": on}));
    assert_eq!(action(true), Some("dhcp.v6.serving.enable"));
    assert_eq!(action(false), Some("dhcp.v6.serving.disable"));
}
