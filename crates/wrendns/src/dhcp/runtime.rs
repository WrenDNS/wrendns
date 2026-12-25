// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-008, OPS-905, CLU-004 (T51.3 stage 2, ADR-1132) - the DHCP runtime lifecycle.
//!
//! Starts the DHCP OS thread ONLY when `[dhcp] enabled` is true and this node is eligible,
//! reconciles on configuration reload or primary role change (as `cmdb::runtime`), and stops
//! cleanly at shutdown. With DHCP off, no thread starts and no socket opens.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use arc_swap::ArcSwap;
use wrendns_config::{Config, DhcpConfig};
use wrendns_dhcp::control::Command;

use crate::discovery::gate::Me;
use crate::discovery::runtime::Own;

use super::ThreadMsg;
use super::cluster::{
    DhcpClusterSnapshot, eligible_serving_count, impact_to_api, missing_replication_capability,
    serving_refusal_reason, voter_and_witness_counts,
};
use super::observe::ObservationSnapshot;
use super::thread::{self, Feeds, LeaseSnapshot, ThreadArgs, ThreadHandle};

/// REQ: CLU-903 (T51.6) — in a cluster, when `eligible_nodes` is empty, every eligible non-witness
/// non-ephemeral node runs the DHCP thread (listen-only + lease replication; UDP serving stays
/// refused on clusters with >1 eligible node until T51.7).
pub(crate) fn is_eligible_with_cluster(
    cfg: &DhcpConfig,
    me: Me<'_>,
    cluster_eligible: bool,
) -> bool {
    if me.ephemeral || me.witness {
        return false;
    }
    if cfg.eligible_nodes.is_empty() {
        return me.primary || cluster_eligible;
    }
    cfg.eligible_nodes
        .iter()
        .any(|n| n.as_str() == me.node_id || (!me.name.is_empty() && n.as_str() == me.name))
}

struct Running {
    handle: ThreadHandle,
    section: DhcpConfig,
    data_dir: PathBuf,
    privacy_level: u8,
    dhcp_serve: bool,
}

/// Process-wide DHCP runtime controller.
pub(crate) struct Runtime {
    running: Mutex<Option<Running>>,
    observations: Arc<ArcSwap<ObservationSnapshot>>,
    leases: Arc<ArcSwap<LeaseSnapshot>>,
    cluster_snap: Arc<ArcSwap<DhcpClusterSnapshot>>,
    bound_port: Arc<AtomicU16>,
    generation: AtomicU64,
    applied: Mutex<u64>,
    #[cfg(test)]
    commit_thread: Arc<Mutex<Option<String>>>,
}

impl std::fmt::Debug for Runtime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("dhcp::Runtime")
    }
}

impl Default for Runtime {
    fn default() -> Self {
        Self {
            running: Mutex::new(None),
            observations: Arc::new(ArcSwap::from_pointee(ObservationSnapshot::default())),
            leases: Arc::new(ArcSwap::from_pointee(LeaseSnapshot::default())),
            cluster_snap: Arc::new(ArcSwap::from_pointee(DhcpClusterSnapshot::default())),
            bound_port: Arc::new(AtomicU16::new(0)),
            generation: AtomicU64::new(0),
            applied: Mutex::new(0),
            #[cfg(test)]
            commit_thread: Arc::new(Mutex::new(None)),
        }
    }
}

/// The process's single DHCP runtime.
pub(crate) fn global() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(Runtime::default)
}

impl Runtime {
    /// Allocates the next reconcile generation so out-of-order reloads cannot resurrect a stopped thread.
    pub(crate) fn next_generation(&self) -> u64 {
        self.generation
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1)
    }

    /// Reconciles the DHCP thread against `cfg` and this node's role.
    pub(crate) fn reconcile(
        &self,
        generation: u64,
        cfg: &Config,
        data_dir: &Path,
        own: &Own,
        feeds: Feeds,
    ) {
        let mut applied = self.applied.lock().unwrap_or_else(PoisonError::into_inner);
        if generation < *applied {
            return;
        }
        *applied = generation;

        let me = own.me();
        let cluster_eligible = feeds
            .cluster
            .as_ref()
            .is_some_and(|c| c.identity.meta.eligible && !c.identity.meta.witness);
        let want = cfg.dhcp.enabled && is_eligible_with_cluster(&cfg.dhcp, me, cluster_eligible);
        let level = cfg.telemetry.qlog.privacy_level;
        let mut slot = self.running.lock().unwrap_or_else(PoisonError::into_inner);

        if !want {
            stop_inner(slot.take());
            return;
        }

        let unchanged = slot.as_ref().is_some_and(|r| {
            r.section == cfg.dhcp && r.data_dir == data_dir && r.privacy_level == level
        });
        if unchanged {
            if let Some(r) = slot.as_mut()
                && r.dhcp_serve != cfg.node.dhcp_serve
            {
                r.dhcp_serve = cfg.node.dhcp_serve;
                for p in &cfg.dhcp.pool {
                    let _ = r
                        .handle
                        .tx
                        .try_send(ThreadMsg::Command(Command::SetServing {
                            pool: p.name.as_str().to_owned(),
                            on: cfg.node.dhcp_serve,
                        }));
                }
            }
            return;
        }

        // Config or privacy level changed: stop the previous thread cleanly before spawning.
        stop_inner(slot.take());

        let node_name = if !me.name.is_empty() {
            me.name.to_owned()
        } else if !me.node_id.is_empty() {
            me.node_id.to_owned()
        } else {
            "this-node".to_owned()
        };

        super::probe::set_active_probe_mac(&node_name);
        self.bound_port.store(0, Ordering::Release);
        let args = ThreadArgs {
            cfg: cfg.dhcp.clone(),
            initial_serve: cfg.node.dhcp_serve,
            data_dir: data_dir.to_owned(),
            privacy_level: level,
            node_name,
            feeds,
            observations: Arc::clone(&self.observations),
            leases: Arc::clone(&self.leases),
            cluster_snap: Arc::clone(&self.cluster_snap),
            bound_port: Arc::clone(&self.bound_port),
            #[cfg(test)]
            commit_thread: Arc::clone(&self.commit_thread),
        };
        match thread::spawn(args) {
            Ok(handle) => {
                *slot = Some(Running {
                    handle,
                    section: cfg.dhcp.clone(),
                    data_dir: data_dir.to_owned(),
                    privacy_level: level,
                    dhcp_serve: cfg.node.dhcp_serve,
                });
            }
            Err(e) => {
                tracing::error!(error = %e, "DHCP thread spawn failed; DNS is unaffected");
            }
        }
    }

    /// Stops the DHCP thread if running and waits for it to exit cleanly.
    pub(crate) fn stop(&self) {
        let mut slot = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        stop_inner(slot.take());
    }

    /// Whether the DHCP thread is currently running.
    #[allow(dead_code)] // used by tests and diagnostics
    pub(crate) fn is_running(&self) -> bool {
        self.running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Latest observation snapshot for the read API (S2-G).
    #[allow(dead_code)] // read by stage 2 API routes (S2-G)
    pub(crate) fn observations(&self) -> Arc<ObservationSnapshot> {
        self.observations.load_full()
    }

    /// Latest lease snapshot (rows + host names + node label) for the read API (S2-G).
    #[allow(dead_code)] // read by stage 2 API routes (S2-G)
    pub(crate) fn leases(&self) -> Arc<LeaseSnapshot> {
        self.leases.load_full()
    }

    /// Sends a control command to the DHCP thread (used in stage 3).
    #[allow(dead_code)]
    pub(crate) fn send_command(&self, cmd: Command) -> bool {
        let slot = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        slot.as_ref()
            .is_some_and(|r| r.handle.tx.blocking_send(ThreadMsg::Command(cmd)).is_ok())
    }

    /// Non-blocking command send safe to call from async Tokio handlers (guarded actions).
    pub(crate) fn try_send_command(&self, cmd: Command) -> bool {
        let slot = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        slot.as_ref()
            .is_some_and(|r| r.handle.tx.try_send(ThreadMsg::Command(cmd)).is_ok())
    }

    /// Clones the thread message sender when the DHCP thread is running (used by
    /// `ApiBackend::dhcp_check_now` to deliver `ThreadMsg::CheckNow`).
    pub(crate) fn sender(&self) -> Option<tokio::sync::mpsc::Sender<ThreadMsg>> {
        let slot = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        slot.as_ref().map(|r| r.handle.tx.clone())
    }

    /// REQ: CLU-903 (T51.6 AC3; ADR-155 amendment) — asks the DHCP thread to remove `node_id` from
    /// the DHCP serving set and waits up to `timeout` for the removed node's acknowledgement.
    /// Returns `Ok(())` when DHCP is not running or `node_id` is not in the serving set.
    pub(crate) async fn request_member_removal(
        &self,
        node_id: String,
        timeout: std::time::Duration,
    ) -> Result<(), String> {
        let Some(tx) = self.sender() else {
            return Ok(());
        };
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        tx.send(ThreadMsg::RequestMemberRemoval {
            node_id: node_id.clone(),
            reply: reply_tx,
        })
        .await
        .map_err(|_| "DHCP thread is not accepting removal requests".to_owned())?;
        let wait_rx = tokio::time::timeout(timeout, reply_rx)
            .await
            .map_err(|_| "DHCP thread did not answer removal request in time".to_owned())?
            .map_err(|_| "DHCP thread closed before answering removal request".to_owned())??;
        let Some(ack_rx) = wait_rx else {
            return Ok(());
        };
        tokio::time::timeout(timeout, ack_rx)
            .await
            .map_err(|_| {
                format!(
                    "node `{node_id}` is in the DHCP serving set and did not acknowledge its removal within {}s; if it is permanently off, use Remove by statement (DHCP) first",
                    timeout.as_secs()
                )
            })?
            .map_err(|_| "DHCP removal acknowledgement channel closed".to_owned())?
    }

    /// REQ: CLU-903 (T51.6 AC3; ADR-1132 point 14) — executes an admin removal by statement on
    /// the DHCP thread.
    pub(crate) async fn remove_by_statement(&self, node_id: String) -> Result<(), String> {
        let tx = self
            .sender()
            .ok_or_else(|| "DHCP is not running on this node".to_owned())?;
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        tx.send(ThreadMsg::RemoveByStatement {
            node_id,
            reply: reply_tx,
        })
        .await
        .map_err(|_| "DHCP thread is not accepting commands".to_owned())?;
        reply_rx
            .await
            .map_err(|_| "DHCP thread closed before completing removal by statement".to_owned())?
    }

    /// REQ: CLU-903 (T51.6; rule 2) — executes the guarded switch-on of a new serving record.
    pub(crate) async fn switch_on_new_record(&self) -> Result<(), String> {
        let tx = self
            .sender()
            .ok_or_else(|| "DHCP is not running on this node".to_owned())?;
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        tx.send(ThreadMsg::NewRecord { reply: reply_tx })
            .await
            .map_err(|_| "DHCP thread is not accepting commands".to_owned())?;
        reply_rx
            .await
            .map_err(|_| "DHCP thread closed before switching on a new record".to_owned())?
    }

    /// Latest cluster DHCP snapshot published by the DHCP thread.
    pub(crate) fn cluster_snapshot(&self) -> Arc<DhcpClusterSnapshot> {
        self.cluster_snap.load_full()
    }

    /// REQ: CLU-903, API-901 (T51.6) — builds the `GET /api/v1/dhcp/cluster` response.
    pub(crate) fn cluster_response(
        &self,
        cfg: &Config,
        cluster: Option<&wrendns_cluster::net::Cluster>,
    ) -> wrendns_api::dhcp_api::DhcpClusterResponse {
        use wrendns_api::dhcp_api::{DhcpClusterResponse, DhcpElectAskRttView};

        let snap = self.cluster_snap.load_full();
        if snap.response.clustered && cfg.dhcp.enabled {
            return snap.response.clone();
        }
        let Some(c) = cluster else {
            return DhcpClusterResponse {
                enabled: cfg.dhcp.enabled,
                clustered: false,
                ..DhcpClusterResponse::default()
            };
        };
        let old_nodes = missing_replication_capability(c);
        let elig_count = eligible_serving_count(c);
        let (voter_count, witness_count) = voter_and_witness_counts(c);
        let automatic = c.identity.reload().meta.failover == "auto";
        let serving_refused_reason = serving_refusal_reason(c);
        let lease_ms = cfg
            .dhcp
            .pool
            .iter()
            .map(|p| i64::from(p.lease_time_secs).saturating_mul(1000))
            .max()
            .unwrap_or(i64::from(wrendns_config::dhcp::LEASE_DEFAULT_SECS) * 1000);
        let mclt_ms = cfg
            .dhcp
            .pool
            .iter()
            .map(|p| i64::from(p.mclt_secs).saturating_mul(1000))
            .max()
            .unwrap_or(i64::from(wrendns_config::dhcp::MCLT_DEFAULT_SECS) * 1000);
        let impact = wrendns_dhcp::rules::impact::evaluate_service_impact(
            &wrendns_dhcp::rules::impact::ClusterTopology {
                clustered: true,
                eligible_count: elig_count,
                voter_count,
                witness_count,
                automatic,
                active_has_contact: c.is_primary(),
                active_has_right: false,
                active_checked: true,
                in_wl: false,
                in_w: false,
                replicas_down: 0,
                primary_up: c.is_primary(),
                mclt_ms,
                lease_ms,
            },
        );
        let rtt = c.elect_ask_rtt();
        DhcpClusterResponse {
            enabled: cfg.dhcp.enabled,
            clustered: true,
            own_node_id: c.identity.meta.node_id.clone(),
            eligible_count: u32::try_from(elig_count).unwrap_or(u32::MAX),
            voter_count: u32::try_from(voter_count).unwrap_or(u32::MAX),
            witness_count: u32::try_from(witness_count).unwrap_or(u32::MAX),
            automatic,
            no_right: false,
            serving_refused_reason,
            old_nodes,
            record: None,
            nodes: Vec::new(),
            elect_ask_rtt: Some(DhcpElectAskRttView {
                count: rtt.count,
                errors: rtt.errors,
                last_ms: rtt.last_ms,
                max_ms: rtt.max_ms,
                avg_ms: rtt.sum_ms.checked_div(rtt.count),
                lease_lapses: c.lease_lapses(),
            }),
            service_impact: Some(impact_to_api(&impact)),
        }
    }

    /// Name of the OS thread that performed the last DHCP store commit (tests only).
    #[cfg(test)]
    pub(crate) fn last_commit_thread(&self) -> Option<String> {
        self.commit_thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Bound UDP port of the running DHCP thread (0 if not bound yet; used in tests).
    #[cfg(test)]
    pub(crate) fn bound_port(&self) -> u16 {
        self.bound_port.load(Ordering::Acquire)
    }

    /// Builds the `GET /api/v1/dhcp/status` view from the handle's published status snapshot and
    /// observations (reads through `dhcp_handle()`, no new setter).
    #[allow(clippy::too_many_lines)]
    pub(crate) fn status_response(
        &self,
        cfg: &Config,
        node_label: &str,
    ) -> wrendns_api::dhcp_api::DhcpStatusResponse {
        use wrendns_api::dhcp_api::{
            DhcpPoolStatusInfo, DhcpServerSeenInfo, DhcpStatusResponse, DhcpWaitInfo,
        };
        use wrendns_dhcp::status::{HeldBack, PoolState};
        use wrendns_dhcp::types::WaitKind;

        let now = super::boot_now();
        let unix_now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let status = crate::api_backend::dhcp_handle().status();
        let obs = self.observations();
        let level = cfg.telemetry.qlog.privacy_level;

        let pools: Vec<DhcpPoolStatusInfo> = status
            .pools
            .iter()
            .map(|p| {
                let state = match p.state {
                    PoolState::Off => "off",
                    PoolState::ListenOnly => "listen_only",
                    PoolState::Serving => "serving",
                }
                .to_owned();
                let held_back = p.held_back.map(|h| {
                    match h {
                        HeldBack::ListenOnlyAtStart => "listen_only_at_start",
                        HeldBack::MinimumListenOnly { .. } => "minimum_listen_only",
                        HeldBack::OtherServerSeen => "other_server_seen",
                        HeldBack::UnifiOverlap => "unifi_overlap",
                        HeldBack::Waiting => "waiting",
                        HeldBack::StoreNotCheckedOrCurrent => "store_not_checked",
                        HeldBack::NotActive => "not_active",
                        HeldBack::Unreadable => "unreadable",
                    }
                    .to_owned()
                });
                let wait = p.wait.map(|w| {
                    let rem_ms = w.ends.since(now).max(0);
                    let ends_in_secs = u64::try_from(rem_ms / 1000).unwrap_or(0);
                    DhcpWaitInfo {
                        kind: match w.kind {
                            WaitKind::W => "W".to_owned(),
                            WaitKind::Wl => "Wl".to_owned(),
                        },
                        cause: w.cause.label(),
                        ends_in_secs,
                        ends_unix_seconds: unix_now.saturating_add(ends_in_secs),
                    }
                });
                let listen_only_secs = p
                    .listen_only_since
                    .map(|since| u64::try_from(now.since(since).max(0) / 1000).unwrap_or(0));
                let servers_seen = p
                    .servers_seen
                    .iter()
                    .map(|s| {
                        let count = obs
                            .servers_seen
                            .iter()
                            .find(|r| r.server == s.addr && (r.pool == p.pool || r.pool == "*"))
                            .map_or(1, |r| r.count);
                        DhcpServerSeenInfo {
                            pool: p.pool.clone(),
                            addr: s.addr.to_string(),
                            last_seen_secs_ago: u64::try_from(now.since(s.last_seen).max(0) / 1000)
                                .unwrap_or(0),
                            count,
                        }
                    })
                    .collect();
                DhcpPoolStatusInfo {
                    pool: p.pool.clone(),
                    state,
                    range_start: p.range_start.to_string(),
                    range_end: p.range_end.to_string(),
                    active: p.usage.active,
                    total: p.usage.total,
                    active_node: p.active_node.map(|_| node_label.to_owned()),
                    wait,
                    asked_unanswered: p.asked_unanswered,
                    renewed_in_wait: p.renewed_in_wait,
                    servers_seen,
                    conflicts: p.conflicts,
                    listen_only_secs,
                    held_back,
                    unifi_unreadable: p.unifi_unreadable,
                }
            })
            .collect();

        let cluster_snap = self.cluster_snap.load_full();
        let (serving_refused_reason, service_impact) = if cluster_snap.response.clustered {
            (
                cluster_snap.response.serving_refused_reason.clone(),
                cluster_snap.response.service_impact.clone(),
            )
        } else if cfg.dhcp.enabled {
            let lease_ms = cfg
                .dhcp
                .pool
                .iter()
                .map(|p| i64::from(p.lease_time_secs).saturating_mul(1000))
                .max()
                .unwrap_or(i64::from(wrendns_config::dhcp::LEASE_DEFAULT_SECS) * 1000);
            let mclt_ms = cfg
                .dhcp
                .pool
                .iter()
                .map(|p| i64::from(p.mclt_secs).saturating_mul(1000))
                .max()
                .unwrap_or(i64::from(wrendns_config::dhcp::MCLT_DEFAULT_SECS) * 1000);
            let in_wl = pools
                .iter()
                .any(|p| p.wait.as_ref().is_some_and(|w| w.kind == "Wl"));
            let impact = wrendns_dhcp::rules::impact::evaluate_service_impact(
                &wrendns_dhcp::rules::impact::ClusterTopology {
                    clustered: false,
                    eligible_count: 1,
                    voter_count: 1,
                    witness_count: 0,
                    automatic: false,
                    active_has_contact: true,
                    active_has_right: !in_wl,
                    active_checked: !in_wl,
                    in_wl,
                    in_w: false,
                    replicas_down: 0,
                    primary_up: true,
                    mclt_ms,
                    lease_ms,
                },
            );
            (None, Some(impact_to_api(&impact)))
        } else {
            (None, None)
        };

        DhcpStatusResponse {
            enabled: cfg.dhcp.enabled,
            privacy_level: level,
            bind_error: obs.bind_error.clone(),
            serving_refused_reason,
            service_impact,
            pools,
            v6: crate::dhcp6::global().status(&cfg.dhcp.v6, level),
        }
    }

    /// Builds the unshaped `GET /api/v1/dhcp/observations` view (the API handler shapes it by
    /// privacy level and role).
    pub(crate) fn observations_response(
        &self,
        privacy_level: u8,
    ) -> wrendns_api::dhcp_api::DhcpObservationsResponse {
        use wrendns_api::dhcp_api::{
            DhcpClaimInfo, DhcpConflictInfo, DhcpObservationsResponse, DhcpRouterOverlapInfo,
            DhcpServerSeenInfo, DhcpWouldHaveDoneInfo,
        };

        let now = super::boot_now();
        let secs_ago =
            |t: wrendns_dhcp::types::BootMs| u64::try_from(now.since(t).max(0) / 1000).unwrap_or(0);
        let obs = self.observations();
        let servers_seen: Vec<_> = obs
            .servers_seen
            .iter()
            .map(|s| DhcpServerSeenInfo {
                pool: s.pool.clone(),
                addr: s.server.to_string(),
                last_seen_secs_ago: secs_ago(s.last_seen),
                count: s.count,
            })
            .collect();
        let conflicts: Vec<_> = obs
            .conflicts
            .iter()
            .map(|c| DhcpConflictInfo {
                pool: c.pool.clone(),
                ip: c.ip.to_string(),
                source: c.source.clone(),
                mac: c.mac.clone(),
                last_seen_secs_ago: secs_ago(c.last_seen),
            })
            .collect();
        let claims: Vec<_> = obs
            .claims
            .iter()
            .map(|cl| DhcpClaimInfo {
                pool: cl.pool.clone(),
                ip: cl.ip.to_string(),
                client: cl.client.clone(),
                kind: cl.kind.clone(),
                last_seen_secs_ago: secs_ago(cl.last_seen),
            })
            .collect();
        let would_have_done: Vec<_> = obs
            .would_have_done
            .iter()
            .map(|w| DhcpWouldHaveDoneInfo {
                pool: w.pool.clone(),
                client: w.client.clone(),
                ip: w.ip.map(|a| a.to_string()),
                action: w.action.clone(),
                reason: w.reason.clone(),
                secs_ago: secs_ago(w.at),
            })
            .collect();
        let router_overlaps: Vec<_> = obs
            .router_overlaps
            .iter()
            .map(|o| DhcpRouterOverlapInfo {
                pool: o.pool.clone(),
                router: o.router.clone(),
                network: o.network.clone(),
                range_start: o.range_start.to_string(),
                range_end: o.range_end.to_string(),
            })
            .collect();
        DhcpObservationsResponse {
            privacy_level,
            rows_hidden: false,
            servers_count: servers_seen.len(),
            conflicts_count: conflicts.len(),
            claims_count: claims.len(),
            servers_seen,
            conflicts,
            claims,
            would_have_done,
            router_overlaps,
            bind_error: obs.bind_error.clone(),
            unifi_unreadable: obs.unifi_unreadable,
        }
    }

    /// Builds own DHCP lease rows (`source = "dhcp"`) from the store reader handle and lease
    /// snapshot, with `reserved`, `node`, and `state`. Callers enrich active rows with `client_name`
    /// and `dns_name` before privacy shaping (`dhcp_api::shape_leases`).
    pub(crate) fn own_lease_rows(&self, cfg: &Config) -> Vec<wrendns_api::model::DhcpLease> {
        use wrendns_dhcp::types::LeaseState;

        let Some(reader) = crate::api_backend::dhcp_handle().store() else {
            return Vec::new();
        };
        let rows = reader.leases();
        if rows.is_empty() {
            return Vec::new();
        }
        let snap = self.leases();
        let now = super::boot_now();
        let unix_now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let level = cfg.telemetry.qlog.privacy_level;

        let reserved_macs: std::collections::HashSet<String> = cfg
            .dhcp
            .reservation
            .iter()
            .map(wrendns_config::DhcpReservation::name)
            .collect();
        let res_host_by_mac: std::collections::HashMap<String, &str> = cfg
            .dhcp
            .reservation
            .iter()
            .filter_map(|r| Some((r.name(), r.hostname.as_ref()?.as_str())))
            .collect();

        rows.into_iter()
            .filter(|r| r.state != LeaseState::Free && r.state != LeaseState::Offered)
            .map(|r| {
                let mac = r
                    .client
                    .as_ref()
                    .map(super::client_key_text)
                    .unwrap_or_default();
                let reserved = !mac.is_empty() && reserved_macs.contains(&mac);
                let active = r.is_active(now);
                let rem_secs = u64::try_from(r.e.since(now).max(0) / 1000).unwrap_or(0);
                let expires_unix_seconds = if active {
                    unix_now.saturating_add(rem_secs)
                } else {
                    0
                };
                let state = match r.state {
                    LeaseState::Active => {
                        if active {
                            "active"
                        } else {
                            "expired"
                        }
                    }
                    LeaseState::Expired => "expired",
                    LeaseState::Released => "released",
                    LeaseState::Reset => "reset",
                    LeaseState::Abandoned => "abandoned",
                    LeaseState::Free => "free",
                    LeaseState::Offered => "offered",
                }
                .to_owned();
                let hostname = if level >= 2 {
                    None
                } else {
                    (!mac.is_empty())
                        .then(|| res_host_by_mac.get(&mac).copied())
                        .flatten()
                        .map(str::to_owned)
                        .or_else(|| snap.names.get(&r.addr).cloned())
                };
                wrendns_api::model::DhcpLease {
                    mac,
                    ip: r.addr.to_string(),
                    hostname,
                    client_name: None,
                    expires_unix_seconds,
                    source: "dhcp".to_owned(),
                    router: None,
                    dns_name: None,
                    offline: false,
                    ipv6: Vec::new(),
                    reserved,
                    node: Some(snap.node_name.clone()),
                    state: Some(state),
                    stale_router_name: None,
                }
            })
            .collect()
    }
}

fn stop_inner(running: Option<Running>) {
    if let Some(r) = running {
        let _ = r.handle.tx.try_send(ThreadMsg::Command(Command::Stop));
        drop(r.handle.tx);
        let _ = r.handle.join.join();
    }
}
