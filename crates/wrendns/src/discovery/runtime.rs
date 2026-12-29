//! REQ: DSC-001, DSC-002, DSC-014 (T25.2, T25.3, ADR-907, ADR-908, ADR-925) — the network inventory
//! on this node: whether it runs here, its `wrendns-inventory` thread, and the discovery workers
//! that thread supervises. Started and stopped by [`Runtime::reconcile`] at start-up and on every
//! reload, so `[discovery] enabled` and `node` take effect without a restart. Off by default: when
//! the node isn't designated, or the section is off, no thread and no worker exists.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use arc_swap::ArcSwap;
use wrendns_api::model::{DiscoveryRead, DiscoveryStatus, DiscoveryWorker};
use wrendns_config::{Config, DiscoveryConfig};

use super::gate::{self, Me};
use super::poller::{self, AgentsBoard, PollerCtx};
use super::snmp_job::OP_PROBE;
use super::supervisor::{Board, Requests, Spec};
use super::thread::{self, Providers, SnmpSetup};
use crate::devices::Leases;

/// Who this node is, owned, so the gate can borrow it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Own {
    pub(crate) node_id: String,
    pub(crate) name: String,
    pub(crate) primary: bool,
    pub(crate) ephemeral: bool,
    pub(crate) witness: bool,
}

/// This node, as the gate sees it: a cluster member's identity and role, or the standalone node
/// (which is its own primary).
pub(crate) fn own_of(cluster: Option<&wrendns_cluster::net::Cluster>, cfg: &Config) -> Own {
    let name = crate::http::node_name(cfg);
    match cluster {
        Some(c) => Own {
            node_id: c.identity.meta.node_id.clone(),
            name,
            primary: c.is_primary(),
            ephemeral: c.is_ephemeral(),
            witness: c.identity.meta.witness,
        },
        None => Own {
            node_id: name.clone(),
            name,
            primary: true,
            ephemeral: false,
            witness: false,
        },
    }
}

impl Own {
    pub(crate) fn me(&self) -> Me<'_> {
        Me {
            node_id: &self.node_id,
            name: &self.name,
            primary: self.primary,
            ephemeral: self.ephemeral,
            witness: self.witness,
        }
    }
}

/// What the last reconcile decided: whether discovery is on, whether this node is the designated
/// one, the clear `[discovery] node`, and the privacy level it is shown at.
#[derive(Debug, Clone, Default)]
struct Header {
    enabled: bool,
    designated: bool,
    node: Option<String>,
    level: u8,
}

impl Header {
    /// REQ: DSC-001, DSC-918 (owner decision 2026-12-02, "Hash both"; ADR-1118 note (m) item
    /// (59)) - the node `[discovery] node` names, as the status, the 503 hint and an SNMP test's
    /// result show it: clear at level 0; at level 1 and above by the CMDB's
    /// [`crate::cmdb::privacy::node_label`], the same label as `GET /api/v1/cmdb/status` and the
    /// node's own records (a cluster member's ID stays clear). Nothing inside the node decides by
    /// it: the gate compares the clear name, and the one reader of the status's `node`, the SNMP
    /// test's forwarding rule ([`crate::federated::snmp_test_here`]), asks only whether a node is
    /// named, which the label keeps.
    fn shown_node(&self) -> Option<String> {
        self.node
            .as_deref()
            .map(|n| crate::cmdb::privacy::node_label(n, self.level))
    }

    /// Whether [`Self::shown_node`] is a label rather than the name.
    fn node_is_label(&self) -> bool {
        self.shown_node().as_deref() != self.node.as_deref()
    }
}

/// A running inventory: its thread, the section it was started with, and the flag that stops its
/// workers.
struct Running {
    handle: thread::Handle,
    section: DiscoveryConfig,
    workers_stop: Arc<AtomicBool>,
}

/// The network inventory's runtime on this node.
pub(crate) struct Runtime {
    /// Whether discovery is on here, whether this node is the designated one, the clear
    /// `[discovery] node` and the privacy level.
    header: ArcSwap<Header>,
    /// The workers' state, written by their supervisors and read by the API and metrics.
    board: Board,
    /// REQ: DSC-009 - the last result of each extra read, written by the inventory thread.
    reads: Arc<ArcSwap<Vec<DiscoveryRead>>>,
    /// Jobs queued for the SNMP worker (the poller's polls and the Test button's probes).
    requests: Requests,
    /// REQ: DSC-004 (T25.6) - the SNMP agents' board: each agent's last poll and capability record.
    agents: Arc<AgentsBoard>,
    /// The poller's configuration while it runs (the Test button reads agents from it).
    test_ctx: ArcSwap<Option<Arc<PollerCtx>>>,
    running: Mutex<Option<Running>>,
    /// REQ: DSC-902 (T31.2) — where the CMDB sink is: the inventory thread pushes the SNMP,
    /// UniFi and Home Assistant reads there (and nothing, while the CMDB does not run here).
    cmdb: ArcSwap<Option<Arc<crate::cmdb::inbox::SinkSlot>>>,
    /// REQ: OPS-008, DSC-001 (T51.5) — active own DHCPv4 leases read by the inventory thread.
    dhcp: ArcSwap<Option<Arc<ArcSwap<Leases>>>>,
    /// The last generation handed out by [`Runtime::next_generation`].
    generation: AtomicU64,
    /// The newest generation applied so far. A reconcile that started earlier than it is skipped.
    applied: Mutex<u64>,
    /// REQ: DSC-925 (T44.0) - the configured local names, read again at every reload, so the running
    /// thread sees a changed record without a restart.
    local_names: Arc<ArcSwap<super::local_names::LocalNames>>,
    /// REQ: DSC-925 (T44.8) - read-only handle to the node's DNS cache for filling `dns_ptr`.
    cache: ArcSwap<Option<Arc<wrendns_cache::Cache>>>,
    /// REQ: DSC-925 (T44.7) - read-only handle to the running inventory snapshot.
    inventory: ArcSwap<Option<Arc<ArcSwap<super::inventory::Inventory>>>>,
    /// REQ: DSC-918 (ADR-1131 point 2, T38.10) — true while discovery and `[cmdb_feed] enabled` are on.
    topology_feed: Arc<AtomicBool>,
    /// Shared Wi-Fi client MAC set refreshed from the inventory for `wifi_mac_count`.
    wifi_macs: Arc<ArcSwap<std::collections::HashSet<super::snmp_tables::Mac>>>,
    /// Shared UniFi infrastructure MAC set published by UniFi `stat/device` reads.
    unifi_infra_macs: Arc<ArcSwap<std::collections::HashSet<super::snmp_tables::Mac>>>,
    /// REQ: DSC-918, DSC-004 (T38.11; ADR-1131 point 2) — bounded, in-memory network health store.
    health: Arc<super::health_store::HealthStore>,
}

impl std::fmt::Debug for Runtime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("discovery::Runtime")
    }
}

impl Default for Runtime {
    fn default() -> Self {
        Self {
            header: ArcSwap::from_pointee(Header::default()),
            board: Arc::new(ArcSwap::from_pointee(Vec::new())),
            reads: Arc::new(ArcSwap::from_pointee(Vec::new())),
            requests: Arc::new(Mutex::new(std::collections::VecDeque::new())),
            agents: Arc::new(AgentsBoard::default()),
            test_ctx: ArcSwap::from_pointee(None),
            running: Mutex::new(None),
            cmdb: ArcSwap::from_pointee(None),
            dhcp: ArcSwap::from_pointee(None),
            generation: AtomicU64::new(0),
            applied: Mutex::new(0),
            local_names: Arc::new(ArcSwap::from_pointee(
                super::local_names::LocalNames::default(),
            )),
            cache: ArcSwap::from_pointee(None),
            inventory: ArcSwap::from_pointee(None),
            topology_feed: Arc::new(AtomicBool::new(false)),
            wifi_macs: Arc::new(ArcSwap::from_pointee(std::collections::HashSet::new())),
            unifi_infra_macs: Arc::new(ArcSwap::from_pointee(std::collections::HashSet::new())),
            health: Arc::new(super::health_store::HealthStore::default()),
        }
    }
}

/// REQ: DSC-919 (T46.1, ADR-1131 point 11) — builds a privacy-filtered snapshot of unmuted
/// active `ip_conflict` findings and the count of unmuted `new_device` entries raised within
/// the last 10 minutes (`NEW_DEVICES_BURST_WINDOW_SECS`). Kept in `runtime.rs` so `inventory.rs`
/// stays standalone for the `inventory_merge` fuzz target.
pub(crate) fn inventory_alerts_snapshot(
    inv: &super::inventory::Inventory,
    level: u8,
    now: u64,
) -> wrendns_api::model::InventoryAlertsSnapshot {
    use super::inventory::{FindingKind, Key, NEW_DEVICES_BURST_WINDOW_SECS};
    if level >= 2 {
        return wrendns_api::model::InventoryAlertsSnapshot {
            enabled: false,
            privacy_level: level,
            ..wrendns_api::model::InventoryAlertsSnapshot::default()
        };
    }
    let mut ip_conflicts = Vec::new();
    let mut new_devices_10m: u32 = 0;
    for e in inv.entries() {
        if e.conflict
            && (e.conflict_until == 0 || e.conflict_until >= now)
            && !inv.muted(&e.key, FindingKind::IpConflict, now)
        {
            let key = match e.key {
                Key::Mac(m) => super::topology::fmt_mac(m),
                Key::Ip(ip) => ip.to_string(),
            };
            let address = e
                .conflict_ip
                .or_else(|| e.current().map(|b| b.ip))
                .map(|ip| ip.to_string());
            let name = (level == 0)
                .then(|| e.display_name().map(|n| n.label.clone()))
                .flatten();
            ip_conflicts.push(wrendns_api::model::InventoryConflictEntry { key, address, name });
        }
        if e.new_device && !inv.muted(&e.key, FindingKind::NewDevice, now) {
            let at = if e.new_device_at > 0 {
                e.new_device_at
            } else {
                e.first_seen
            };
            if at > 0 && now.saturating_sub(at) <= NEW_DEVICES_BURST_WINDOW_SECS {
                new_devices_10m = new_devices_10m.saturating_add(1);
            }
        }
    }
    ip_conflicts.sort_by(|a, b| a.address.cmp(&b.address).then_with(|| a.key.cmp(&b.key)));
    wrendns_api::model::InventoryAlertsSnapshot {
        enabled: true,
        privacy_level: level,
        ip_conflicts,
        new_devices_10m,
    }
}

impl Runtime {
    /// REQ: DSC-902 (T31.2) — tells the inventory where the CMDB sink is (once, at start).
    pub(crate) fn set_cmdb_sink(&self, slot: Arc<crate::cmdb::inbox::SinkSlot>) {
        self.cmdb.store(Arc::new(Some(slot)));
    }

    /// REQ: OPS-008, DSC-001 (T51.5) — tells the inventory where active own DHCPv4 leases live.
    pub(crate) fn set_dhcp_leases(&self, dhcp: Arc<ArcSwap<Leases>>) {
        self.dhcp.store(Arc::new(Some(dhcp)));
    }

    /// REQ: DSC-925 (T44.8) — tells the inventory where the node's DNS cache lives (read-only).
    pub(crate) fn set_cache(&self, cache: Arc<wrendns_cache::Cache>) {
        self.cache.store(Arc::new(Some(cache)));
    }

    /// REQ: DSC-925 (T44.7) — read-only snapshot of the running inventory, when active here.
    pub(crate) fn inventory(&self) -> Option<Arc<super::inventory::Inventory>> {
        self.inventory
            .load()
            .as_ref()
            .as_ref()
            .map(|s| s.load_full())
    }

    /// REQ: DSC-925 (T44.7) — sets a static inventory snapshot for unit tests.
    #[cfg(test)]
    pub(crate) fn set_inventory_for_tests(&self, inv: super::inventory::Inventory) {
        self.inventory
            .store(Arc::new(Some(Arc::new(ArcSwap::from_pointee(inv)))));
    }

    /// The status the API shows: enabled, designated, and each worker.
    pub(crate) fn status(&self) -> DiscoveryStatus {
        let h = self.header.load();
        DiscoveryStatus {
            enabled: h.enabled,
            designated: h.designated,
            node: h.shown_node(),
            node_is_label: h.node_is_label(),
            workers: (**self.board.load()).clone(),
            agents: self.agents.snapshot(),
            reads: (**self.reads.load()).clone(),
        }
    }

    /// REQ: DSC-918, DSC-004 (T38.11) — shared handle to the in-memory health store.
    pub(crate) fn health(&self) -> Arc<super::health_store::HealthStore> {
        Arc::clone(&self.health)
    }

    /// REQ: DSC-004, API-901 (T38.11) — builds the local `DiscoveryHealthResponse` read model.
    /// Returns an empty snapshot with `enabled: false` when discovery is off or privacy level >= 2,
    /// or refuses (returns empty at `min_level` check) if this node's level is below `min_level`.
    pub(crate) fn discovery_health(
        &self,
        min_level: u8,
        node_clear: &str,
    ) -> wrendns_api::observations_api::DiscoveryHealthResponse {
        let h = self.header.load();
        let level = h.level.max(min_level);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let node = Some(crate::cmdb::privacy::node_label(node_clear, level));
        let enabled = h.enabled && h.designated && h.level < 2;
        self.health.snapshot_discovery(enabled, node, level, now)
    }

    /// REQ: DSC-919, API-901 (T46.1, ADR-1131 point 11) — builds the privacy-filtered local
    /// `InventoryAlertsSnapshot` read model for the primary's alert engine.
    pub(crate) fn inventory_alerts(
        &self,
        min_level: u8,
        now: u64,
    ) -> wrendns_api::model::InventoryAlertsSnapshot {
        let h = self.header.load();
        let level = h.level.max(min_level);
        if !h.enabled || !h.designated || level >= 2 {
            return wrendns_api::model::InventoryAlertsSnapshot {
                enabled: false,
                privacy_level: level,
                ..wrendns_api::model::InventoryAlertsSnapshot::default()
            };
        }
        self.inventory().map_or_else(
            || wrendns_api::model::InventoryAlertsSnapshot {
                enabled: true,
                privacy_level: level,
                ..wrendns_api::model::InventoryAlertsSnapshot::default()
            },
            |inv| inventory_alerts_snapshot(&inv, level, now),
        )
    }

    /// The worker board, for tests.
    #[cfg(test)]
    pub(crate) fn board(&self) -> Board {
        Arc::clone(&self.board)
    }

    /// The agents' board, for tests.
    #[cfg(test)]
    pub(crate) fn agents_for_tests(&self) -> Arc<AgentsBoard> {
        Arc::clone(&self.agents)
    }

    /// Sets the runtime up as a designated node that runs the poller's side, without starting the
    /// thread or a worker: a test stands in for the worker and answers the queue (T25.6). The
    /// header keeps the configured `[discovery] node` and privacy level, so an SNMP test's result
    /// shows the node as the status does (DSC-918).
    #[cfg(test)]
    pub(crate) fn designate_for_tests(&self, cfg: &Config) {
        self.header.store(Arc::new(Header {
            enabled: true,
            designated: true,
            node: cfg.discovery.node.as_ref().map(|n| n.as_str().to_owned()),
            level: cfg.telemetry.qlog.privacy_level,
        }));
        let ctx = Arc::new(PollerCtx::of(cfg));
        self.agents.configure(&ctx.agents);
        self.test_ctx.store(Arc::new(Some(ctx)));
        self.board.store(Arc::new(vec![DiscoveryWorker {
            worker: "snmp".to_owned(),
            up: true,
            ..DiscoveryWorker::default()
        }]));
    }

    /// The jobs queue of the SNMP worker, for tests.
    #[cfg(test)]
    pub(crate) fn requests(&self) -> Requests {
        Arc::clone(&self.requests)
    }

    /// REQ: DSC-001 — a new generation for one reconcile. It is taken where the reload is handled,
    /// not where the reconcile runs, so reconciles that run late can be ordered (see [`reconcile`]).
    pub(crate) fn next_generation(&self) -> u64 {
        self.generation
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1)
    }

    /// Starts, stops or restarts the inventory so that it runs exactly when the configuration
    /// says this node should run it (DSC-001). `routers` and `mdns` are the lease views the thread
    /// reads; `None` leaves a source out.
    ///
    /// REQ: DSC-001 (ADR-928) — reconciles run one at a time, and a reconcile whose `generation` is
    /// older than the newest applied one is skipped: two quick reloads (on, then off) can't leave
    /// the inventory running when the configuration says off.
    // REQ: DSC-009 - `shared` is the one new input: the router poll's hand-over to the reads.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn reconcile(
        &self,
        generation: u64,
        cfg: &Config,
        data_dir: &Path,
        own: &Own,
        routers: Option<Arc<ArcSwap<Leases>>>,
        mdns: Option<Arc<ArcSwap<Leases>>>,
        shared: Option<Arc<ArcSwap<crate::routers::Shared>>>,
    ) {
        let mut applied = self.applied.lock().unwrap_or_else(PoisonError::into_inner);
        if generation < *applied {
            return;
        }
        *applied = generation;
        let me = own.me();
        let want = gate::should_run(&cfg.discovery, me) && cfg.telemetry.qlog.privacy_level < 2;
        // REQ: DSC-918 (ADR-1131 point 2, T38.10) — update topology_feed on every reload before the
        // `r.section == cfg.discovery` early return so toggling `[cmdb_feed] enabled` takes effect
        // without restarting the inventory thread.
        self.topology_feed
            .store(want && cfg.cmdb_feed.enabled, Ordering::Relaxed);
        let designated = gate::designated(&cfg.discovery, me);
        self.header.store(Arc::new(Header {
            enabled: cfg.discovery.enabled,
            designated,
            node: cfg.discovery.node.as_ref().map(|n| n.as_str().to_owned()),
            level: cfg.telemetry.qlog.privacy_level,
        }));
        // REQ: DSC-925 (T44.0) - the local names follow every reload; read only where the inventory
        // runs.
        self.local_names.store(Arc::new(if want {
            super::local_names::LocalNames::of(cfg)
        } else {
            super::local_names::LocalNames::default()
        }));
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(r) = running.as_ref()
            && want
            && r.section == cfg.discovery
        {
            return;
        }
        if let Some(r) = running.take() {
            self.inventory.store(Arc::new(None));
            stop_running(r, &self.board, &self.reads);
        }
        self.agents.clear();
        self.test_ctx.store(Arc::new(None));
        if !want {
            self.health.clear();
            return;
        }
        // REQ: DSC-004 - the poller's configuration and the agents' board, set before the thread
        // starts so the first status already lists the agents.
        let ctx = Arc::new(PollerCtx::of(cfg));
        self.agents.configure(&ctx.agents);
        self.test_ctx.store(Arc::new(Some(Arc::clone(&ctx))));
        let snmp = (!ctx.agents.is_empty()).then(|| SnmpSetup {
            ctx: Arc::clone(&ctx),
            board: Arc::clone(&self.agents),
            topology_feed: Arc::clone(&self.topology_feed),
            wifi_macs: Arc::clone(&self.wifi_macs),
            unifi_infra_macs: Arc::clone(&self.unifi_infra_macs),
            health: Some(Arc::clone(&self.health)),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let providers = Providers {
            routers,
            dhcp: (**self.dhcp.load()).clone(),
            mdns,
            subnets: cfg
                .discovery
                .subnets
                .iter()
                .filter_map(|s| super::sources::Ipv4Subnet::parse(&s.cidr.to_string()))
                .collect(),
            neighbours: true,
            ifindex_root: None,
            workers: vec![Spec::snmp(cfg.discovery.worker_memory_mib)],
            board: Some(Arc::clone(&self.board)),
            requests: Arc::clone(&self.requests),
            workers_stop: Arc::clone(&stop),
            snmp,
            cmdb: (**self.cmdb.load()).clone(),
            wifi_macs: Some(Arc::clone(&self.wifi_macs)),
            local_names: Some(Arc::clone(&self.local_names)),
            cache: (**self.cache.load()).clone(),
            reads: shared.map(|share| super::reads::ReadsInput {
                cmdb: (**self.cmdb.load()).clone(),
                share,
                cfg: super::reads::ReadsConfig::of(&cfg.discovery),
                status: Arc::clone(&self.reads),
                resolver: None,
                topology_feed: Some(Arc::clone(&self.topology_feed)),
                wifi_macs: Some(Arc::clone(&self.wifi_macs)),
                unifi_infra_macs: Some(Arc::clone(&self.unifi_infra_macs)),
                health: Some(Arc::clone(&self.health)),
            }),
        };
        match thread::spawn(data_dir.to_path_buf(), providers) {
            Ok(handle) => {
                self.inventory
                    .store(Arc::new(Some(Arc::clone(&handle.shared))));
                tracing::info!(node = %own.node_id, "network inventory started on this node");
                *running = Some(Running {
                    handle,
                    section: cfg.discovery.clone(),
                    workers_stop: stop,
                });
            }
            Err(e) => {
                tracing::warn!(error = %e, "network inventory could not start; DNS is unaffected");
            }
        }
    }

    /// Stops the inventory, if it runs (shutdown).
    pub(crate) fn stop(&self) {
        self.topology_feed.store(false, Ordering::Relaxed);
        self.health.clear();
        self.inventory.store(Arc::new(None));
        self.agents.clear();
        self.test_ctx.store(Arc::new(None));
        let r = self
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(r) = r {
            stop_running(r, &self.board, &self.reads);
        }
    }

    /// The Prometheus series of the workers (DSC-014): `wrendns_discovery_worker_up` and
    /// `wrendns_discovery_worker_restarts_total`, one sample per worker. Nothing when no worker
    /// has started on this node.
    pub(crate) fn render_metrics(&self, w: &mut wrendns_telemetry::prom::PromWriter) {
        let board = self.board.load();
        self.render_agent_metrics(w);
        if board.is_empty() {
            return;
        }
        w.family(
            "wrendns_discovery_worker_up",
            "gauge",
            "Whether a discovery worker process is running and answered its handshake.",
        );
        for x in board.iter() {
            w.sample(
                "wrendns_discovery_worker_up",
                &[("worker", &x.worker)],
                u8::from(x.up),
            );
        }
        w.family(
            "wrendns_discovery_worker_restarts_total",
            "counter",
            "Times a discovery worker process has been restarted.",
        );
        for x in board.iter() {
            w.sample(
                "wrendns_discovery_worker_restarts_total",
                &[("worker", &x.worker)],
                x.restarts,
            );
        }
    }
}

impl Runtime {
    /// REQ: DSC-014 (T25.6) - the infrastructure poller's series, one sample per agent (and per
    /// table): whether the last poll worked, polls and failures, when it last worked, how long it
    /// took, and the rows it read. Nothing when no agent is configured.
    fn render_agent_metrics(&self, w: &mut wrendns_telemetry::prom::PromWriter) {
        let agents = self.agents.snapshot();
        if agents.is_empty() {
            return;
        }
        w.family(
            "wrendns_discovery_agent_up",
            "gauge",
            "Whether the last SNMP poll of an agent worked (1) or failed or hasn't run (0).",
        );
        for a in &agents {
            w.sample(
                "wrendns_discovery_agent_up",
                &[("agent", &a.name)],
                u8::from(a.state == "ok"),
            );
        }
        w.family(
            "wrendns_discovery_agent_polls_total",
            "counter",
            "SNMP polls made of an agent since start.",
        );
        for a in &agents {
            w.sample(
                "wrendns_discovery_agent_polls_total",
                &[("agent", &a.name)],
                a.polls,
            );
        }
        w.family(
            "wrendns_discovery_agent_poll_failures_total",
            "counter",
            "SNMP polls of an agent that failed since start.",
        );
        for a in &agents {
            w.sample(
                "wrendns_discovery_agent_poll_failures_total",
                &[("agent", &a.name)],
                a.failures,
            );
        }
        w.family(
            "wrendns_discovery_agent_last_success_timestamp_seconds",
            "gauge",
            "When an SNMP poll of an agent last worked (Unix seconds); 0 when it never has.",
        );
        for a in &agents {
            w.sample(
                "wrendns_discovery_agent_last_success_timestamp_seconds",
                &[("agent", &a.name)],
                a.last_success_unix.unwrap_or(0),
            );
        }
        w.family(
            "wrendns_discovery_agent_poll_duration_seconds",
            "gauge",
            "How long the last SNMP poll of an agent took.",
        );
        for a in &agents {
            #[allow(clippy::cast_precision_loss)]
            let secs = (a.last_duration_ms.unwrap_or(0) as f64) / 1000.0;
            w.sample(
                "wrendns_discovery_agent_poll_duration_seconds",
                &[("agent", &a.name)],
                secs,
            );
        }
        w.family(
            "wrendns_discovery_agent_table_rows",
            "gauge",
            "Rows the last SNMP poll read from a table of an agent.",
        );
        for a in &agents {
            for t in &a.tables {
                w.sample(
                    "wrendns_discovery_agent_table_rows",
                    &[("agent", &a.name), ("table", &t.table)],
                    t.rows.unwrap_or(0),
                );
            }
        }
        if agents
            .iter()
            .all(|a| a.tables.iter().all(|t| t.state == "unprobed"))
        {
            return;
        }
        w.family(
            "wrendns_discovery_agent_table_answered",
            "gauge",
            "Whether an agent answered a table when it was probed (1), or not (0); absent until probed.",
        );
        for a in &agents {
            for t in a.tables.iter().filter(|t| t.state != "unprobed") {
                w.sample(
                    "wrendns_discovery_agent_table_answered",
                    &[("agent", &a.name), ("table", &t.table)],
                    u8::from(t.state == "answered"),
                );
            }
        }
    }

    /// REQ: DSC-004 (T25.6, ADR-1002) - **Test**: probes one configured agent now, or with
    /// `dry_run` lists the OIDs it would query. The agent is named, never addressed. A test waits
    /// 60 s after the last test of the same agent. The probe is queued ahead of the polls and run
    /// by the SNMP worker; its capability record replaces the agent's.
    #[allow(clippy::too_many_lines)] // one flow: gate, dry run, cooldown, probe, record
    pub(crate) async fn snmp_test(
        &self,
        w: wrendns_api::SnmpTestWrite,
    ) -> Result<wrendns_api::model::SnmpTestResult, wrendns_api::problem::Problem> {
        use wrendns_api::model::SnmpTestResult;
        use wrendns_api::problem::{Code, Problem};
        let h = (**self.header.load()).clone();
        let node = h.shown_node();
        let ctx = self.test_ctx.load_full();
        let (true, Some(ctx)) = (h.enabled && h.designated, ctx.as_ref().as_ref()) else {
            return Err(wrendns_api::discovery_api::not_here(
                h.enabled,
                node.as_deref(),
            ));
        };
        let Some(agent) = ctx.agent(&w.agent) else {
            let names: Vec<&str> = ctx.agents.iter().map(|a| a.name.as_str()).collect();
            let hint = if names.is_empty() {
                "No SNMP agents are configured: add one in Settings, Network inventory.".to_owned()
            } else {
                format!("Agents: {}.", names.join(", "))
            };
            return Err(
                Problem::not_found(format!("no SNMP agent named `{}`", w.agent)).hint(hint),
            );
        };
        let made = SnmpTestResult {
            agent: w.agent.clone(),
            dry_run: w.dry_run,
            ok: true,
            oids: poller::test_oids(agent),
            capability: None,
            error: None,
            duration_ms: None,
            node: node.clone(),
            note: String::new(),
        };
        if w.dry_run {
            return Ok(SnmpTestResult {
                note: "Nothing was sent (dry run). A test sends one GETNEXT on the first column of each table listed, and one GET of sysObjectID; the first alternative of a part that answers is used.".to_owned(),
                ..made
            });
        }
        if !self.board.load().iter().any(|x| x.worker == "snmp" && x.up) {
            return Err(Problem::unavailable(
                "the SNMP worker isn't running (it restarts with a delay after a crash)",
            )
            .hint("Settings, Network inventory shows the worker's state."));
        }
        let now = unix_now();
        if let Err(wait) = self.agents.begin_test(&w.agent, now) {
            return Err(Problem::new(
                Code::RateLimited,
                format!("`{}` was tested less than a minute ago", w.agent),
            )
            .hint(format!("Try again in {wait} seconds."))
            .retry_after(wait));
        }
        let started = std::time::Instant::now();
        let ctx = Arc::clone(ctx);
        let name = w.agent.clone();
        let req = tokio::task::spawn_blocking(move || {
            let agent = ctx.agent(&name).cloned();
            agent.map(|a| ctx.request(&a, None))
        })
        .await
        .ok()
        .flatten();
        let ms = |t: std::time::Instant| u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX);
        let fail = |why: String, t: std::time::Instant| SnmpTestResult {
            ok: false,
            error: Some(why),
            duration_ms: Some(ms(t)),
            note: "The test failed: the poller keeps its earlier capability record.".to_owned(),
            ..made.clone()
        };
        let req = match req {
            Some(Ok(r)) => r,
            Some(Err(why)) => return Ok(fail(why, started)),
            None => {
                return Ok(fail(
                    "the agent is no longer configured".to_owned(),
                    started,
                ));
            }
        };
        let reply = match poller::run_job(
            &self.requests,
            OP_PROBE,
            req,
            true,
            std::time::Duration::from_secs(90),
        )
        .await
        {
            Ok(r) => r,
            Err(why) => return Ok(fail(why, started)),
        };
        let Some(result) = reply.result.snmp.as_ref().filter(|_| reply.result.ok) else {
            let why = reply
                .result
                .error
                .clone()
                .unwrap_or_else(|| "the agent did not answer".to_owned());
            return Ok(fail(why, started));
        };
        let capability = self.agents.record_probe(&w.agent, result, unix_now());
        Ok(SnmpTestResult {
            capability,
            duration_ms: Some(ms(started)),
            note: "Capabilities updated: the poller reads the tables that answered, and skips the others until the next test.".to_owned(),
            ..made
        })
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Stops a running inventory: its workers first, then its thread (which saves and exits).
fn stop_running(r: Running, board: &Board, reads: &ArcSwap<Vec<DiscoveryRead>>) {
    r.workers_stop.store(true, Ordering::Release);
    r.handle.stop();
    board.store(Arc::new(Vec::<DiscoveryWorker>::new()));
    reads.store(Arc::new(Vec::new()));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ: DSC-001 (`dsc_001_off_by_default_starts_nothing`) — a node with the section off reports
    /// it off and starts no thread, so the status has no workers.
    #[test]
    fn dsc_001_off_by_default_starts_nothing() {
        let rt = Runtime::default();
        let dir = tempfile::tempdir().unwrap();
        let own = Own {
            node_id: "n".into(),
            name: "n".into(),
            primary: true,
            ephemeral: false,
            witness: false,
        };
        let generation = rt.next_generation();
        rt.reconcile(
            generation,
            &Config::default(),
            dir.path(),
            &own,
            None,
            None,
            None,
        );
        let s = rt.status();
        assert!(!s.enabled);
        assert!(
            s.designated,
            "the standalone node would run it if it were enabled"
        );
        assert!(s.workers.is_empty(), "no worker starts while it is off");
        assert!(!dir.path().join("inventory.json").exists());
    }

    /// REQ: DSC-001 (`dsc_001_reconciles_apply_in_order`, ADR-928) — two reloads whose reconciles run
    /// out of order: the older one (on) arrives last and is skipped, so the newer (off) stands.
    #[test]
    fn dsc_001_reconciles_apply_in_order() {
        let rt = Runtime::default();
        let dir = tempfile::tempdir().unwrap();
        let own = Own {
            node_id: "n".into(),
            name: "n".into(),
            primary: true,
            ephemeral: false,
            witness: false,
        };
        let on = wrendns_config::Loader::new()
            .toml_str("t", "[discovery]\nenabled = true\n")
            .load()
            .unwrap()
            .config;
        let g_on = rt.next_generation();
        let g_off = rt.next_generation();
        rt.reconcile(
            g_off,
            &Config::default(),
            dir.path(),
            &own,
            None,
            None,
            None,
        );
        rt.reconcile(g_on, &on, dir.path(), &own, None, None, None);
        let s = rt.status();
        assert!(!s.enabled, "the older reconcile was skipped");
        assert!(s.workers.is_empty(), "nothing was started");
    }

    /// A configuration with the inventory on or off, `node` designated, at privacy `level`.
    fn cfg_of(enabled: bool, node: &str, level: u8) -> Config {
        wrendns_config::Loader::new()
            .toml_str(
                "t",
                format!(
                    "[discovery]\nenabled = {enabled}\nnode = \"{node}\"\n[telemetry.qlog]\nprivacy_level = {level}\n"
                ),
            )
            .load()
            .unwrap()
            .config
    }

    fn own_named(id: &str, name: &str) -> Own {
        Own {
            node_id: id.into(),
            name: name.into(),
            primary: false,
            ephemeral: false,
            witness: false,
        }
    }

    /// The marker a configured node name holds in these tests: it must never show at level 1.
    const MARK: &str = "zqmark-inventory-node";

    /// REQ: DSC-001, DSC-918 (owner decision 2026-12-02, "Hash both"; ADR-1118 note (m) item (59);
    /// `dsc_918_inventory_status_names_the_node_by_its_label_at_level_1`) - the inventory's status
    /// (`node`) and its 503 hint show the node `[discovery] node` names through the CMDB's
    /// `node_label`: clear at level 0, the label at level 1 (`node_is_label` says which), for a
    /// standalone node's name and for a member named by its pod or its site; a node ID stays clear.
    #[tokio::test]
    async fn dsc_918_inventory_status_names_the_node_by_its_label_at_level_1() {
        // Labels computed here are compared with output made later.
        let _key = crate::privacy::test_key_lock();
        let dir = tempfile::tempdir().unwrap();
        let test = || wrendns_api::SnmpTestWrite {
            agent: "gateway".into(),
            dry_run: true,
            by: "admin".into(),
            reason: None,
        };
        // A node that is not the designated one: no thread starts, the routes answer 503.
        let me = own_named("0a1b2c3d4e5f6071", "site-a");
        for named in [MARK, "zqmark-pod-b", "zqmark-site-c"] {
            for level in [0_u8, 1] {
                let rt = Runtime::default();
                rt.reconcile(
                    rt.next_generation(),
                    &cfg_of(true, named, level),
                    dir.path(),
                    &me,
                    None,
                    None,
                    None,
                );
                let s = rt.status();
                assert!(!s.designated, "{named} is another node");
                let shown = crate::cmdb::privacy::node_label(named, level);
                assert_eq!(
                    s.node.as_deref(),
                    Some(shown.as_str()),
                    "{named} at {level}"
                );
                assert_eq!(s.node_is_label, level == 1, "{named} at {level}");
                let e = rt.snmp_test(test()).await.unwrap_err();
                let hint = e.hint.clone().unwrap_or_default();
                assert!(hint.contains(&shown), "{hint}");
                if level == 1 {
                    assert_ne!(shown, named);
                    let all = format!("{}{:?}", serde_json::to_string(&s).unwrap(), e);
                    assert!(!all.contains("zqmark"), "{all}");
                } else {
                    assert!(hint.contains(named), "level 0 names it: {hint}");
                }
            }
        }
        // A member's ID, exactly as the cluster makes it, stays clear at level 1.
        let rt = Runtime::default();
        rt.reconcile(
            rt.next_generation(),
            &cfg_of(true, "0a1b2c3d4e5f6072", 1),
            dir.path(),
            &me,
            None,
            None,
            None,
        );
        let s = rt.status();
        assert_eq!(s.node.as_deref(), Some("0a1b2c3d4e5f6072"));
        assert!(!s.node_is_label, "a node ID is not a label");
        let e = rt.snmp_test(test()).await.unwrap_err();
        assert!(e.hint.unwrap_or_default().contains("0a1b2c3d4e5f6072"));
    }

    /// REQ: DSC-001, DSC-004, DSC-918 (owner decision 2026-12-02; the lesson of the tenth round:
    /// `dsc_918_inventory_still_knows_its_own_node_at_level_1`) - the decisions inside the node never
    /// read the name the status shows: at level 1 a standalone node and a member named by its
    /// marker name are still the designated one (the gate compares the clear name), so the page
    /// says "Runs on this node" and the SNMP test runs here; on another node the SNMP test's
    /// forwarding rule still sees a named node and answers itself (it does not forward to the
    /// primary), as at level 0, while the status shows only the label.
    #[test]
    fn dsc_918_inventory_still_knows_its_own_node_at_level_1() {
        let dir = tempfile::tempdir().unwrap();
        for level in [0_u8, 1] {
            // Off, so no thread starts; the gate's answer is the same.
            for own in [own_named(MARK, MARK), own_named("0a1b2c3d4e5f6071", MARK)] {
                let rt = Runtime::default();
                rt.reconcile(
                    rt.next_generation(),
                    &cfg_of(false, MARK, level),
                    dir.path(),
                    &own,
                    None,
                    None,
                    None,
                );
                let s = rt.status();
                assert!(
                    s.designated,
                    "this node is the one {MARK} names ({}, {level})",
                    own.node_id
                );
                assert!(
                    crate::federated::snmp_test_here(&s, false),
                    "it runs the test itself"
                );
                assert_eq!(
                    s.node.as_deref().unwrap_or_default().contains("zqmark"),
                    level == 0
                );
            }
            // Another node: on, not designated, a replica. The named node answers; nothing is
            // forwarded to the primary.
            let other = own_named("0a1b2c3d4e5f6071", "site-a");
            let rt = Runtime::default();
            rt.reconcile(
                rt.next_generation(),
                &cfg_of(true, MARK, level),
                dir.path(),
                &other,
                None,
                None,
                None,
            );
            let s = rt.status();
            assert!(!s.designated);
            assert!(
                crate::federated::snmp_test_here(&s, false),
                "a named node is not the primary's"
            );
            // With no node named, a replica forwards to the primary, at either level.
            let rt = Runtime::default();
            let cfg = wrendns_config::Loader::new()
                .toml_str(
                    "t",
                    format!(
                        "[discovery]\nenabled = true\n[telemetry.qlog]\nprivacy_level = {level}\n"
                    ),
                )
                .load()
                .unwrap()
                .config;
            rt.reconcile(
                rt.next_generation(),
                &cfg,
                dir.path(),
                &other,
                None,
                None,
                None,
            );
            let s = rt.status();
            assert!(!s.designated && s.node.is_none() && !s.node_is_label);
            assert!(
                !crate::federated::snmp_test_here(&s, false),
                "a replica forwards"
            );
        }
    }

    /// REQ: DSC-002 (DSC-014) — the metrics name each worker's up and restart series.
    #[test]
    fn dsc_002_metrics_name_each_worker() {
        let rt = Runtime::default();
        rt.board().store(Arc::new(vec![DiscoveryWorker {
            worker: "snmp".into(),
            up: true,
            restarts: 3,
            ..DiscoveryWorker::default()
        }]));
        let mut w = wrendns_telemetry::prom::PromWriter::new();
        rt.render_metrics(&mut w);
        let out = w.finish();
        assert!(
            out.contains("wrendns_discovery_worker_up{worker=\"snmp\"} 1"),
            "{out}"
        );
        assert!(
            out.contains("wrendns_discovery_worker_restarts_total{worker=\"snmp\"} 3"),
            "{out}"
        );
    }
}
