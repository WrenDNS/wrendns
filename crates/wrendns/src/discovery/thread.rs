//! The `wrendns-inventory` thread (DSC-002, ADR-910). It is an OS thread of its own, with a
//! current-thread runtime, so the merge never runs on the query runtime. It polls the local
//! neighbour table each minute, reads the router and mDNS lease views the other tasks keep,
//! merges, sweeps retention, and saves `inventory.json` on the write cadence. Nothing here
//! answers a query, and a failure here only logs (CLU-004).
//!
//! `[discovery]` is the switch that starts this thread on the designated node, and it is off by default.

use std::collections::HashSet;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;

use crate::devices::Leases;

use super::inventory::{Inventory, Source};
use super::poller::{self, AgentsBoard, PollOutput, PollerCtx};
use super::reads::{Reader, ReadsInput};
use super::snmp_tables::Mac;
use super::sources::{Ipv4Subnet, ifindex_names, lease_observations, neighbour_observations};
use super::store;
use super::supervisor::{self, Board, Requests, Spec};

/// How often the sources are read.
pub(crate) const POLL_SECS: u64 = 60;
/// Routers are read every few minutes (`devices.rs`), so their bindings last longer.
pub(crate) const ROUTER_MAX_AGE_SECS: u64 = 900;
/// Entries with only weak sources age out this long after `last_seen` (ADR-910).
pub(crate) const RETENTION_SECS: u64 = 7 * 86_400;
/// Import rows age out this long after their import (`[discovery.import]`, ADR-910).
pub(crate) const IMPORT_RETENTION_SECS: u64 = 30 * 86_400;
/// The interface table the neighbour source maps indexes through.
pub(crate) const SYS_NET: &str = "/sys/class/net";

/// REQ: DSC-004 (T25.6) - the infrastructure poller: what it polls and where its board is.
#[derive(Clone)]
pub(crate) struct SnmpSetup {
    pub(crate) ctx: Arc<PollerCtx>,
    pub(crate) board: Arc<AgentsBoard>,
    pub(crate) topology_feed: Arc<AtomicBool>,
    pub(crate) wifi_macs: Arc<ArcSwap<HashSet<Mac>>>,
    pub(crate) unifi_infra_macs: Arc<ArcSwap<HashSet<Mac>>>,
    pub(crate) health: Option<Arc<super::health_store::HealthStore>>,
}

/// The sources the thread reads. A `None` view is not read.
#[derive(Clone, Default)]
pub(crate) struct Providers {
    /// The routers' lease view (`devices::Leases`, written by the router poller).
    pub(crate) routers: Option<Arc<ArcSwap<Leases>>>,
    /// REQ: OPS-008, DSC-001 (T51.5) — active own DHCPv4 leases (class 1 source, privacy levels 0–1).
    pub(crate) dhcp: Option<Arc<ArcSwap<Leases>>>,
    /// The passive mDNS lease view.
    pub(crate) mdns: Option<Arc<ArcSwap<Leases>>>,
    /// The subnets whose neighbours count (ADR-910).
    pub(crate) subnets: Vec<Ipv4Subnet>,
    /// Whether to read the kernel neighbour table.
    pub(crate) neighbours: bool,
    /// The interface table root. `None` means [`SYS_NET`].
    pub(crate) ifindex_root: Option<PathBuf>,
    /// REQ: DSC-002 (T25.3) — the worker processes this thread supervises (empty: none).
    pub(crate) workers: Vec<Spec>,
    /// Where the workers' state is published (`None`: no workers).
    pub(crate) board: Option<Board>,
    /// The jobs queued for the workers.
    pub(crate) requests: Requests,
    /// Set to stop the workers (the thread's stop also does).
    pub(crate) workers_stop: Arc<AtomicBool>,
    /// REQ: DSC-004 - the SNMP agents to poll (none: no poller task).
    pub(crate) snmp: Option<SnmpSetup>,
    /// REQ: DSC-009 (T25.10, ADR-912) - the extra UniFi and Home Assistant reads, run on this
    /// thread with the session the router poll shares (`None`: none).
    pub(crate) reads: Option<ReadsInput>,
    /// REQ: DSC-902 (T31.2) — the CMDB sink: each SNMP poll is pushed there as a batch.
    pub(crate) cmdb: Option<Arc<crate::cmdb::inbox::SinkSlot>>,
    /// REQ: DSC-918 (ADR-1131 point 2, T38.10) — shared Wi-Fi client MAC set refreshed from inventory.
    pub(crate) wifi_macs: Option<Arc<ArcSwap<HashSet<Mac>>>>,
    /// REQ: DSC-925 (T44.0) - the configured local names by address, refreshed at each reload
    /// (`None`: not read).
    pub(crate) local_names: Option<Arc<ArcSwap<super::local_names::LocalNames>>>,
    /// REQ: DSC-925 (T44.8) - read-only handle to the node's DNS cache for filling `dns_ptr` from
    /// already-cached PTR answers without issuing queries (`None`: not read).
    pub(crate) cache: Option<Arc<wrendns_cache::Cache>>,
}

/// A running inventory thread.
pub(crate) struct Handle {
    /// The latest inventory, for readers (DSC-925 T44.7, and the API, T25.12).
    pub(crate) shared: Arc<ArcSwap<Inventory>>,
    /// Set to make the next save follow the one-minute cadence (after an import or `public`).
    #[allow(dead_code)] // REQ: DSC-008 — set by the import path (T25.11).
    pub(crate) fast_write: Arc<AtomicBool>,
    stop: mpsc::Sender<()>,
    join: JoinHandle<()>,
}

impl Handle {
    /// Asks the thread to save and exit, and waits for it.
    pub(crate) fn stop(self) {
        let _ = self.stop.send(());
        let _ = self.join.join();
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Starts the thread. It loads `<data_dir>/inventory.json` first (an empty start if missing).
pub(crate) fn spawn(data_dir: PathBuf, providers: Providers) -> io::Result<Handle> {
    let inv = store::load(&data_dir, unix_now());
    let shared = Arc::new(ArcSwap::from_pointee(inv.clone()));
    let fast_write = Arc::new(AtomicBool::new(false));
    let (stop, stop_rx) = mpsc::channel();
    let thread_shared = Arc::clone(&shared);
    let thread_fast = Arc::clone(&fast_write);
    let join = thread::Builder::new()
        .name("wrendns-inventory".into())
        .spawn(move || {
            wrendns_net::background_thread();
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .enable_io()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    tracing::warn!(error = %e, "inventory thread: no runtime; not running");
                    return;
                }
            };
            rt.block_on(run(
                data_dir,
                providers,
                inv,
                thread_shared,
                thread_fast,
                stop_rx,
            ));
        })?;
    Ok(Handle {
        shared,
        fast_write,
        stop,
        join,
    })
}

async fn run(
    data_dir: PathBuf,
    providers: Providers,
    mut inv: Inventory,
    shared: Arc<ArcSwap<Inventory>>,
    fast_write: Arc<AtomicBool>,
    stop: mpsc::Receiver<()>,
) {
    // REQ: DSC-002 (T25.3) — the workers run on this thread's runtime, so a worker's failure or
    // hang only ever waits here, never on the query runtime (CLU-004).
    if let Some(board) = &providers.board {
        for spec in &providers.workers {
            tokio::spawn(supervisor::supervise(
                spec.clone(),
                Arc::clone(board),
                Arc::clone(&providers.requests),
                Arc::clone(&providers.workers_stop),
            ));
        }
    }
    // REQ: DSC-004 (T25.6) - the infrastructure poller runs on this runtime too; its observations
    // come back over a small channel and are merged here, the only place the inventory is written.
    let mut polled = match (&providers.snmp, &providers.board) {
        (Some(snmp), Some(board)) => {
            let (tx, rx) = tokio::sync::mpsc::channel::<PollOutput>(4);
            tokio::spawn(poller::run(
                Arc::clone(&snmp.ctx),
                Arc::clone(&snmp.board),
                Arc::clone(&providers.requests),
                Arc::clone(board),
                tx,
                Arc::clone(&providers.workers_stop),
                Arc::clone(&snmp.topology_feed),
                Arc::clone(&snmp.wifi_macs),
                Arc::clone(&snmp.unifi_infra_macs),
                snmp.health.clone(),
            ));
            Some(rx)
        }
        _ => None,
    };
    let refresh_wifi = |inv: &Inventory| {
        if let Some(slot) = &providers.wifi_macs {
            let wifi: HashSet<Mac> = inv
                .entries()
                .filter(|e| e.ap.is_some())
                .filter_map(|e| e.mac().map(Mac))
                .collect();
            slot.store(Arc::new(wifi));
        }
    };
    refresh_wifi(&inv);
    let mut next_poll = 0u64;
    let mut last_write = unix_now();
    // REQ: DSC-009 - the extra reads run as tasks of this thread's runtime; none runs on the
    // main runtime (ADR-912).
    let mut reader = providers.reads.clone().map(Reader::new);
    loop {
        let now = unix_now();
        let mut publish = false;
        if let Some(rx) = polled.as_mut() {
            while let Ok(out) = rx.try_recv() {
                let report = inv.apply(&out.observations, now);
                tracing::debug!(agent = %out.agent, merged = report.merged, "inventory: SNMP poll merged");
                // REQ: DSC-902 (T31.2), DSC-918 (T38.10) — the same poll, as the CMDB snmp:<agent> source.
                if let Some(s) = providers.cmdb.as_ref().filter(|s| s.listening()) {
                    s.push(
                        crate::cmdb::adapters::batch_from_observations_with_topology(
                            &out.observations,
                            out.topology.as_ref(),
                            crate::cmdb::model::SourceId::named("snmp", &out.agent),
                            i64::try_from(now).unwrap_or(i64::MAX),
                        ),
                    );
                }
                publish |= report.merged > 0;
            }
        }
        if now >= next_poll {
            tick(&mut inv, &providers, now);
            if let Some(r) = &reader {
                r.age(&mut inv, now);
            }
            next_poll = now.saturating_add(POLL_SECS);
            publish |= inv.is_dirty();
        }
        if let Some(r) = reader.as_mut()
            && r.step(&mut inv, now)
        {
            publish = true;
        }
        // Readers get a copy only when something changed; an unchanged poll publishes nothing.
        if publish && inv.is_dirty() {
            refresh_wifi(&inv);
            shared.store(Arc::new(inv.clone()));
        }
        // The fast-write request stays until a save has cleared the dirty flag, so a request
        // made within the 15-minute gap is not lost when the save before it failed.
        let fast = fast_write.load(Ordering::Acquire);
        if store::write_due(inv.is_dirty(), now, last_write, fast) {
            save(&data_dir, &mut inv);
            last_write = now;
        }
        if !inv.is_dirty() {
            fast_write.store(false, Ordering::Release);
        }
        match stop.try_recv() {
            Ok(()) | Err(mpsc::TryRecvError::Disconnected) => {
                save(&data_dir, &mut inv);
                return;
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn save(data_dir: &std::path::Path, inv: &mut Inventory) {
    if !inv.is_dirty() {
        return;
    }
    match store::save(data_dir, inv) {
        Ok(()) => inv.clear_dirty(),
        Err(e) => tracing::warn!(error = %e, "inventory.json could not be saved"),
    }
}

/// One poll: read each source, merge, expire what a source stopped reporting, then sweep.
pub(crate) fn tick(inv: &mut Inventory, providers: &Providers, now: u64) {
    if providers.neighbours {
        match wrendns_net::neighbors() {
            Ok(neigh) => {
                let root = providers
                    .ifindex_root
                    .clone()
                    .unwrap_or_else(|| PathBuf::from(SYS_NET));
                let names = ifindex_names(&root);
                let obs = neighbour_observations(&neigh, &names, &providers.subnets, now);
                inv.apply(&obs, now);
                inv.expire_source(Source::Neighbor, now, POLL_SECS.saturating_mul(2));
            }
            Err(e) => tracing::warn!(error = %e, "inventory: neighbour table unreadable"),
        }
    }
    if let Some(view) = &providers.routers {
        let leases = view.load();
        inv.apply(&lease_observations(&leases, Source::Router, now), now);
        inv.expire_source(Source::Router, now, ROUTER_MAX_AGE_SECS);
    }
    // REQ: OPS-008, DSC-001 (T51.5) — own DHCPv4 leases as a class 1 inventory source.
    if let Some(view) = &providers.dhcp {
        let leases = view.load();
        inv.apply(&lease_observations(&leases, Source::Dhcp, now), now);
        inv.expire_source(Source::Dhcp, now, ROUTER_MAX_AGE_SECS);
    }
    if let Some(view) = &providers.mdns {
        let leases = view.load();
        inv.apply(&lease_observations(&leases, Source::Mdns, now), now);
        inv.expire_source(Source::Mdns, now, ROUTER_MAX_AGE_SECS);
    }
    // REQ: DSC-004 - an agent's ARP binding is dropped when no poll has refreshed it for twice the
    // slowest agent's interval (or 15 minutes), so one missed poll doesn't drop a host.
    let arp_max_age = providers
        .snmp
        .as_ref()
        .map_or(ROUTER_MAX_AGE_SECS, |s| s.ctx.arp_max_age_secs());
    inv.expire_source(Source::SnmpArp, now, arp_max_age);
    // REQ: API-917 (ADR-1237) - the companions that set their own names, with the MACs they state.
    if let Some(view) = &providers.local_names {
        inv.set_companion_claims(&view.load().claims, now);
    }
    // REQ: DSC-925 (T44.0) - the node's own DNS name for each device's current address, after the
    // sources above have settled which address is current.
    if let Some(view) = &providers.local_names {
        let names = view.load();
        inv.set_local_names(&|ip| names.get(ip), now);
    }
    // REQ: DSC-925 (T44.8) - fill `dns_ptr` from already-cached PTR answers for local addresses
    // without issuing any DNS query.
    if let Some(cache) = &providers.cache {
        let ips = inv.current_mac_ips();
        let ptrs = super::local_names::cached_ptrs(&ips, cache, std::time::Instant::now());
        inv.set_ptr_names(&|ip| ptrs.get(&ip).cloned(), now);
    }
    inv.sweep(now, RETENTION_SECS, IMPORT_RETENTION_SECS);
}
