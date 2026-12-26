// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-008, OPS-905, CLU-903, CLU-004 (T51.3 stages 2–3, ADR-1132) - the DHCPv4 thread.
//!
//! Runs on its own OS thread (`wrendns-dhcp`) with a current-thread Tokio runtime and
//! `wrendns_net::background_thread()` priority, so slow fsyncs or UDP bursts never touch the DNS
//! query or cluster runtimes. Starts listen-only at every start, re-checks the pure switch-on
//! guard before ever promoting the socket to serving mode, commits every lease mutation before
//! sending its reply (grouping fsyncs up to 10 ms), and caps lease writes at 50/s (renewals
//! prioritized over DISCOVERs).

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::sync::mpsc;
use wrendns_cluster::net::InboundDhcp;
use wrendns_config::DhcpConfig;
use wrendns_dhcp::control::Command;
use wrendns_dhcp::rules::r#gen::GenState;
use wrendns_dhcp::rules::guard::SwitchOnOutcome;
use wrendns_dhcp::rules::lease::{
    LeaseBook, LeaseEffect, admin_reset, begin_takeover, observe_conflict,
};
use wrendns_dhcp::rules::node::{Effect, Event, NodeState, step};
use wrendns_dhcp::rules::pick::PoolDef;
use wrendns_dhcp::rules::start::{
    Beside, RecordRead as RulesRecordRead, StartConfig, StartInput, StoreRead, StoredStore, start,
};
use wrendns_dhcp::status::{HeldBack, PoolState, PoolStatus, PoolUse, Status, WaitStatus};
use wrendns_dhcp::types::{BootMs, DurMs, Gen, LeaseRow, NodeId, NodeRecord};
use wrendns_dhcp::wire::{MAX_PACKET_LEN, MessageType, parse};
use wrendns_net::{Ipv4Interface, LocalAddr};
use wrendns_store::dhcp::{
    Batch, DhcpPaths, DhcpStore, DhcpStoreError, Observation as StoreObservation, Opened,
    RecordFile, SettleFile,
};

use super::cluster::{
    ApplyCtx, ClusterDhcp, DhcpClusterSnapshot, INBOX_CAP, dhcp_node_id,
    serving_refusal_reason_for_resume,
};
use super::observe::{
    ConflictRecord, ObservationSnapshot, ObserveState, ServerSeenRecord, active_lease_holders,
    observe_dns_clients, observe_neighbors, observe_packet_with_preview, observe_router_overlaps,
    pool_defs, pool_total_addresses,
};
use super::socket::{DHCP_CLIENT_PORT, DHCP_SERVER_PORT, ModeSocket};
use super::writer::{PendingCommit, WriteGate};
use super::{ThreadMsg, boot_now, metrics, probe, serve};

/// Interval between passive conflict & router-overlap scans.
const SCAN_EVERY: Duration = Duration::from_secs(30);
/// Minimum interval between packet-triggered status/observation snapshot publishes (20 Hz cap
/// under floods; ticks, flushes, and commands still publish immediately).
const PUBLISH_MIN_INTERVAL_MS: i64 = 50;
/// Minimum interval between listen-only "what WrenDNS would have done" rule evaluations (20 Hz
/// cap under floods so cloning [`LeaseBook`] never starves DNS).
const PREVIEW_MIN_INTERVAL_MS: i64 = 50;

/// The most packets read in one [`READ_WINDOW`]; then the thread rests until the window ends.
const READ_BURST: u32 = 40;
/// See [`READ_BURST`]. Short, so that the socket's buffer holds what comes in while the thread rests.
const READ_WINDOW: Duration = Duration::from_millis(10);

/// REQ: CLU-004, OPS-008, NFR-001 - how fast the thread reads. Under a flood it leaves the rest to the
/// kernel, which drops what does not fit the socket's buffer. Reading every packet kept a core more
/// than half busy, and a DNS worker that wakes there waits until the kernel has taken this thread off
/// it, although it has the lowest priority. Lease commits, cluster messages and commands do not wait.
#[derive(Debug, Default)]
struct Pace {
    /// When the current window began and how many packets were read in it.
    window: Option<(tokio::time::Instant, u32)>,
}

impl Pace {
    /// Counts one packet read at `now`.
    fn note(&mut self, now: tokio::time::Instant) {
        let (start, read) = self
            .window
            .filter(|(start, _)| now.duration_since(*start) < READ_WINDOW)
            .unwrap_or((now, 0));
        self.window = Some((start, read.saturating_add(1)));
    }

    /// Until when nothing is read, once the window is used up.
    fn rest_until(&self) -> Option<tokio::time::Instant> {
        self.window
            .filter(|(_, read)| *read >= burst())
            .map(|(start, _)| start + READ_WINDOW)
    }
}

// TEMPORARY sweep switch
fn burst() -> u32 {
    static B: std::sync::LazyLock<u32> = std::sync::LazyLock::new(|| {
        std::env::var("T_BURST").ok().and_then(|v| v.parse().ok()).unwrap_or(READ_BURST)
    });
    *B
}

/// Snapshot of leases and host names published for the API's lock-free reads.
#[derive(Clone, Debug, Default)]
pub(crate) struct LeaseSnapshot {
    pub(crate) rows: Vec<LeaseRow>,
    pub(crate) names: BTreeMap<Ipv4Addr, String>,
    pub(crate) node_name: String,
}

/// Lock-free [`crate::api_backend::DhcpStoreReader`] backed by [`LeaseSnapshot`].
struct SnapshotReader {
    snap: Arc<ArcSwap<LeaseSnapshot>>,
}

impl crate::api_backend::DhcpStoreReader for SnapshotReader {
    fn leases(&self) -> Vec<LeaseRow> {
        self.snap.load().rows.clone()
    }
}

/// DNS client query callback returning `(v4-mapped IP, count)` pairs for the last hour.
pub(crate) type DnsClientsFn = Arc<dyn Fn(i64) -> Vec<([u8; 16], u64)> + Send + Sync>;

/// External read handles passed from `server.rs` (or tests) into the DHCP thread.
pub(crate) struct Feeds {
    /// DNS client addresses of the last hour `(v4-mapped IP, count)`. Only called at levels 0-1.
    pub(crate) dns_clients: DnsClientsFn,
    /// Router networks (local) and whether any configured UniFi gateway failed locally.
    pub(crate) router_networks: Arc<dyn Fn() -> (Vec<crate::routers::Network>, bool) + Send + Sync>,
    /// Cluster handle so a non-primary eligible node can also read the primary's router view.
    pub(crate) cluster: Option<Arc<wrendns_cluster::net::Cluster>>,
    /// Configured UniFi router names (for checking primary router statuses).
    pub(crate) unifi_routers: Vec<String>,
    /// This host's own IPv4 addresses (excluded from passive other-server detection).
    pub(crate) own_ips: Arc<dyn Fn() -> Vec<Ipv4Addr> + Send + Sync>,
    /// UDP address to bind (`0.0.0.0:67` in production; `127.0.0.1:0` in tests).
    pub(crate) bind_addr: SocketAddrV4,
    /// REQ: OPS-008, DNS-023, DSC-918 (T51.5) — lock-free sink for active DHCPv4 leases
    /// (`Pipeline::dhcp_leases`), updated off the DNS path on every lease commit and expiry.
    pub(crate) lease_sink: Option<Arc<ArcSwap<crate::devices::Leases>>>,
    /// REQ: OPS-008, DNS-023 (T51.5 AC1) — wakes `device_dns::run` immediately after a commit so
    /// leased devices answer A and PTR within a second of ACK.
    pub(crate) lease_notify: Option<Arc<tokio::sync::Notify>>,
}

/// Inputs required to spawn the DHCP thread.
pub(crate) struct ThreadArgs {
    pub(crate) cfg: DhcpConfig,
    pub(crate) initial_serve: bool,
    pub(crate) data_dir: PathBuf,
    pub(crate) privacy_level: u8,
    pub(crate) node_name: String,
    pub(crate) feeds: Feeds,
    pub(crate) observations: Arc<ArcSwap<ObservationSnapshot>>,
    pub(crate) leases: Arc<ArcSwap<LeaseSnapshot>>,
    pub(crate) cluster_snap: Arc<ArcSwap<DhcpClusterSnapshot>>,
    pub(crate) bound_port: Arc<AtomicU16>,
    /// Records the OS thread name that performed the last store commit (test observability).
    #[cfg(test)]
    pub(crate) commit_thread: Arc<std::sync::Mutex<Option<String>>>,
}

/// Handle to a running DHCP thread.
pub(crate) struct ThreadHandle {
    pub(crate) tx: mpsc::Sender<ThreadMsg>,
    pub(crate) join: JoinHandle<()>,
}

/// Spawns the dedicated `wrendns-dhcp` OS thread with a current-thread Tokio runtime.
pub(crate) fn spawn(args: ThreadArgs) -> io::Result<ThreadHandle> {
    let (tx, rx) = mpsc::channel(64);
    let join = std::thread::Builder::new()
        .name("wrendns-dhcp".to_owned())
        .spawn(move || {
            wrendns_net::background_thread();
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    tracing::error!(error = %e, "DHCP runtime failed to start; DNS is unaffected");
                    return;
                }
            };
            rt.block_on(run_thread(args, rx));
        })?;
    Ok(ThreadHandle { tx, join })
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn start_config_of(cfg: &DhcpConfig) -> StartConfig {
    let lease = cfg
        .pool
        .iter()
        .map(|p| i64::from(p.lease_time_secs).saturating_mul(1000))
        .max()
        .unwrap_or(i64::from(wrendns_config::dhcp::LEASE_DEFAULT_SECS) * 1000);
    let cfg_mclt = cfg
        .pool
        .iter()
        .map(|p| i64::from(p.mclt_secs).saturating_mul(1000))
        .max()
        .unwrap_or(i64::from(wrendns_config::dhcp::MCLT_DEFAULT_SECS) * 1000);
    let mclt = {
        #[cfg(feature = "e2e")]
        {
            super::e2e_fixture::mclt_override_ms().unwrap_or(cfg_mclt)
        }
        #[cfg(not(feature = "e2e"))]
        {
            cfg_mclt
        }
    };
    let prev_lease = cfg
        .pool
        .iter()
        .filter_map(|p| p.previous_lease_time_secs)
        .map(|s| i64::from(s).saturating_mul(1000))
        .max();
    let prev_mclt = cfg
        .pool
        .iter()
        .filter_map(|p| p.previous_mclt_secs)
        .map(|s| i64::from(s).saturating_mul(1000))
        .max();
    StartConfig {
        lease,
        mclt,
        prev_lease,
        prev_mclt,
    }
}

/// Opened DHCP persistence and initial pure [`NodeState`] returned by [`open_and_start`].
pub(crate) struct OpenedState {
    pub(crate) store: Option<DhcpStore>,
    pub(crate) node_state: NodeState,
    pub(crate) rows: Vec<LeaseRow>,
    pub(crate) reuse: BTreeMap<Ipv4Addr, BootMs>,
    pub(crate) names: BTreeMap<Ipv4Addr, String>,
    pub(crate) held_heads: BTreeMap<Gen, u64>,
    pub(crate) record: Option<NodeRecord>,
    pub(crate) store_unreadable: bool,
    pub(crate) store_intact: bool,
}

#[cfg(test)]
pub(crate) fn open_and_start(
    data_dir: &Path,
    cfg: &DhcpConfig,
    privacy_level: u8,
    now: BootMs,
) -> OpenedState {
    open_and_start_in(data_dir, None, 0, cfg, privacy_level, now)
}

#[allow(clippy::too_many_lines)] // ordered start-up sequence: store, record, boot-clock rewrite, initial publish
pub(crate) fn open_and_start_in(
    data_dir: &Path,
    cluster_dir: Option<&Path>,
    node_id: NodeId,
    cfg: &DhcpConfig,
    privacy_level: u8,
    now: BootMs,
) -> OpenedState {
    let paths = DhcpPaths::in_dirs(data_dir, cluster_dir);
    let evidence = paths.evidence();
    let rec_file = paths.record_file();
    let settle_file = paths.settle_file();
    let marker_file = paths.marker_file();

    let (
        mut store,
        store_read,
        mut rows,
        mut reuse,
        mut names,
        mut held_heads,
        mut store_unreadable,
    ) = match DhcpStore::open(&paths.store, privacy_level) {
        Ok((s, Opened::Created)) => (
            Some(s),
            StoreRead::Absent,
            Vec::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            false,
        ),
        Ok((s, Opened::Existing)) => match s.load() {
            Ok(loaded) => {
                let mut chain = loaded.chain;
                let (cur, mut cur_n) = match chain.pop() {
                    Some(last) => (last.g, last.end_n),
                    None => (
                        Gen {
                            owner: node_id,
                            id: 0,
                        },
                        0,
                    ),
                };
                if let Some(&h) = loaded.held_heads.get(&cur) {
                    cur_n = cur_n.max(h);
                }
                for row in &loaded.rows {
                    if row.stamp.g == cur {
                        cur_n = cur_n.max(row.stamp.n);
                    }
                }
                let starts = u32::try_from(chain.len().saturating_add(1)).unwrap_or(u32::MAX);
                let gens = GenState {
                    cur,
                    cur_n,
                    starts,
                    chain,
                };
                let mark = loaded.mark.unwrap_or(now);
                let read = StoreRead::Present(StoredStore {
                    gens,
                    waits: loaded.waits,
                    mark,
                });
                (
                    Some(s),
                    read,
                    loaded.rows,
                    loaded.reuse,
                    loaded.names,
                    loaded.held_heads,
                    false,
                )
            }
            Err(e) => {
                tracing::warn!(error = %e, "DHCP lease store load failed; treating as unreadable");
                (
                    None,
                    StoreRead::Unreadable,
                    Vec::new(),
                    BTreeMap::new(),
                    BTreeMap::new(),
                    BTreeMap::new(),
                    true,
                )
            }
        },
        Err(DhcpStoreError::Unreadable(msg)) => {
            tracing::warn!(error = %msg, "DHCP lease store unreadable; waiting Wl");
            (
                None,
                StoreRead::Unreadable,
                Vec::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                true,
            )
        }
        Err(e) => {
            tracing::warn!(error = %e, "DHCP lease store open failed; running without store");
            (
                None,
                StoreRead::Unreadable,
                Vec::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                true,
            )
        }
    };

    let (record_read, rec_mark, rec_lease_win, rec_mclt_win, mut record_opt) = match rec_file.read()
    {
        Ok(Some(rr)) => {
            let lw: Vec<(DurMs, BootMs)> = rr
                .record
                .l_win
                .iter()
                .map(|(v, d)| (*v, rr.mark.plus(*d)))
                .collect();
            let mw: Vec<(DurMs, BootMs)> = rr
                .record
                .mclt_win
                .iter()
                .map(|(v, d)| (*v, rr.mark.plus(*d)))
                .collect();
            let rec = rr.record;
            (
                RulesRecordRead::Present(Box::new(rec.clone())),
                Some(rr.mark),
                lw,
                mw,
                Some(rec),
            )
        }
        Ok(None) => (RulesRecordRead::Absent, None, Vec::new(), Vec::new(), None),
        Err(e) => {
            tracing::warn!(error = %e, "DHCP record file unreadable");
            (
                RulesRecordRead::Unreadable,
                None,
                Vec::new(),
                Vec::new(),
                None,
            )
        }
    };

    let (settle_until, settle_mark) = match settle_file.read_with_mark() {
        Ok(Some((u, m))) => (Some(u), Some(m)),
        Ok(None) => (None, None),
        Err(e) => {
            tracing::warn!(error = %e, "DHCP settle file unreadable");
            (None, None)
        }
    };

    let side_mark = match (rec_mark, settle_mark) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, None) => a,
        (None, b) => b,
    };

    let fresh_gen: u32 = rand::random();
    let cfg_start = start_config_of(cfg);
    let mut started = start(StartInput {
        node: node_id,
        now,
        fresh_gen,
        store: store_read,
        record: record_read,
        beside: Beside {
            marker: evidence.marker,
            restore_note: evidence.restore_note,
            settle_until,
            mark: side_mark,
            mclt_windows: rec_mclt_win,
            lease_windows: rec_lease_win,
        },
        config: cfg_start,
    });
    let store_intact = !store_unreadable
        && !started.effects.iter().any(|e| {
            matches!(
                e,
                Effect::StartWait {
                    cause: wrendns_dhcp::types::WaitCause::StoreLost
                        | wrendns_dhcp::types::WaitCause::StoreUnreadable
                        | wrendns_dhcp::types::WaitCause::StoreRestored
                        | wrendns_dhcp::types::WaitCause::Older(_),
                    ..
                }
            )
        });
    if cluster_dir.is_some() {
        // REQ: CLU-903 (rule 6) — in a cluster, `checked` starts false until settled peers confirm.
        started.state.checked = false;
    }

    if store.is_none() && started.effects.contains(&Effect::CreateStore) {
        // Recreate an unreadable store cleanly so waits and chain can be persisted.
        let _ = std::fs::remove_file(&paths.store);
        if let Ok((s, _)) = DhcpStore::open(&paths.store, privacy_level) {
            store = Some(s);
            rows.clear();
            reuse.clear();
            names.clear();
            store_unreadable = false;
        }
    }

    if let Some(s) = store.as_mut() {
        if started
            .effects
            .iter()
            .any(|e| matches!(e, Effect::RewriteTimes { .. }))
            && let Err(e) = s.rewrite_boot_clock(now, Some(&rec_file), Some(&settle_file))
        {
            tracing::warn!(error = %e, "DHCP boot-clock rewrite failed");
        }
        apply_effects(
            s,
            &started.state,
            &started.effects,
            &paths,
            &rec_file,
            &settle_file,
            &marker_file,
            now,
        );
        if let Ok(loaded) = s.load() {
            rows = loaded.rows;
            reuse = loaded.reuse;
            names = loaded.names;
            held_heads = loaded.held_heads;
        }
    } else {
        for fx in &started.effects {
            if matches!(fx, Effect::ConsumeFirstStartMarker) {
                let _ = marker_file.consume();
            } else if matches!(fx, Effect::ConsumeRestoreNote) {
                let _ = paths.clear_restore_note();
            }
        }
    }

    if record_opt.is_none() && cluster_dir.is_none() {
        record_opt = Some(NodeRecord::single(
            node_id,
            1,
            cfg_start.mclt,
            cfg_start.lease,
        ));
    }

    OpenedState {
        store,
        node_state: started.state,
        rows,
        reuse,
        names,
        held_heads,
        record: record_opt,
        store_unreadable,
        store_intact,
    }
}

/// Encodes `gens.chain` followed by `gens.cur` as the final entry so restart loads the prior
/// run's current generation and pushes it onto the chain without losing `cur`.
pub(crate) fn chain_to_store(gens: &GenState) -> Vec<wrendns_dhcp::types::ChainEntry> {
    let mut out = Vec::with_capacity(gens.chain.len().saturating_add(1));
    out.extend(gens.chain.iter().copied());
    out.push(wrendns_dhcp::types::ChainEntry {
        g: gens.cur,
        end_n: gens.cur_n,
        superseded: false,
        placeholder: false,
    });
    out
}

#[allow(clippy::too_many_arguments)]
fn apply_effects(
    store: &mut DhcpStore,
    state: &NodeState,
    effects: &[Effect],
    paths: &DhcpPaths,
    rec_file: &RecordFile,
    settle_file: &SettleFile,
    marker_file: &wrendns_store::dhcp::Marker,
    now: BootMs,
) {
    let mut batch = Batch::default();
    let mut need_commit = false;
    let mut write_mark = None;

    for fx in effects {
        match fx {
            Effect::WriteMark(m) => {
                write_mark = Some(*m);
            }
            Effect::ConsumeFirstStartMarker => {
                if let Err(e) = marker_file.consume() {
                    tracing::warn!(error = %e, "DHCP first-start marker consume failed");
                }
            }
            Effect::ConsumeRestoreNote => {
                if let Err(e) = paths.clear_restore_note() {
                    tracing::warn!(error = %e, "DHCP restore note clear failed");
                }
            }
            Effect::StartWait { cause, until } => {
                batch.waits.push(wrendns_dhcp::types::Wait {
                    cause: *cause,
                    until: *until,
                    watch: None,
                });
                need_commit = true;
            }
            Effect::RaiseSettle(until) => {
                if let Err(e) = settle_file.write(*until, now) {
                    tracing::warn!(error = %e, "DHCP settle file write failed");
                }
            }
            Effect::WriteGenerations => {
                batch.chain = chain_to_store(&state.gens);
                need_commit = true;
            }
            Effect::StoreFoundOlder { g, n } => {
                tracing::warn!(
                    owner = g.owner,
                    id = g.id,
                    n,
                    "DHCP lease store is older than its own record; waiting Wl"
                );
                batch.observations.push(StoreObservation {
                    at: now,
                    kind: "store_older".to_owned(),
                    detail: format!("gen={}:{} n={n}", g.owner, g.id),
                });
                need_commit = true;
            }
            Effect::WaitsEndedEarly(ended) => {
                for w in ended {
                    batch.waits_ended.push(w.cause);
                }
                need_commit = true;
            }
            Effect::PersistWaits => {
                batch.waits.clone_from(&state.book.waits);
                need_commit = true;
            }
            Effect::RewriteTimes { .. } | Effect::CreateStore => {}
        }
    }

    if need_commit && let Err(e) = store.commit(&batch, None) {
        tracing::warn!(error = %e, "DHCP store commit failed");
    }
    if let Some(m) = write_mark
        && let Err(e) = store.write_mark(m, Some(rec_file), Some(settle_file))
    {
        tracing::warn!(error = %e, "DHCP boot-clock mark write failed");
    }
}

/// Per-pool serving and guard-recheck state owned by the DHCP thread.
#[derive(Default)]
struct ServingState {
    requested: BTreeSet<String>,
    active: BTreeSet<String>,
    held_back: BTreeMap<String, HeldBack>,
    renewed_in_wait: BTreeMap<String, u32>,
    router_nets: Vec<crate::routers::Network>,
    takeover_checked: BTreeSet<String>,
}

/// Mutable state owned exclusively by the `wrendns-dhcp` thread.
struct ThreadCtx {
    args: ThreadArgs,
    paths: DhcpPaths,
    rec_file: RecordFile,
    settle_file: SettleFile,
    marker_file: wrendns_store::dhcp::Marker,
    pools: Vec<PoolDef>,
    opened: OpenedState,
    book: LeaseBook,
    obs: ObserveState,
    serving: ServingState,
    gate: WriteGate,
    pending: PendingCommit,
    sock: Option<ModeSocket>,
    cached_ifaces: Vec<Ipv4Interface>,
    cached_own_ips: Vec<Ipv4Addr>,
    /// Own IPv4 addresses plus eligible cluster members' advertised IPv4 addresses (excluded from
    /// foreign-server detection so cluster peers never flag each other as rogue DHCP servers).
    cached_known_server_ips: Vec<Ipv4Addr>,
    last_publish: BootMs,
    last_preview: BootMs,
    /// Earliest boot-clock expiry among currently published active leases (for 1 s expiry eviction).
    next_expiry: Option<BootMs>,
    /// Cluster DHCP replication engine (present only when running in a cluster).
    cluster_dhcp: Option<ClusterDhcp>,
}

impl ThreadCtx {
    fn refresh_net_info(&mut self) {
        self.cached_ifaces = wrendns_net::ipv4_interfaces().unwrap_or_default();
        self.cached_own_ips = (self.args.feeds.own_ips)();
        self.cached_known_server_ips =
            known_cluster_server_ips(&self.cached_own_ips, self.args.feeds.cluster.as_deref());
    }

    fn publish_leases(&mut self, now: BootMs) {
        self.opened.rows = self.book.rows.values().cloned().collect();
        self.args.leases.store(Arc::new(LeaseSnapshot {
            rows: self.opened.rows.clone(),
            names: self.opened.names.clone(),
            node_name: self.args.node_name.clone(),
        }));
        let unix = u64::try_from(unix_now()).unwrap_or(0);
        let (active, next_expiry) = super::active_devices_leases(
            &self.opened.rows,
            &self.opened.names,
            &self.args.cfg.reservation,
            &self.args.node_name,
            self.args.privacy_level,
            now,
            unix,
        );
        self.next_expiry = next_expiry;
        if let Some(sink) = &self.args.feeds.lease_sink {
            sink.store(Arc::new(active));
        }
        if let Some(notify) = &self.args.feeds.lease_notify {
            notify.notify_one();
        }
    }

    fn publish(&mut self, now: BootMs) {
        let sock_serving = self.sock.as_ref().is_some_and(ModeSocket::is_serving);
        let status = build_status(
            &self.pools,
            &self.opened.rows,
            &self.opened.node_state,
            &self.obs,
            &self.serving,
            sock_serving,
            self.opened.store_unreadable,
            now,
        );
        crate::api_backend::dhcp_handle().set_status(status);
        self.args.observations.store(Arc::new(self.obs.snapshot()));
        metrics::set_serving_held_back(self.serving.held_back.keys().cloned().collect());
        self.publish_cluster(now);
        self.last_publish = now;
    }

    fn publish_cluster(&self, now: BootMs) {
        let Some(cd) = self.cluster_dhcp.as_ref() else {
            return;
        };
        let serving_requested = !self.serving.requested.is_empty();
        let serving_active = self.sock.as_ref().is_some_and(ModeSocket::is_serving)
            && !self.serving.active.is_empty();
        let unix = u64::try_from(unix_now()).unwrap_or(0);
        let snap = cd.snapshot(
            &self.args.cfg,
            &self.opened.node_state,
            !self.opened.store_unreadable && self.opened.store.is_some(),
            serving_requested,
            serving_active,
            now,
            unix,
        );
        metrics::set_cluster_metrics(
            true,
            snap.store_unchecked,
            snap.no_right,
            snap.peer_lag_secs.clone(),
        );
        self.args.cluster_snap.store(Arc::new(snap));
    }

    fn publish_throttled(&mut self, now: BootMs) {
        if now.since(self.last_publish) >= PUBLISH_MIN_INTERVAL_MS {
            self.publish(now);
        }
    }

    fn apply_hostname_effects(&mut self, effects: &[LeaseEffect]) {
        if self.args.privacy_level >= 2 {
            return;
        }
        for fx in effects {
            if let LeaseEffect::SetHostname { addr, name } = fx {
                match name {
                    Some(n) => {
                        self.opened.names.insert(*addr, n.clone());
                    }
                    None => {
                        self.opened.names.remove(addr);
                    }
                }
            }
        }
    }

    #[cfg(test)]
    fn record_commit_thread(&self) {
        if let Ok(mut g) = self.args.commit_thread.lock() {
            *g = std::thread::current().name().map(str::to_owned);
        }
    }

    #[cfg(not(test))]
    fn record_commit_thread(&self) {
        let _ = self;
    }

    async fn flush_pending(&mut self, now: BootMs) {
        if self.pending.is_empty() {
            return;
        }
        let lease_changes = self.pending.has_lease_changes();
        let committed_rows = self.pending.pending_rows().to_vec();
        match self.pending.flush(
            self.opened.store.as_mut(),
            &self.rec_file,
            self.opened.record.as_ref(),
            now,
        ) {
            Ok(replies) => {
                self.record_commit_thread();
                if lease_changes {
                    self.publish_leases(now);
                }
                if !committed_rows.is_empty()
                    && let Some(cd) = self.cluster_dhcp.as_mut()
                {
                    cd.on_local_commit(
                        &committed_rows,
                        &self.book,
                        &self.opened.names,
                        &self.opened.node_state,
                        self.args.privacy_level,
                        !self.opened.store_unreadable && self.opened.store.is_some(),
                        now,
                    );
                }
                if let Some(ref s) = self.sock
                    && s.is_serving()
                {
                    let send_now = boot_now();
                    for rep in replies {
                        // REQ: CLU-903 (T51.7, rule 3(b)) — re-read the elector's lease snapshot
                        // and cluster contact right before transmitting, AFTER SQLite commit.
                        if let Some(cd) = self.cluster_dhcp.as_ref()
                            && !cd.can_send_reply(
                                &self.opened.node_state,
                                rep.requires_right,
                                send_now,
                            )
                        {
                            tracing::warn!(
                                dest = %rep.dest,
                                requires_right = rep.requires_right,
                                "DHCP cluster contact/right lost before send; dropped reply"
                            );
                            continue;
                        }
                        if let Err(e) = s
                            .send_reply(&rep.payload, rep.dest, rep.src_ip, rep.ifindex)
                            .await
                        {
                            tracing::warn!(
                                error = %e,
                                dest = %rep.dest,
                                src = %rep.src_ip,
                                "DHCP reply send failed"
                            );
                        }
                    }
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "DHCP store commit failed; dropped uncommitted replies");
            }
        }
    }

    /// Re-runs S2-D2's pure `switch_on_check` inside the thread for every pool with serving
    /// requested. Promotes the socket ONLY if the guard allows it; otherwise keeps listen-only
    /// with `serving.held_back` populated (driving `wrendns_dhcp_serving_held_back`).
    fn reconcile_serving(&mut self, now: BootMs) {
        self.serving.held_back.clear();
        // REQ: CLU-903, CLU-010 (T51.6 AC4, T51.7 AC5; ADR-1132 decision 2a) — refuse cluster
        // serving if any member lacks `Feature::DhcpReplication` OR if a multi-node cluster has
        // fewer than 3 voters (manual pair with no witness). Clusters with >= 3 voters serve under
        // rules 1-9.
        if let Some(c) = self.args.feeds.cluster.as_deref()
            && serving_refusal_reason_for_resume(c, self.opened.record.as_ref()).is_some()
        {
            for pool_name in &self.serving.requested {
                self.serving
                    .held_back
                    .insert(pool_name.clone(), HeldBack::NotActive);
            }
            self.serving.active.clear();
            if let Some(s) = self.sock.take() {
                self.sock = Some(s.switch_to_listen());
            }
            return;
        }
        if self.obs.bind_error().is_some() || self.opened.store_unreadable {
            for pool_name in &self.serving.requested {
                self.serving
                    .held_back
                    .insert(pool_name.clone(), HeldBack::Unreadable);
            }
            self.serving.active.clear();
            if let Some(s) = self.sock.take() {
                self.sock = Some(s.switch_to_listen());
            }
            return;
        }

        let pool_names: Vec<String> = self.pools.iter().map(|p| p.name.clone()).collect();
        for name in pool_names {
            if !self.serving.requested.contains(&name) {
                self.serving.active.remove(&name);
                continue;
            }
            if self.serving.active.contains(&name) {
                continue;
            }
            match serve::recheck_serving_guard(
                &self.args.cfg,
                &name,
                &self.opened.node_state,
                &self.obs,
                &self.serving.router_nets,
                &self.args.feeds.unifi_routers,
                now,
            ) {
                SwitchOnOutcome::Allowed { .. } => {
                    self.serving.active.insert(name.clone());
                    // REQ: CLU-903 (AC11) - taking over a pool with observed foreign leases
                    // starts Wl so no new address is handed out until existing clients rebind.
                    if self.serving.takeover_checked.insert(name.clone())
                        && self.obs.has_claims_for(&name)
                    {
                        let fx = begin_takeover(&mut self.opened.node_state, now);
                        if let Some(s) = self.opened.store.as_mut() {
                            apply_effects(
                                s,
                                &self.opened.node_state,
                                &fx,
                                &self.paths,
                                &self.rec_file,
                                &self.settle_file,
                                &self.marker_file,
                                now,
                            );
                        }
                    }
                }
                SwitchOnOutcome::Refused(reasons) => {
                    self.serving.active.remove(&name);
                    self.serving
                        .held_back
                        .insert(name, serve::refusal_to_held_back(&reasons));
                }
            }
        }

        if !self.serving.active.is_empty() {
            if let Some(s) = self.sock.take() {
                match s.switch_to_serving() {
                    Ok(promoted) => self.sock = Some(promoted),
                    Err(e) => {
                        tracing::warn!(error = %e, "DHCP socket broadcast enable failed; staying listen-only");
                        self.serving.active.clear();
                        for pool_name in &self.serving.requested {
                            self.serving
                                .held_back
                                .insert(pool_name.clone(), HeldBack::Unreadable);
                        }
                    }
                }
            }
        } else if let Some(s) = self.sock.take() {
            self.sock = Some(s.switch_to_listen());
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_packet(&mut self, slice: &[u8], local: Option<LocalAddr>, now: BootMs) {
        let Ok(pkt) = parse(slice) else {
            return;
        };
        let incoming_dst = local.and_then(|l| match l.ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        });
        let incoming_ifindex = local.map(|l| l.ifindex);

        let matched_idx = serve::select_pool(
            &pkt,
            &self.pools,
            incoming_dst,
            &self.cached_ifaces,
            incoming_ifindex,
        )
        .map(|(idx, _)| idx);
        let sock_serving = self.sock.as_ref().is_some_and(ModeSocket::is_serving);

        let is_active_serving = sock_serving
            && matched_idx
                .and_then(|idx| self.pools.get(idx))
                .is_some_and(|p| self.serving.active.contains(&p.name));

        if is_active_serving && let Some(pool_idx) = matched_idx {
            let outcome = if let Some(pool_def) = self.pools.get(pool_idx) {
                // REQ: OPS-905 - foreign servers observed while serving keep raising
                // `wrendns_dhcp_other_server_seen` (`DHCPOtherServerSeen`).
                if pkt.msg_type == MessageType::Request
                    && let Some(sid) = pkt.server_id
                    && !sid.is_unspecified()
                    && !self.cached_known_server_ips.contains(&sid)
                    && self.obs.note_server(&pool_def.name, sid, now)
                {
                    let detail = if self.args.privacy_level >= 2 {
                        String::new()
                    } else {
                        format!("pool={} server={sid}", pool_def.name)
                    };
                    self.pending.push_observations(vec![StoreObservation {
                        at: now,
                        kind: "other_server".to_owned(),
                        detail,
                    }]);
                }
                if pkt.msg_type == MessageType::Decline
                    && let Some(ip) = pkt.requested.filter(|a| !a.is_unspecified())
                {
                    let _ = self.obs.insert_conflict(ConflictRecord {
                        pool: pool_def.name.clone(),
                        ip,
                        source: "decline".to_owned(),
                        mac: Some(pkt.mac_text()),
                        last_seen: now,
                    });
                }

                if let Some((server_ip, out_ifindex)) = serve::select_server_ip(
                    pool_def,
                    &self.cached_ifaces,
                    &self.cached_own_ips,
                    incoming_ifindex,
                    incoming_dst,
                ) && let Some(pool_cfg) = self.args.cfg.pool.get(pool_idx)
                {
                    let store_ok = !self.opened.store_unreadable && self.opened.store.is_some();
                    let cd_ref = self.cluster_dhcp.as_ref();
                    let cluster_ctx = cd_ref.map(|cd| {
                        self.book.epoch = cd.current_epoch();
                        cd.lease_context(&self.opened.node_state, store_ok, now)
                    });
                    let outcome = serve::process_serving_packet(
                        &mut self.opened.node_state,
                        &mut self.book,
                        &mut self.gate,
                        pool_def,
                        pool_cfg,
                        server_ip,
                        out_ifindex,
                        &pkt,
                        incoming_dst,
                        self.args.privacy_level,
                        DHCP_CLIENT_PORT,
                        DHCP_SERVER_PORT,
                        cluster_ctx,
                        |row| cd_ref.and_then(|cd| cd.back_bound_for(row)),
                        now,
                    );
                    if outcome.unanswered {
                        self.obs.bump_unanswered(&pool_def.name);
                    }
                    if outcome.renewed_in_wait {
                        let c = self
                            .serving
                            .renewed_in_wait
                            .entry(pool_def.name.clone())
                            .or_insert(0);
                        *c = c.saturating_add(1);
                    }
                    Some(outcome)
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(outcome) = outcome {
                if let Some(rep) = outcome.immediate_reply {
                    let allow_send = self.cluster_dhcp.as_ref().is_none_or(|cd| {
                        cd.can_send_reply(&self.opened.node_state, rep.requires_right, boot_now())
                    });
                    if allow_send
                        && let Some(ref s) = self.sock
                        && let Err(e) = s
                            .send_reply(&rep.payload, rep.dest, rep.src_ip, rep.ifindex)
                            .await
                    {
                        tracing::warn!(
                            error = %e,
                            dest = %rep.dest,
                            src = %rep.src_ip,
                            "DHCP immediate reply send failed"
                        );
                    }
                }
                if !outcome.effects.is_empty() || outcome.queued_reply.is_some() {
                    self.apply_hostname_effects(&outcome.effects);
                    self.pending.push_effects(
                        &outcome.effects,
                        self.opened.record.as_mut(),
                        self.args.privacy_level,
                        now,
                    );
                    if let Some(rep) = outcome.queued_reply {
                        self.pending.push_reply(rep);
                    }
                    if self.pending.should_flush_now() {
                        self.flush_pending(now).await;
                    }
                }
            }
            self.publish_throttled(now);
            return;
        }

        // Listen-only path: never transmits; observes foreign servers/claims/declines and records
        // exact "what WrenDNS would have done" through read-only rule evaluation (throttled under
        // floods so `LeaseBook` cloning and snapshot publishing never starve DNS).
        let want_preview = now.since(self.last_preview) >= PREVIEW_MIN_INTERVAL_MS;
        let new_obs = observe_packet_with_preview(
            &pkt,
            &self.cached_known_server_ips,
            &self.pools,
            &mut self.obs,
            now,
            self.args.privacy_level,
            want_preview,
        );
        if want_preview {
            self.last_preview = now;
            if let Some(pool_idx) = matched_idx
                && let Some(pool_def) = self.pools.get(pool_idx)
            {
                let eval_ip = serve::select_server_ip(
                    pool_def,
                    &self.cached_ifaces,
                    &self.cached_own_ips,
                    incoming_ifindex,
                    incoming_dst,
                )
                .map_or(Ipv4Addr::UNSPECIFIED, |(ip, _)| ip);
                if let Some(whd) = serve::evaluate_listen_only(
                    &self.opened.node_state,
                    &self.book,
                    pool_def,
                    eval_ip,
                    &pkt,
                    incoming_dst,
                    self.args.privacy_level,
                    now,
                ) {
                    self.obs.refine_would_have_done(whd);
                }
            }
        }
        if !new_obs.is_empty() {
            self.pending.push_observations(new_obs);
        }
        self.publish_throttled(now);
    }

    #[allow(clippy::too_many_lines)]
    async fn run_passive_scan(&mut self, now: BootMs) {
        const USABLE_NEIGH: [u16; 4] = [0x02, 0x04, 0x08, 0x10];
        let active = active_lease_holders(&self.opened.rows, now);
        let mut new_obs = Vec::new();
        let mut conflicts: Vec<(String, Ipv4Addr, Option<[u8; 6]>, &'static str)> = Vec::new();

        if let Ok(neigh) = wrendns_net::neighbors() {
            let ifnames = crate::discovery::sources::ifindex_names(Path::new("/sys/class/net"));
            new_obs.extend(observe_neighbors(
                &neigh,
                &ifnames,
                &self.pools,
                &active,
                &mut self.obs,
                now,
                self.args.privacy_level,
            ));
            for n in &neigh {
                if USABLE_NEIGH.contains(&n.state)
                    && let IpAddr::V4(ip) = n.ip
                    && n.mac != [0; 6]
                    && !probe::is_probe_mac(n.mac)
                    && let Some(ifname) = ifnames.get(&n.ifindex)
                    && !crate::discovery::sources::is_container_or_overlay(ifname)
                    && let Some(p) = self.pools.iter().find(|p| p.in_dynamic_range(ip))
                {
                    conflicts.push((p.name.clone(), ip, Some(n.mac), "neighbour"));
                }
            }
        }

        let now_unix = unix_now();
        let fetch_dns = || (self.args.feeds.dns_clients)(now_unix);
        let dns_obs = observe_dns_clients(
            self.args.privacy_level,
            &fetch_dns,
            &self.pools,
            &active,
            &mut self.obs,
            now,
        );
        if !dns_obs.is_empty() && self.args.privacy_level < 2 {
            for c in &self.obs.snapshot().conflicts {
                if c.source == "dns_client" {
                    conflicts.push((c.pool.clone(), c.ip, None, "dns-client"));
                }
            }
        }
        new_obs.extend(dns_obs);

        // Feed passive conflicts into S2-D2's pure `observe_conflict` -> ABANDONED transition.
        let mut conflict_fx = Vec::new();
        for (pool_name, ip, seen_mac, source) in conflicts {
            if let Some(pool) = self.pools.iter().find(|p| p.name == pool_name) {
                conflict_fx.extend(observe_conflict(
                    &mut self.opened.node_state,
                    &mut self.book,
                    pool,
                    ip,
                    seen_mac,
                    source,
                    now,
                ));
            }
        }
        if !conflict_fx.is_empty() {
            self.apply_hostname_effects(&conflict_fx);
            self.pending.push_effects(
                &conflict_fx,
                self.opened.record.as_mut(),
                self.args.privacy_level,
                now,
            );
        }
        if !new_obs.is_empty() {
            self.pending.push_observations(new_obs);
        }
        if !self.pending.is_empty() {
            self.flush_pending(now).await;
        }

        let (mut router_nets, mut unifi_unreadable) = (self.args.feeds.router_networks)();
        if let Some(c) = self.args.feeds.cluster.as_deref()
            && !c.is_primary()
        {
            if let Some((primary_nets, statuses, net_unreadable)) =
                crate::federated::primary_router_networks(c).await
            {
                for net in primary_nets {
                    if !router_nets
                        .iter()
                        .any(|r| r.subnet == net.subnet && r.prefix == net.prefix)
                    {
                        router_nets.push(net);
                    }
                }
                if !self.args.feeds.unifi_routers.is_empty() {
                    unifi_unreadable = self.args.feeds.unifi_routers.iter().any(|name| {
                        net_unreadable.iter().any(|u| u == name)
                            || statuses
                                .iter()
                                .find(|(n, _)| n == name)
                                .is_none_or(|(_, st)| {
                                    st.state == "failing"
                                        || st.state == "waiting"
                                        || st.error.is_some()
                                })
                    });
                }
            } else if !self.args.feeds.unifi_routers.is_empty() {
                unifi_unreadable = true;
            }
        }
        self.obs.set_unifi_unreadable(unifi_unreadable);
        self.obs
            .set_router_overlaps(observe_router_overlaps(&self.pools, &router_nets));
        self.serving.router_nets = router_nets;
    }

    async fn handle_command(&mut self, cmd: Command) -> bool {
        let now = boot_now();
        match cmd {
            Command::Stop => {
                self.flush_pending(now).await;
                return false;
            }
            Command::StoreRestored => {
                self.flush_pending(now).await;
                let state = std::mem::replace(&mut self.opened.node_state, dummy_node_state(now));
                let (next_state, fx) = step(state, Event::StoreRestored, now);
                self.opened.node_state = next_state;
                if let Some(s) = self.opened.store.as_mut() {
                    apply_effects(
                        s,
                        &self.opened.node_state,
                        &fx,
                        &self.paths,
                        &self.rec_file,
                        &self.settle_file,
                        &self.marker_file,
                        now,
                    );
                }
                self.publish(now);
            }
            Command::EndWait => {
                self.flush_pending(now).await;
                let state = std::mem::replace(&mut self.opened.node_state, dummy_node_state(now));
                let (next_state, fx) = step(state, Event::EndWaitEarly, now);
                self.opened.node_state = next_state;
                if let Some(s) = self.opened.store.as_mut() {
                    apply_effects(
                        s,
                        &self.opened.node_state,
                        &fx,
                        &self.paths,
                        &self.rec_file,
                        &self.settle_file,
                        &self.marker_file,
                        now,
                    );
                }
                if !self.opened.node_state.book.any_running(now) {
                    self.serving.renewed_in_wait.clear();
                }
                self.publish(now);
            }
            Command::SetServing { pool, on } => {
                self.flush_pending(now).await;
                self.refresh_net_info();
                let targets: Vec<String> = if pool == "*" {
                    self.pools.iter().map(|p| p.name.clone()).collect()
                } else {
                    vec![pool]
                };
                if on {
                    for name in targets {
                        self.serving.requested.insert(name);
                    }
                } else {
                    for name in targets {
                        self.serving.requested.remove(&name);
                        self.serving.active.remove(&name);
                        self.serving.held_back.remove(&name);
                    }
                }
                self.reconcile_serving(now);
                self.publish(now);
            }
            Command::Release { addr } => {
                self.flush_pending(now).await;
                let fx = admin_reset(&mut self.opened.node_state, &mut self.book, addr, now);
                if !fx.is_empty() {
                    self.pending.push_effects(
                        &fx,
                        self.opened.record.as_mut(),
                        self.args.privacy_level,
                        now,
                    );
                    self.flush_pending(now).await;
                    self.publish(now);
                }
            }
        }
        true
    }

    fn apply_cluster_event(&mut self, ev: InboundDhcp, now: BootMs) {
        let Some(mut cd) = self.cluster_dhcp.take() else {
            return;
        };
        let store_ok = !self.opened.store_unreadable && self.opened.store.is_some();
        let leases_changed = match ev {
            InboundDhcp::PeerConnected { peer } => {
                cd.on_peer_connected(&peer, &self.opened.node_state, store_ok, now);
                false
            }
            InboundDhcp::Frame { peer, frame } => {
                let mut acx = ApplyCtx {
                    store: self.opened.store.as_mut(),
                    rec_file: &self.rec_file,
                    settle_file: &self.settle_file,
                    node_state: &mut self.opened.node_state,
                    book: &mut self.book,
                    names: &mut self.opened.names,
                    record_opt: &mut self.opened.record,
                    cfg: &self.args.cfg,
                    privacy_level: self.args.privacy_level,
                    store_ok,
                    leases_changed: false,
                };
                cd.on_frame(&peer, &frame, &mut acx, now);
                acx.leases_changed
            }
        };
        self.cluster_dhcp = Some(cd);
        if leases_changed {
            self.publish_leases(now);
        }
        self.publish(now);
        if let Some(cd) = self.cluster_dhcp.as_mut() {
            cd.notify_completed_removals();
        }
    }

    fn tick_cluster(&mut self, now: BootMs) {
        let Some(mut cd) = self.cluster_dhcp.take() else {
            return;
        };
        let store_ok = !self.opened.store_unreadable && self.opened.store.is_some();
        let mut acx = ApplyCtx {
            store: self.opened.store.as_mut(),
            rec_file: &self.rec_file,
            settle_file: &self.settle_file,
            node_state: &mut self.opened.node_state,
            book: &mut self.book,
            names: &mut self.opened.names,
            record_opt: &mut self.opened.record,
            cfg: &self.args.cfg,
            privacy_level: self.args.privacy_level,
            store_ok,
            leases_changed: false,
        };
        cd.on_tick(&mut acx, now);
        let changed = acx.leases_changed;
        self.book.epoch = cd.current_epoch();
        self.cluster_dhcp = Some(cd);
        self.cached_known_server_ips =
            known_cluster_server_ips(&self.cached_own_ips, self.args.feeds.cluster.as_deref());
        if changed {
            self.publish_leases(now);
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_thread_msg(&mut self, msg: ThreadMsg) -> bool {
        let now = boot_now();
        match msg {
            ThreadMsg::Command(cmd) => return self.handle_command(cmd).await,
            ThreadMsg::CheckNow(press, reply) => {
                self.refresh_net_info();
                let res = probe::run(press, &self.args.node_name, &self.pools).await;
                if let Ok(ref found) = res {
                    let now = boot_now();
                    for srv in &found.servers {
                        if !self.cached_known_server_ips.contains(srv) {
                            let pool_name = self
                                .pools
                                .iter()
                                .find(|p| p.in_network(*srv))
                                .or_else(|| self.pools.first())
                                .map_or_else(|| "*".to_owned(), |p| p.name.clone());
                            let _ = self.obs.insert_server(ServerSeenRecord {
                                pool: pool_name,
                                server: *srv,
                                last_seen: now,
                                count: 1,
                            });
                        }
                    }
                    self.publish(now);
                }
                let _ = reply.send(res);
            }
            ThreadMsg::RequestMemberRemoval { node_id, reply } => {
                let Some(mut cd) = self.cluster_dhcp.take() else {
                    let _ = reply.send(Ok(None));
                    return true;
                };
                let store_ok = !self.opened.store_unreadable && self.opened.store.is_some();
                let mut acx = ApplyCtx {
                    store: self.opened.store.as_mut(),
                    rec_file: &self.rec_file,
                    settle_file: &self.settle_file,
                    node_state: &mut self.opened.node_state,
                    book: &mut self.book,
                    names: &mut self.opened.names,
                    record_opt: &mut self.opened.record,
                    cfg: &self.args.cfg,
                    privacy_level: self.args.privacy_level,
                    store_ok,
                    leases_changed: false,
                };
                let res = cd.request_member_removal(&node_id, &mut acx, now);
                self.cluster_dhcp = Some(cd);
                self.publish(now);
                let _ = reply.send(res);
            }
            ThreadMsg::RemoveByStatement { node_id, reply } => {
                let Some(mut cd) = self.cluster_dhcp.take() else {
                    let _ = reply.send(Err("DHCP is not clustered on this node".to_owned()));
                    return true;
                };
                let store_ok = !self.opened.store_unreadable && self.opened.store.is_some();
                let mut acx = ApplyCtx {
                    store: self.opened.store.as_mut(),
                    rec_file: &self.rec_file,
                    settle_file: &self.settle_file,
                    node_state: &mut self.opened.node_state,
                    book: &mut self.book,
                    names: &mut self.opened.names,
                    record_opt: &mut self.opened.record,
                    cfg: &self.args.cfg,
                    privacy_level: self.args.privacy_level,
                    store_ok,
                    leases_changed: false,
                };
                let res = cd.remove_by_statement(&node_id, &mut acx, now);
                self.cluster_dhcp = Some(cd);
                self.publish(now);
                let _ = reply.send(res);
            }
            ThreadMsg::NewRecord { reply } => {
                let Some(mut cd) = self.cluster_dhcp.take() else {
                    let _ = reply.send(Err("DHCP is not clustered on this node".to_owned()));
                    return true;
                };
                let store_ok = !self.opened.store_unreadable && self.opened.store.is_some();
                let mut acx = ApplyCtx {
                    store: self.opened.store.as_mut(),
                    rec_file: &self.rec_file,
                    settle_file: &self.settle_file,
                    node_state: &mut self.opened.node_state,
                    book: &mut self.book,
                    names: &mut self.opened.names,
                    record_opt: &mut self.opened.record,
                    cfg: &self.args.cfg,
                    privacy_level: self.args.privacy_level,
                    store_ok,
                    leases_changed: false,
                };
                let res = cd.switch_on_new_record(&mut acx, now);
                self.cluster_dhcp = Some(cd);
                self.publish(now);
                let _ = reply.send(res);
            }
            #[cfg(test)]
            ThreadMsg::CommitSyntheticLease {
                mut row,
                hostname,
                reply,
            } => {
                self.opened.node_state.gens.cur_n =
                    self.opened.node_state.gens.cur_n.saturating_add(1);
                let n = self.opened.node_state.gens.cur_n;
                row.stamp = wrendns_dhcp::types::Stamp {
                    g: self.opened.node_state.gens.cur,
                    n,
                };
                row.ord = wrendns_dhcp::types::WriteOrder {
                    epoch: self.book.epoch.max(1),
                    owner: self.opened.node_state.node,
                    seq: self.opened.node_state.gens.starts,
                    n,
                };
                let until = wrendns_dhcp::rules::pull::cluster_reuse_deadline(&row, now);
                self.book.rows.insert(row.addr, row.clone());
                self.book.reuse.insert(row.addr, until);
                let mut fx = vec![
                    LeaseEffect::CommitRow(row.clone()),
                    LeaseEffect::SetReuse {
                        addr: row.addr,
                        until,
                    },
                ];
                if let Some(h) = hostname {
                    fx.push(LeaseEffect::SetHostname {
                        addr: row.addr,
                        name: Some(h),
                    });
                }
                self.apply_hostname_effects(&fx);
                self.pending.push_effects(
                    &fx,
                    self.opened.record.as_mut(),
                    self.args.privacy_level,
                    now,
                );
                self.flush_pending(now).await;
                self.publish(now);
                let _ = reply.send(Ok(()));
            }
        }
        true
    }
}

/// Extracts an IPv4 address from a cluster advertise URL (e.g. `https://192.0.2.10:8443`).
fn parse_advertise_ipv4(url: &str) -> Option<Ipv4Addr> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let authority = rest.split('/').next()?;
    if authority.starts_with('[') {
        return None;
    }
    let host = authority.split(':').next()?;
    host.parse::<Ipv4Addr>().ok()
}

/// Combines this node's own IPv4 addresses with every eligible cluster member's advertised IPv4
/// addresses so peers sharing a LAN never treat each other as foreign DHCP servers.
fn known_cluster_server_ips(
    own_ips: &[Ipv4Addr],
    cluster: Option<&wrendns_cluster::net::Cluster>,
) -> Vec<Ipv4Addr> {
    let mut out = own_ips.to_vec();
    let Some(c) = cluster else {
        return out;
    };
    let removed = c.identity.removed();
    for n in c.identity.registry() {
        if n.witness || n.ephemeral || !n.eligible || removed.contains(&n.node_id) {
            continue;
        }
        for url in &n.advertise {
            if let Some(ip) = parse_advertise_ipv4(url)
                && !out.contains(&ip)
            {
                out.push(ip);
            }
        }
    }
    out
}

fn dummy_node_state(now: BootMs) -> NodeState {
    NodeState {
        node: 0,
        gens: wrendns_dhcp::rules::r#gen::empty(0, 0),
        book: wrendns_dhcp::rules::wait::WaitBook::default(),
        quantities: wrendns_dhcp::rules::node::Quantities::default(),
        last_mark: now,
        listen: wrendns_dhcp::rules::listen::ListenState::begin(now, 0),
        checked: false,
        startup_done: false,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_status(
    pools: &[PoolDef],
    rows: &[LeaseRow],
    node_state: &NodeState,
    obs: &ObserveState,
    serving: &ServingState,
    sock_serving: bool,
    store_unreadable: bool,
    now: BootMs,
) -> Status {
    let wait = node_state.book.longest(now).map(|w| WaitStatus::of(&w));
    let mut out = Vec::with_capacity(pools.len());
    for p in pools {
        let active_count = rows
            .iter()
            .filter(|r| r.is_active(now) && p.in_network(r.addr))
            .count();
        let servers_seen = obs.servers_for(&p.name);
        let conflicts = obs.conflicts_for(&p.name);
        let is_serving = sock_serving && serving.active.contains(&p.name);
        let state = if obs.bind_error().is_some() {
            PoolState::Off
        } else if is_serving {
            PoolState::Serving
        } else {
            PoolState::ListenOnly
        };
        let held_back = if is_serving {
            None
        } else if let Some(reason) = serving.held_back.get(&p.name) {
            Some(*reason)
        } else if obs.bind_error().is_some() || store_unreadable {
            Some(HeldBack::Unreadable)
        } else if !servers_seen.is_empty() {
            Some(HeldBack::OtherServerSeen)
        } else if obs.has_router_overlap(&p.name) {
            Some(HeldBack::UnifiOverlap)
        } else if wait.is_some() {
            Some(HeldBack::Waiting)
        } else if !node_state.listen.minimum_passed(now) {
            Some(HeldBack::MinimumListenOnly {
                until: node_state.listen.minimum_until,
            })
        } else {
            Some(HeldBack::ListenOnlyAtStart)
        };
        out.push(PoolStatus {
            pool: p.name.clone(),
            state,
            range_start: p.range_start,
            range_end: p.range_end,
            usage: PoolUse {
                active: u32::try_from(active_count).unwrap_or(u32::MAX),
                total: pool_total_addresses(p),
            },
            active_node: Some(node_state.node),
            wait,
            asked_unanswered: obs.unanswered_for(&p.name),
            renewed_in_wait: serving.renewed_in_wait.get(&p.name).copied().unwrap_or(0),
            servers_seen,
            conflicts,
            listen_only_since: (!is_serving).then_some(node_state.listen.since),
            held_back,
            unifi_unreadable: obs.unifi_unreadable(),
        });
    }
    Status { pools: out }
}

#[allow(clippy::too_many_lines)]
async fn run_thread(args: ThreadArgs, mut rx: mpsc::Receiver<ThreadMsg>) {
    let cluster_dir = args.feeds.cluster.as_ref().map(|c| c.identity.dir.clone());
    let own_node_id = args
        .feeds
        .cluster
        .as_ref()
        .map_or(0, |c| dhcp_node_id(&c.identity.meta.node_id));
    let paths = DhcpPaths::in_dirs(&args.data_dir, cluster_dir.as_deref());
    let rec_file = paths.record_file();
    let settle_file = paths.settle_file();
    let marker_file = paths.marker_file();

    let pools = pool_defs(&args.cfg);
    let start_now = boot_now();
    let mut opened = open_and_start_in(
        &args.data_dir,
        cluster_dir.as_deref(),
        own_node_id,
        &args.cfg,
        args.privacy_level,
        start_now,
    );
    let epoch_for_book = args.feeds.cluster.as_ref().map_or(1, |c| c.role().1.max(1));
    let book = LeaseBook::from_loaded(opened.rows.clone(), opened.reuse.clone(), epoch_for_book);

    let (cluster_dhcp, mut cluster_in_rx) = if let Some(c) = args.feeds.cluster.clone() {
        let (mut cd, initial_rec, waits_dirty) = ClusterDhcp::new(
            Arc::clone(&c),
            &args.cfg,
            &mut opened.node_state,
            opened.record.clone(),
            opened.held_heads.clone(),
            opened.store_intact,
            start_now,
        );
        if let Some(rec) = initial_rec {
            if let Err(e) = rec_file.write(&rec, start_now) {
                tracing::warn!(error = %e, "DHCP initial serving record write failed");
            }
            opened.record = Some(rec);
        }
        if waits_dirty && let Some(s) = opened.store.as_mut() {
            let mut b = Batch::default();
            b.waits.clone_from(&opened.node_state.book.waits);
            let _ = s.commit(&b, None);
        }
        let (in_tx, in_rx) = mpsc::channel(INBOX_CAP);
        c.set_dhcp_inbox(Some(in_tx));
        let store_ok = !opened.store_unreadable && opened.store.is_some();
        for peer_str in c.reachable_peers() {
            cd.on_peer_connected(&peer_str, &opened.node_state, store_ok, start_now);
        }
        (Some(cd), Some(in_rx))
    } else {
        (None, None)
    };

    args.leases.store(Arc::new(LeaseSnapshot {
        rows: opened.rows.clone(),
        names: opened.names.clone(),
        node_name: args.node_name.clone(),
    }));
    crate::api_backend::dhcp_handle().set_store(Some(Arc::new(SnapshotReader {
        snap: Arc::clone(&args.leases),
    })));

    let mut obs = ObserveState::default();
    #[cfg(feature = "e2e")]
    super::e2e_fixture::apply_env(&mut obs, start_now);

    let sock = match ModeSocket::bind_listen(args.feeds.bind_addr) {
        Ok(s) => {
            if let Ok(local) = match &s {
                ModeSocket::Listen(ls) => ls.local_addr(),
                ModeSocket::Serving(ds) => ds.local_addr(),
            } {
                args.bound_port.store(local.port(), Ordering::Release);
            }
            Some(s)
        }
        Err(e) => {
            tracing::warn!(
                addr = %args.feeds.bind_addr,
                error = %e,
                "DHCP socket bind failed; leaving DHCP off and DNS running"
            );
            obs.set_bind_error(Some(format!(
                "could not bind {}: {e}",
                args.feeds.bind_addr
            )));
            None
        }
    };

    let mut serving = ServingState::default();
    if args.initial_serve {
        for p in &pools {
            serving.requested.insert(p.name.clone());
        }
    }

    let cached_ifaces = wrendns_net::ipv4_interfaces().unwrap_or_default();
    let cached_own_ips = (args.feeds.own_ips)();
    let cached_known_server_ips =
        known_cluster_server_ips(&cached_own_ips, args.feeds.cluster.as_deref());
    let mut ctx = ThreadCtx {
        args,
        paths,
        rec_file,
        settle_file,
        marker_file,
        pools,
        opened,
        book,
        obs,
        serving,
        gate: WriteGate::default(),
        pending: PendingCommit::default(),
        sock,
        cached_ifaces,
        cached_own_ips,
        cached_known_server_ips,
        last_publish: BootMs::new(start_now.0.saturating_sub(PUBLISH_MIN_INTERVAL_MS)),
        last_preview: BootMs::new(start_now.0.saturating_sub(PREVIEW_MIN_INTERVAL_MS)),
        next_expiry: None,
        cluster_dhcp,
    };

    // Publish any active leases recovered from disk into `Pipeline::dhcp_leases` before serving.
    ctx.publish_leases(start_now);

    // Initial passive conflict & router overlap scan, followed by startup guard re-check if
    // serving was requested.
    ctx.run_passive_scan(start_now).await;
    if !ctx.serving.requested.is_empty() {
        ctx.reconcile_serving(start_now);
    }
    ctx.publish(start_now);
    // Allow the very first packet after startup to publish/preview immediately.
    ctx.last_publish = BootMs::new(start_now.0.saturating_sub(PUBLISH_MIN_INTERVAL_MS));
    ctx.last_preview = BootMs::new(start_now.0.saturating_sub(PREVIEW_MIN_INTERVAL_MS));

    let mut tick_iv = tokio::time::interval(Duration::from_secs(1));
    tick_iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut scan_iv = tokio::time::interval(SCAN_EVERY);
    scan_iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let _ = tick_iv.tick().await;
    let _ = scan_iv.tick().await;

    let mut buf = vec![0u8; MAX_PACKET_LEN];
    let mut pace = Pace::default();
    loop {
        let flush_deadline = ctx.pending.flush_deadline();
        tokio::select! {
            recv = recv_opt(pace.rest_until(), ctx.sock.as_ref(), &mut buf) => {
                pace.note(tokio::time::Instant::now());
                if let Some(Ok((n, _src, local))) = recv {
                    let now = boot_now();
                    if let Some(slice) = buf.get(..n) {
                        ctx.handle_packet(slice, local, now).await;
                    }
                }
            }
            () = flush_sleep(flush_deadline) => {
                let now = boot_now();
                ctx.flush_pending(now).await;
                ctx.publish(now);
            }
            ev = recv_cluster_opt(cluster_in_rx.as_mut()) => {
                if let Some(ev) = ev {
                    let now = boot_now();
                    ctx.apply_cluster_event(ev, now);
                }
            }
            _ = tick_iv.tick() => {
                let now = boot_now();
                ctx.refresh_net_info();
                ctx.flush_pending(now).await;
                let state = std::mem::replace(
                    &mut ctx.opened.node_state,
                    dummy_node_state(now),
                );
                let (next_state, fx) = step(state, Event::Tick, now);
                ctx.opened.node_state = next_state;
                if !fx.is_empty()
                    && let Some(s) = ctx.opened.store.as_mut()
                {
                    apply_effects(
                        s,
                        &ctx.opened.node_state,
                        &fx,
                        &ctx.paths,
                        &ctx.rec_file,
                        &ctx.settle_file,
                        &ctx.marker_file,
                        now,
                    );
                    ctx.record_commit_thread();
                }
                ctx.tick_cluster(now);
                if !ctx.opened.node_state.book.any_running(now) {
                    ctx.serving.renewed_in_wait.clear();
                }
                if !ctx.serving.requested.is_empty()
                    && ctx.serving.active.len() < ctx.serving.requested.len()
                {
                    ctx.reconcile_serving(now);
                }
                if ctx.next_expiry.is_some_and(|e| now.0 >= e.0) {
                    ctx.publish_leases(now);
                }
                ctx.publish(now);
            }
            _ = scan_iv.tick() => {
                let now = boot_now();
                ctx.run_passive_scan(now).await;
                if let Some(s) = ctx.opened.store.as_mut()
                    && let Err(e) = s.prune(now)
                {
                    tracing::warn!(error = %e, "DHCP store prune failed");
                }
                if !ctx.serving.requested.is_empty()
                    && ctx.serving.active.len() < ctx.serving.requested.len()
                {
                    ctx.reconcile_serving(now);
                }
                ctx.publish(now);
            }
            msg = rx.recv() => {
                let Some(msg) = msg else {
                    ctx.flush_pending(boot_now()).await;
                    break;
                };
                if !ctx.handle_thread_msg(msg).await {
                    break;
                }
            }
        }
    }

    // Clean shutdown: clear published status, metrics, cluster inbox, and store reader.
    if let Some(cd) = ctx.cluster_dhcp.as_ref() {
        cd.shutdown();
    }
    ctx.args
        .cluster_snap
        .store(Arc::new(DhcpClusterSnapshot::default()));
    metrics::set_cluster_metrics(false, false, false, BTreeMap::new());
    ctx.args.bound_port.store(0, Ordering::Release);
    metrics::set_serving_held_back(BTreeSet::new());
    crate::api_backend::dhcp_handle().set_store(None);
    crate::api_backend::dhcp_handle().set_status(Status::default());
    ctx.args
        .observations
        .store(Arc::new(ObservationSnapshot::default()));
    ctx.args.leases.store(Arc::new(LeaseSnapshot::default()));
    if let Some(sink) = &ctx.args.feeds.lease_sink {
        sink.store(Arc::default());
    }
    if let Some(notify) = &ctx.args.feeds.lease_notify {
        notify.notify_one();
    }
}

/// Waits for the next packet, and before it until `rest_until`.
async fn recv_opt(
    rest_until: Option<tokio::time::Instant>,
    sock: Option<&ModeSocket>,
    buf: &mut [u8],
) -> Option<io::Result<(usize, SocketAddrV4, Option<LocalAddr>)>> {
    if let Some(at) = rest_until {
        tokio::time::sleep_until(at).await;
    }
    match sock {
        Some(s) => Some(s.recv_pktinfo(buf).await),
        None => std::future::pending().await,
    }
}

async fn recv_cluster_opt(rx: Option<&mut mpsc::Receiver<InboundDhcp>>) -> Option<InboundDhcp> {
    match rx {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

async fn flush_sleep(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}
