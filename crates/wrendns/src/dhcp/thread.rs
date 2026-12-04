// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-008, OPS-905, CLU-903, CLU-004 (T51.3 stage 2, ADR-1132) - the DHCP listen-only thread.
//!
//! Runs on its own OS thread (`wrendns-dhcp`) with a current-thread Tokio runtime and
//! `wrendns_net::background_thread()` priority, so slow fsyncs or UDP bursts never touch the DNS
//! query or cluster runtimes.

use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::sync::mpsc;
use wrendns_config::DhcpConfig;
use wrendns_dhcp::control::Command;
use wrendns_dhcp::rules::r#gen::GenState;
use wrendns_dhcp::rules::node::{Effect, Event, NodeState, step};
use wrendns_dhcp::rules::pick::PoolDef;
use wrendns_dhcp::rules::start::{
    Beside, RecordRead as RulesRecordRead, StartConfig, StartInput, StoreRead, StoredStore, start,
};
use wrendns_dhcp::status::{HeldBack, PoolState, PoolStatus, PoolUse, Status, WaitStatus};
use wrendns_dhcp::types::{BootMs, DurMs, Gen, LeaseRow, NodeRecord};
use wrendns_dhcp::wire::{MAX_PACKET_LEN, parse};
use wrendns_store::dhcp::{
    Batch, DhcpPaths, DhcpStore, DhcpStoreError, Observation as StoreObservation, Opened,
    RecordFile, SettleFile,
};

use super::observe::{
    ObservationSnapshot, ObserveState, active_lease_holders, observe_dns_clients,
    observe_neighbors, observe_packet, observe_router_overlaps, pool_defs, pool_total_addresses,
};
use super::socket::ListenSocket;
use super::{ThreadMsg, boot_now, probe};

/// Interval between passive conflict & router-overlap scans.
const SCAN_EVERY: Duration = Duration::from_secs(30);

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
}

/// Inputs required to spawn the DHCP thread.
pub(crate) struct ThreadArgs {
    pub(crate) cfg: DhcpConfig,
    pub(crate) data_dir: PathBuf,
    pub(crate) privacy_level: u8,
    pub(crate) node_name: String,
    pub(crate) feeds: Feeds,
    pub(crate) observations: Arc<ArcSwap<ObservationSnapshot>>,
    pub(crate) leases: Arc<ArcSwap<LeaseSnapshot>>,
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
    let mclt = cfg
        .pool
        .iter()
        .map(|p| i64::from(p.mclt_secs).saturating_mul(1000))
        .max()
        .unwrap_or(i64::from(wrendns_config::dhcp::MCLT_DEFAULT_SECS) * 1000);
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

struct OpenedState {
    store: Option<DhcpStore>,
    node_state: NodeState,
    rows: Vec<LeaseRow>,
    names: BTreeMap<Ipv4Addr, String>,
    record: Option<NodeRecord>,
    store_unreadable: bool,
}

#[allow(clippy::too_many_lines)] // ordered start-up sequence: store, record, boot-clock rewrite, initial publish
fn open_and_start(
    data_dir: &Path,
    cfg: &DhcpConfig,
    privacy_level: u8,
    now: BootMs,
) -> OpenedState {
    let paths = DhcpPaths::in_dir(data_dir);
    let evidence = paths.evidence();
    let rec_file = paths.record_file();
    let settle_file = paths.settle_file();
    let marker_file = paths.marker_file();

    let (mut store, store_read, mut rows, mut names, mut store_unreadable) = match DhcpStore::open(
        &paths.store,
        privacy_level,
    ) {
        Ok((s, Opened::Created)) => (
            Some(s),
            StoreRead::Absent,
            Vec::new(),
            BTreeMap::new(),
            false,
        ),
        Ok((s, Opened::Existing)) => match s.load() {
            Ok(loaded) => {
                let cur = loaded.chain.last().map_or(Gen { owner: 0, id: 0 }, |c| c.g);
                let cur_n = loaded.chain.last().map_or(0, |c| c.end_n);
                let starts = u32::try_from(loaded.chain.len()).unwrap_or(u32::MAX);
                let gens = GenState {
                    cur,
                    cur_n,
                    starts,
                    chain: loaded.chain,
                };
                let mark = loaded.mark.unwrap_or(now);
                let read = StoreRead::Present(StoredStore {
                    gens,
                    waits: loaded.waits,
                    mark,
                });
                (Some(s), read, loaded.rows, loaded.names, false)
            }
            Err(e) => {
                tracing::warn!(error = %e, "DHCP lease store load failed; treating as unreadable");
                (
                    None,
                    StoreRead::Unreadable,
                    Vec::new(),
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
    let started = start(StartInput {
        node: 0,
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

    if store.is_none() && started.effects.contains(&Effect::CreateStore) {
        // Recreate an unreadable store cleanly so waits and chain can be persisted.
        let _ = std::fs::remove_file(&paths.store);
        if let Ok((s, _)) = DhcpStore::open(&paths.store, privacy_level) {
            store = Some(s);
            rows.clear();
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
            names = loaded.names;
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

    if record_opt.is_none() {
        record_opt = Some(NodeRecord::single(0, 1, cfg_start.mclt, cfg_start.lease));
    }

    OpenedState {
        store,
        node_state: started.state,
        rows,
        names,
        record: record_opt,
        store_unreadable,
    }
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
                batch.chain.clone_from(&state.gens.chain);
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

fn build_status(
    pools: &[PoolDef],
    rows: &[LeaseRow],
    node_state: &NodeState,
    obs: &ObserveState,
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
        let state = if obs.bind_error().is_some() {
            PoolState::Off
        } else {
            PoolState::ListenOnly
        };
        let held_back = if obs.bind_error().is_some() || store_unreadable {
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
            renewed_in_wait: 0,
            servers_seen,
            conflicts,
            listen_only_since: Some(node_state.listen.since),
            held_back,
            unifi_unreadable: obs.unifi_unreadable(),
        });
    }
    Status { pools: out }
}

fn commit_observations(
    store: Option<&mut DhcpStore>,
    observations: Vec<StoreObservation>,
    #[cfg(test)] commit_thread: &std::sync::Mutex<Option<String>>,
) {
    if observations.is_empty() {
        return;
    }
    if let Some(s) = store {
        let batch = Batch {
            observations,
            ..Batch::default()
        };
        if let Err(e) = s.commit(&batch, None) {
            tracing::warn!(error = %e, "DHCP observation commit failed");
        } else {
            #[cfg(test)]
            if let Ok(mut g) = commit_thread.lock() {
                *g = std::thread::current().name().map(str::to_owned);
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn run_thread(args: ThreadArgs, mut rx: mpsc::Receiver<ThreadMsg>) {
    let paths = DhcpPaths::in_dir(&args.data_dir);
    let rec_file = paths.record_file();
    let settle_file = paths.settle_file();
    let marker_file = paths.marker_file();

    let pools = pool_defs(&args.cfg);
    let start_now = boot_now();
    let mut opened = open_and_start(&args.data_dir, &args.cfg, args.privacy_level, start_now);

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

    let sock = match ListenSocket::bind(args.feeds.bind_addr) {
        Ok(s) => Some(s),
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

    // Initial passive conflict & router overlap scan.
    run_passive_scan(
        &pools,
        &opened.rows,
        args.privacy_level,
        &args.feeds,
        &mut obs,
        opened.store.as_mut(),
        start_now,
        #[cfg(test)]
        &args.commit_thread,
    )
    .await;

    publish(
        &pools,
        &opened.rows,
        &opened.node_state,
        &obs,
        opened.store_unreadable,
        &args.observations,
        start_now,
    );

    let mut tick_iv = tokio::time::interval(Duration::from_secs(1));
    tick_iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut scan_iv = tokio::time::interval(SCAN_EVERY);
    scan_iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Skip the immediate first tick so we don't duplicate startup work.
    let _ = tick_iv.tick().await;
    let _ = scan_iv.tick().await;

    let mut buf = vec![0u8; MAX_PACKET_LEN];
    loop {
        tokio::select! {
            recv = recv_opt(sock.as_ref(), &mut buf) => {
                if let Some(Ok((n, _src))) = recv {
                    let now = boot_now();
                    if let Some(slice) = buf.get(..n)
                        && let Ok(pkt) = parse(slice)
                    {
                        let own_ips = (args.feeds.own_ips)();
                        let new_obs = observe_packet(
                            &pkt,
                            &own_ips,
                            &pools,
                            &mut obs,
                            now,
                            args.privacy_level,
                        );
                        commit_observations(
                            opened.store.as_mut(),
                            new_obs,
                            #[cfg(test)]
                            &args.commit_thread,
                        );
                        publish(
                            &pools,
                            &opened.rows,
                            &opened.node_state,
                            &obs,
                            opened.store_unreadable,
                            &args.observations,
                            now,
                        );
                    }
                }
            }
            _ = tick_iv.tick() => {
                let now = boot_now();
                let (next_state, fx) = step(opened.node_state, Event::Tick, now);
                opened.node_state = next_state;
                if !fx.is_empty()
                    && let Some(s) = opened.store.as_mut()
                {
                    apply_effects(s, &opened.node_state, &fx, &paths, &rec_file, &settle_file, &marker_file, now);
                    #[cfg(test)]
                    if let Ok(mut g) = args.commit_thread.lock() {
                        *g = std::thread::current().name().map(str::to_owned);
                    }
                }
                publish(
                    &pools,
                    &opened.rows,
                    &opened.node_state,
                    &obs,
                    opened.store_unreadable,
                    &args.observations,
                    now,
                );
            }
            _ = scan_iv.tick() => {
                let now = boot_now();
                run_passive_scan(
                    &pools,
                    &opened.rows,
                    args.privacy_level,
                    &args.feeds,
                    &mut obs,
                    opened.store.as_mut(),
                    now,
                    #[cfg(test)]
                    &args.commit_thread,
                )
                .await;
                if let Some(s) = opened.store.as_mut()
                    && let Err(e) = s.prune(now)
                {
                    tracing::warn!(error = %e, "DHCP store prune failed");
                }
                publish(
                    &pools,
                    &opened.rows,
                    &opened.node_state,
                    &obs,
                    opened.store_unreadable,
                    &args.observations,
                    now,
                );
            }
            msg = rx.recv() => {
                let Some(msg) = msg else {
                    break;
                };
                match msg {
                    ThreadMsg::Command(Command::Stop) => break,
                    ThreadMsg::Command(Command::StoreRestored) => {
                        let now = boot_now();
                        let (next_state, fx) = step(opened.node_state, Event::StoreRestored, now);
                        opened.node_state = next_state;
                        if let Some(s) = opened.store.as_mut() {
                            apply_effects(s, &opened.node_state, &fx, &paths, &rec_file, &settle_file, &marker_file, now);
                        }
                        publish(&pools, &opened.rows, &opened.node_state, &obs, opened.store_unreadable, &args.observations, now);
                    }
                    ThreadMsg::Command(Command::EndWait) => {
                        let now = boot_now();
                        let (next_state, fx) = step(opened.node_state, Event::EndWaitEarly, now);
                        opened.node_state = next_state;
                        if let Some(s) = opened.store.as_mut() {
                            apply_effects(s, &opened.node_state, &fx, &paths, &rec_file, &settle_file, &marker_file, now);
                        }
                        publish(&pools, &opened.rows, &opened.node_state, &obs, opened.store_unreadable, &args.observations, now);
                    }
                    ThreadMsg::Command(Command::SetServing { pool, on }) => {
                        tracing::info!(pool, on, "DHCP serving flag ignored in listen-only stage");
                    }
                    ThreadMsg::Command(Command::Release { addr }) => {
                        let now = boot_now();
                        let mut book = wrendns_dhcp::rules::lease::LeaseBook::from_loaded(
                            opened.rows.clone(),
                            std::collections::BTreeMap::new(),
                            0,
                        );
                        let fx = wrendns_dhcp::rules::lease::admin_reset(
                            &mut opened.node_state,
                            &mut book,
                            addr,
                            now,
                        );
                        if !fx.is_empty() {
                            let mut batch = Batch::default();
                            for e in &fx {
                                match e {
                                    wrendns_dhcp::rules::lease::LeaseEffect::CommitRow(row) => {
                                        if let Some(rec) = opened.record.as_mut() {
                                            let cur =
                                                rec.heads.entry(row.stamp.g).or_insert(0);
                                            *cur = (*cur).max(row.stamp.n);
                                        }
                                        batch.rows.push(row.clone());
                                    }
                                    wrendns_dhcp::rules::lease::LeaseEffect::SetReuse {
                                        addr: a,
                                        until,
                                    } => {
                                        batch.reuse.push((*a, Some(*until)));
                                    }
                                    _ => {}
                                }
                            }
                            if let Some(s) = opened.store.as_mut() {
                                let rw = opened.record.as_ref().map(|r| {
                                    wrendns_store::dhcp::RecordWrite {
                                        file: &rec_file,
                                        record: r,
                                        now,
                                    }
                                });
                                if let Err(err) = s.commit(&batch, rw) {
                                    tracing::error!(error = %err, %addr, "DHCP admin release commit failed");
                                }
                            }
                            opened.rows = book.rows.into_values().collect();
                            args.leases.store(Arc::new(LeaseSnapshot {
                                rows: opened.rows.clone(),
                                names: opened.names.clone(),
                                node_name: args.node_name.clone(),
                            }));
                            publish(
                                &pools,
                                &opened.rows,
                                &opened.node_state,
                                &obs,
                                opened.store_unreadable,
                                &args.observations,
                                now,
                            );
                        }
                    }
                    ThreadMsg::CheckNow(press, reply) => {
                        let node_for_probe = args.node_name.clone();
                        let res = match tokio::task::spawn_blocking(move || {
                            probe::run(press, &node_for_probe)
                        })
                        .await
                        {
                            Ok(r) => r,
                            Err(e) => Err(format!("Check now task failed: {e}")),
                        };
                        if let Ok(ref found) = res {
                            let own = (args.feeds.own_ips)();
                            let now = boot_now();
                            for srv in &found.servers {
                                if !own.contains(srv) {
                                    let pool_name = pools
                                        .iter()
                                        .find(|p| p.in_network(*srv))
                                        .or_else(|| pools.first())
                                        .map_or_else(|| "*".to_owned(), |p| p.name.clone());
                                    obs.insert_server(super::observe::ServerSeenRecord {
                                        pool: pool_name,
                                        server: *srv,
                                        last_seen: now,
                                        count: 1,
                                    });
                                }
                            }
                            publish(
                                &pools,
                                &opened.rows,
                                &opened.node_state,
                                &obs,
                                opened.store_unreadable,
                                &args.observations,
                                now,
                            );
                        }
                        let _ = reply.send(res);
                    }
                }
            }
        }
    }

    // Keep `opened.record` used cleanly (stage 3 updates heads on lease commits).
    let _ = opened.record;

    // Clean shutdown: clear published status and store reader.
    crate::api_backend::dhcp_handle().set_store(None);
    crate::api_backend::dhcp_handle().set_status(Status::default());
    args.observations
        .store(Arc::new(ObservationSnapshot::default()));
    args.leases.store(Arc::new(LeaseSnapshot::default()));
}

async fn recv_opt(
    sock: Option<&ListenSocket>,
    buf: &mut [u8],
) -> Option<io::Result<(usize, std::net::SocketAddr)>> {
    match sock {
        Some(s) => Some(s.recv_from(buf).await),
        None => std::future::pending().await,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_passive_scan(
    pools: &[PoolDef],
    rows: &[LeaseRow],
    privacy_level: u8,
    feeds: &Feeds,
    obs: &mut ObserveState,
    store: Option<&mut DhcpStore>,
    now: BootMs,
    #[cfg(test)] commit_thread: &std::sync::Mutex<Option<String>>,
) {
    let active = active_lease_holders(rows, now);
    let mut new_obs = Vec::new();

    if let Ok(neigh) = wrendns_net::neighbors() {
        let ifnames = crate::discovery::sources::ifindex_names(Path::new("/sys/class/net"));
        new_obs.extend(observe_neighbors(
            &neigh,
            &ifnames,
            pools,
            &active,
            obs,
            now,
            privacy_level,
        ));
    }

    let now_unix = unix_now();
    let fetch_dns = || (feeds.dns_clients)(now_unix);
    new_obs.extend(observe_dns_clients(
        privacy_level,
        &fetch_dns,
        pools,
        &active,
        obs,
        now,
    ));

    let (mut router_nets, mut unifi_unreadable) = (feeds.router_networks)();
    if let Some(c) = feeds.cluster.as_deref()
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
            if !feeds.unifi_routers.is_empty() {
                unifi_unreadable = feeds.unifi_routers.iter().any(|name| {
                    net_unreadable.iter().any(|u| u == name)
                        || statuses
                            .iter()
                            .find(|(n, _)| n == name)
                            .is_none_or(|(_, st)| {
                                st.state == "failing" || st.state == "waiting" || st.error.is_some()
                            })
                });
            }
        } else if !feeds.unifi_routers.is_empty() {
            unifi_unreadable = true;
        }
    }
    obs.set_unifi_unreadable(unifi_unreadable);
    obs.set_router_overlaps(observe_router_overlaps(pools, &router_nets));

    commit_observations(
        store,
        new_obs,
        #[cfg(test)]
        commit_thread,
    );
}

fn publish(
    pools: &[PoolDef],
    rows: &[LeaseRow],
    node_state: &NodeState,
    obs: &ObserveState,
    store_unreadable: bool,
    obs_slot: &ArcSwap<ObservationSnapshot>,
    now: BootMs,
) {
    let status = build_status(pools, rows, node_state, obs, store_unreadable, now);
    crate::api_backend::dhcp_handle().set_status(status);
    obs_slot.store(Arc::new(obs.snapshot()));
}
