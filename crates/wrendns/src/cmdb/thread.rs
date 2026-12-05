//! REQ: DSC-901, DSC-906 (T31.2, ADR-1005 sections 1 to 4) - the `wrendns-cmdb` thread. An OS thread
//! of its own, so the reconciliation never runs on the query runtime. Once a minute it reads the
//! feeds that are in this process already (the router and mDNS lease views, the neighbour table, the
//! configuration, the cluster's member list, the aggregator's snapshot, the Kubernetes table) and
//! ingests them; between times it takes the batches the discovery thread pushes (SNMP, the extra
//! UniFi and Home Assistant reads) and the API's manual changes. It flushes `last_seen` in one
//! batch every 15 minutes and sweeps retention hourly. A failure here only logs (CLU-004). No
//! module that answers a query calls into it.

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use arc_swap::ArcSwap;
use wrendns_config::Config;
use wrendns_store::cmdb::{CmdbDb, FILE_NAME};

use super::adapters::{self, NetRow, NodeRow, WorkloadRow};
use super::engine::Engine;
use super::feed::{Ctx, Feed, Producer};
use super::inbox::{Cmd, Inbox};
use super::manual::ManualOp;
use super::model::SourceId;
use crate::devices::Leases;
use crate::discovery::inventory::Source;

/// How often the in-process feeds are read.
pub(crate) const TICK_SECS: i64 = 60;
/// How often retention is swept.
pub(crate) const MAINTAIN_SECS: i64 = 3_600;
/// How often the status is rebuilt.
const PUBLISH_SECS: i64 = 5;

/// The aggregator's last-hour client counts, a snapshot (the argument is the time, Unix seconds).
type ClientsFeed = Arc<dyn Fn(i64) -> Vec<([u8; 16], u64)> + Send + Sync>;

/// What the thread reads, besides the batches pushed to it. A `None` is not read.
#[derive(Clone, Default)]
pub(crate) struct Feeds {
    pub(crate) routers: Option<Arc<ArcSwap<Leases>>>,
    /// REQ: OPS-008, DSC-918 (T51.5) — active own DHCPv4 leases (`dhcp:<node>` source at levels 0–1).
    pub(crate) dhcp: Option<Arc<ArcSwap<Leases>>>,
    pub(crate) mdns: Option<Arc<ArcSwap<Leases>>>,
    pub(crate) networks: Option<Arc<ArcSwap<Vec<crate::routers::Network>>>>,
    /// The aggregator's last-hour client counts (a snapshot, once a minute).
    pub(crate) clients: Option<ClientsFeed>,
    /// The Kubernetes workload table, when the feature is on.
    pub(crate) workloads: Option<Arc<dyn Fn() -> Vec<WorkloadRow> + Send + Sync>>,
    /// The cluster's members.
    pub(crate) nodes: Option<Arc<dyn Fn() -> Vec<NodeRow> + Send + Sync>>,
    /// Read the kernel's neighbour table.
    pub(crate) neighbours: bool,
    /// Read the networks this node is on (its interfaces).
    pub(crate) own_networks: bool,
    pub(crate) ifindex_root: Option<PathBuf>,
    /// REQ: DSC-918 (T31.9b) - the first part of the observations' `source_instance`: the
    /// cluster's ID; the node's name when it runs alone.
    pub(crate) prefix: Option<String>,
}

impl std::fmt::Debug for Feeds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cmdb::Feeds")
    }
}

/// One source instance in the snapshot.
#[derive(Debug, Clone, Default)]
pub(crate) struct SourceSnap {
    pub(crate) source: String,
    pub(crate) records: u64,
    pub(crate) held: u64,
    pub(crate) last_at: i64,
    pub(crate) complete: bool,
    pub(crate) batches: u64,
}

/// What the status and the metrics read, rebuilt by the thread.
#[derive(Debug, Clone, Default)]
pub(crate) struct Snapshot {
    pub(crate) cis: Vec<(String, u64)>,
    pub(crate) records: u64,
    pub(crate) records_present: u64,
    pub(crate) proposals_open: u64,
    pub(crate) sources: Vec<SourceSnap>,
    pub(crate) queue_depth: u64,
    pub(crate) dropped_ci: u64,
    pub(crate) dropped_record: u64,
    pub(crate) dropped_batch: u64,
    pub(crate) batch_micros: u64,
    pub(crate) disk_bytes: u64,
    pub(crate) index_bytes: u64,
    pub(crate) head: (i64, i64),
    pub(crate) learning_until: i64,
    pub(crate) last_error: Option<String>,
}

/// What the thread is started with.
pub(crate) struct Args {
    pub(crate) data_dir: PathBuf,
    pub(crate) inbox: Arc<Inbox>,
    pub(crate) snapshot: Arc<ArcSwap<Snapshot>>,
    pub(crate) db: Arc<ArcSwap<Option<Arc<CmdbDb>>>>,
    pub(crate) cfg: Arc<ArcSwap<Config>>,
    pub(crate) feeds: Feeds,
    pub(crate) node: String,
    /// A clock for tests (Unix seconds); `None` is the real one.
    pub(crate) clock: Option<Arc<dyn Fn() -> i64 + Send + Sync>>,
    /// The CMDB itself runs (its database and engine); off when the thread runs for the feed alone.
    pub(crate) cmdb: bool,
    /// REQ: DSC-918 (T31.9b) - the observation feed's producer, when `[cmdb_feed]` is on.
    pub(crate) feed: Option<FeedArgs>,
}

/// REQ: DSC-918 (T31.9b) - what the producer is started with.
#[derive(Debug)]
pub(crate) struct FeedArgs {
    pub(crate) feed: Arc<Feed>,
    /// `source_instance`'s first part.
    pub(crate) prefix: String,
    /// REQ: DSC-918 (owner decision 2026-12-01; T31.9b ninth review) - `prefix` is the standalone
    /// node's name (hashed at level 1), not a cluster's ID.
    pub(crate) named_prefix: bool,
    /// This node's ID (`collector`, and the producer the reads name).
    pub(crate) collector: String,
}

fn real_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Starts the thread. The database is opened on it, so a slow disk never holds a reload.
pub(crate) fn spawn(args: Args) -> io::Result<JoinHandle<()>> {
    std::thread::Builder::new()
        .name("wrendns-cmdb".into())
        .spawn(move || {
            wrendns_net::background_thread();
            run(&args);
        })
}

/// The CMDB proper on this thread: its database and engine. Absent while only the observation
/// feed runs (`[cmdb]` off, `[cmdb_feed]` on).
struct Store {
    db: Arc<CmdbDb>,
    engine: Engine,
    /// REQ: API-014 (ADR-1118) - whether the WAL has been emptied since the start rewrite.
    wal: WalClean,
}

fn open_store(args: &Args, now: i64) -> Option<Store> {
    let path = args.data_dir.join(FILE_NAME);
    let db = match CmdbDb::open(&path) {
        Ok(d) => Arc::new(d),
        Err(e) => {
            tracing::warn!(error = %e, "the CMDB's database could not be opened; it is not running (DNS is unaffected)");
            publish_error(args, &e.to_string());
            return None;
        }
    };
    prepare(&db, &args.data_dir, now);
    let engine = match Engine::open(&db, now) {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(error = %e, "the CMDB could not read its index; it is not running (DNS is unaffected)");
            publish_error(args, &e.to_string());
            return None;
        }
    };
    args.db.store(Arc::new(Some(Arc::clone(&db))));
    Some(Store {
        db,
        engine,
        wal: WalClean::default(),
    })
}

/// REQ: DSC-918 (T31.9b) - where an address is, for the observations' `location`: the
/// `[[location]]` table resolved against the routers' networks and this node's own, read again at
/// every tick.
#[derive(Default)]
struct Locator {
    plan: crate::locations::Plan,
    resolved: crate::locations::Resolved,
}

impl Locator {
    fn read(args: &Args) -> Self {
        let cfg = args.cfg.load();
        let plan = crate::locations::Plan::from_config(&cfg);
        if plan.is_empty() {
            return Self::default();
        }
        let routers = args
            .feeds
            .networks
            .as_ref()
            .map(|n| n.load_full().as_ref().clone())
            .unwrap_or_default();
        let own = if args.feeds.own_networks {
            crate::own_networks::current()
        } else {
            Vec::new()
        };
        let resolved = crate::locations::Resolved::resolve(&plan, &routers, &own);
        Self { plan, resolved }
    }

    fn locate(&self, ip: std::net::IpAddr) -> Option<String> {
        let i = self.resolved.locate(ip)?;
        self.plan.locs.get(i).map(|l| l.slug.clone())
    }
}

#[allow(clippy::too_many_lines)] // one loop: the CMDB's batches, commands and housekeeping, and the feed
fn run(args: &Args) {
    let now_fn = |a: &Args| a.clock.as_ref().map_or_else(real_now, |c| c());
    let mut store = if args.cmdb {
        let s = open_store(args, now_fn(args));
        if s.is_none() && args.feed.is_none() {
            return;
        }
        s
    } else {
        None
    };
    // REQ: DSC-918 (T31.9b) - the producer, when the feed is on: it runs here whether or not the
    // CMDB does, and a CMDB that failed to open does not stop it.
    let mut producer = args.feed.as_ref().map(|f| {
        let p = Producer::new(Arc::clone(&f.feed), &f.prefix, &f.collector);
        if f.named_prefix {
            p.with_named_prefix()
        } else {
            p
        }
    });
    let mut locator = Locator::default();
    let mut next_tick = 0i64;
    let mut next_maintain = now_fn(args).saturating_add(MAINTAIN_SECS);
    let mut next_publish = 0i64;
    let mut last_error: Option<String> = None;
    let mut last_logged = 0i64;
    loop {
        let taken = args.inbox.take(Duration::from_millis(500));
        let now = now_fn(args);
        let mut note = |what: &str, e: &dyn std::fmt::Display, last_error: &mut Option<String>| {
            *last_error = Some(format!("{what}: {e}"));
            // Logged at most once a minute: a failing disk must not fill the log.
            if now.saturating_sub(last_logged) >= 60 {
                last_logged = now;
                tracing::warn!(error = %e, "the CMDB: {what}; DNS is unaffected");
            }
        };
        let level = args.cfg.load().telemetry.qlog.privacy_level;
        let key_gen = crate::privacy::key_generation();
        let ctx = Ctx {
            level,
            locate: &|ip| locator.locate(ip),
            key_gen,
        };
        for b in taken.batches {
            if let Some(p) = producer.as_mut() {
                p.observe(&b, &ctx);
            }
            if let Some(s) = store.as_mut()
                && let Err(e) = s.engine.ingest(b, now)
            {
                s.engine.counters.errors = s.engine.counters.errors.saturating_add(1);
                note("a batch could not be ingested", &e, &mut last_error);
            }
        }
        for c in taken.cmds {
            match c {
                Cmd::Tick => {
                    next_tick = 0;
                    // REQ: DSC-918 (ADR-1118 note (m)) - a reconcile: a source that left the
                    // configuration no longer holds `cmdb_feed_full` up.
                    if let Some(p) = producer.as_mut() {
                        p.forget_left_out();
                    }
                }
                Cmd::Manual {
                    op,
                    by,
                    reason,
                    dry_run,
                    reply,
                } => {
                    // With the feed alone there is no CMDB to change: the dropped reply is a 503.
                    let Some(s) = store.as_mut() else {
                        drop(reply);
                        continue;
                    };
                    let out = s.engine.manual(&op, &by, &reason, now, dry_run);
                    if let (false, Ok(o)) = (dry_run, &out) {
                        // REQ: DSC-918 (T31.9b seventh review) - the user is a name a person gave:
                        // hashed at level 1, as a pin's `by` is shown.
                        let by = super::view::shown(&by, level);
                        tracing::info!(op = ManualOp::name(&op), by = %by, moved = o.preview.moves.len(), "the CMDB: a manual change was applied");
                    }
                    let _ = reply.send(out);
                }
            }
        }
        if taken.stop {
            if let Some(s) = store.as_mut() {
                if let Err(e) = s.engine.flush(now, true) {
                    tracing::warn!(error = %e, "the CMDB's last-seen times could not be flushed");
                }
                // A stop before the first pass finished still empties the WAL of the start
                // rewrite.
                let _ = s.wal.step(&s.db);
            }
            break;
        }
        if now >= next_tick {
            next_tick = now.saturating_add(TICK_SECS);
            if producer.is_some() {
                locator = Locator::read(args);
            }
            let ctx = Ctx {
                level,
                locate: &|ip| locator.locate(ip),
                key_gen,
            };
            for b in tick_batches(args, now) {
                if let Some(p) = producer.as_mut() {
                    p.observe(&b, &ctx);
                }
                if let Some(s) = store.as_mut()
                    && let Err(e) = s.engine.ingest(b, now)
                {
                    s.engine.counters.errors = s.engine.counters.errors.saturating_add(1);
                    note("a feed could not be ingested", &e, &mut last_error);
                }
            }
        }
        let Some(s) = store.as_mut() else {
            continue;
        };
        if let Err(e) = s.engine.flush(now, false) {
            note("last-seen times could not be flushed", &e, &mut last_error);
        }
        // REQ: API-014 (ADR-1118) - the WAL is emptied once the start rewrite is written.
        if let Some(e) = s.wal.step(&s.db) {
            note("the WAL could not be checkpointed", &e, &mut last_error);
        }
        if now >= next_maintain {
            next_maintain = now.saturating_add(MAINTAIN_SECS);
            if let Err(e) = s.engine.maintain(now) {
                note("retention could not run", &e, &mut last_error);
            }
        }
        if now >= next_publish {
            next_publish = now.saturating_add(PUBLISH_SECS);
            args.snapshot.store(Arc::new(snapshot(
                &s.engine,
                &args.inbox,
                &s.db,
                last_error.clone(),
            )));
        }
    }
}

/// What runs on the database before the engine opens it.
fn prepare(db: &CmdbDb, data_dir: &std::path::Path, now: i64) {
    // A node that becomes designated seeds its database from the authored data it holds as a
    // standby (ADR-1005 section 6, ADR-1021).
    if let Err(e) = super::replication::promote(db, data_dir, now) {
        tracing::warn!(error = %e, "the CMDB's standby copy could not be applied; the sources rebuild the rest");
    }
    // REQ: API-014 (ADR-1118, note of 2026-12-01) - before the first flush, the stored address
    // of every record is rewritten as the configuration page shows it, whatever its source and
    // state: a record an older version stored for an upstream since removed, or a member that
    // left, is never reported again and would otherwise keep its password until it ages out.
    match db.write(|o| o.records_rewrite(address_shown)) {
        Ok(0) => {}
        Ok(n) => tracing::info!(
            records = n,
            "the CMDB: stored addresses were rewritten without their credentials"
        ),
        Err(e) => tracing::warn!(error = %e, "the CMDB: stored addresses could not be rewritten"),
    }
}

/// REQ: API-014 (ADR-1118) - a record's attributes with its `address` as the configuration page
/// shows it ([`wrendns_config::credentials::url_shown`]); `None` when that changes nothing.
fn address_shown(attrs: &str) -> Option<String> {
    let mut v: serde_json::Value = serde_json::from_str(attrs).ok()?;
    let a = v.get("address")?.as_str()?;
    let shown = wrendns_config::credentials::url_shown(a);
    if shown == a {
        return None;
    }
    v["address"] = serde_json::Value::String(shown);
    Some(v.to_string())
}

/// Whether the WAL has been emptied since the start rewrite. A truncating checkpoint that
/// another connection kept from finishing (`Ok(false)`) is tried again on every pass, and said
/// once.
#[derive(Debug, Default)]
struct WalClean {
    clean: bool,
    warned: bool,
}

impl WalClean {
    /// Whether this pass runs the checkpoint.
    const fn due(&self) -> bool {
        !self.clean
    }

    /// Runs the truncating checkpoint while it is due; the error, if it failed.
    fn step(&mut self, db: &CmdbDb) -> Option<String> {
        if !self.due() {
            return None;
        }
        match db.checkpoint() {
            Ok(done) => {
                if self.answer(done) {
                    tracing::warn!(
                        "the CMDB: the WAL could not be emptied yet (a read was in progress); it is tried again on every pass"
                    );
                }
                None
            }
            Err(e) => Some(e.to_string()),
        }
    }

    /// Takes the checkpoint's answer; true when a warning is to be logged (the first `false`).
    const fn answer(&mut self, done: bool) -> bool {
        if done {
            self.clean = true;
            return false;
        }
        let first = !self.warned;
        self.warned = true;
        first
    }
}

fn publish_error(args: &Args, why: &str) {
    args.snapshot.store(Arc::new(Snapshot {
        last_error: Some(why.to_owned()),
        ..Snapshot::default()
    }));
}

/// Builds the status snapshot: counts from the database, counters from the engine.
fn snapshot(engine: &Engine, inbox: &Inbox, db: &CmdbDb, last_error: Option<String>) -> Snapshot {
    let mut s = Snapshot {
        queue_depth: u64::try_from(inbox.depth()).unwrap_or(u64::MAX),
        dropped_ci: engine.counters.dropped_ci,
        dropped_record: engine.counters.dropped_record,
        dropped_batch: inbox.dropped(),
        batch_micros: engine.counters.batch_micros,
        disk_bytes: db.disk_bytes(),
        index_bytes: u64::try_from(engine.index_bytes()).unwrap_or(u64::MAX),
        learning_until: engine.learning_until(),
        last_error,
        ..Snapshot::default()
    };
    let held = db.read(|o| {
        let mut cis = Vec::new();
        for ty in [
            "device",
            "interface",
            "network",
            "node",
            "service",
            "upstream",
        ] {
            cis.push((
                ty.to_owned(),
                u64::try_from(o.ci_count(Some(ty))?).unwrap_or(0),
            ));
        }
        let (total, present) = o.record_counts()?;
        let by_source = o.record_counts_by_source()?;
        Ok((
            cis,
            total,
            present,
            o.proposal_count()?,
            by_source,
            o.head()?,
        ))
    });
    if let Ok((cis, total, present, proposals, by_source, head)) = held {
        s.cis = cis;
        s.records = u64::try_from(total).unwrap_or(0);
        s.records_present = u64::try_from(present).unwrap_or(0);
        s.proposals_open = u64::try_from(proposals).unwrap_or(0);
        s.head = head;
        let mut m: BTreeMap<String, SourceSnap> = BTreeMap::new();
        for (src, n, _) in by_source {
            let e = m.entry(src.clone()).or_default();
            e.held = u64::try_from(n).unwrap_or(0);
            e.source = src;
        }
        for (src, st) in engine.sources() {
            let e = m.entry(src.clone()).or_default();
            e.source.clone_from(src);
            e.records = u64::try_from(st.records).unwrap_or(0);
            e.last_at = st.last_at;
            e.complete = st.complete;
            e.batches = st.batches;
        }
        s.sources = m.into_values().collect();
    }
    s
}

/// The batches of the feeds this process holds, once a minute (ADR-1005 section 4). Every one is
/// read from memory the other tasks keep, apart from the neighbour table (the kernel's, as the
/// inventory reads it) and the interface list: no packet goes out.
#[allow(clippy::too_many_lines)] // one tick collecting every configured observation feed source
pub(crate) fn tick_batches(args: &Args, now: i64) -> Vec<super::model::SourceBatch> {
    let cfg = args.cfg.load_full();
    let feeds = &args.feeds;
    let mut out = Vec::new();
    let unow = u64::try_from(now).unwrap_or(0);
    if feeds.neighbours {
        match wrendns_net::neighbors() {
            Ok(neigh) => {
                let root = feeds
                    .ifindex_root
                    .clone()
                    .unwrap_or_else(|| PathBuf::from(crate::discovery::thread::SYS_NET));
                let names = crate::discovery::sources::ifindex_names(&root);
                let subnets: Vec<_> = cfg
                    .discovery
                    .subnets
                    .iter()
                    .filter_map(|s| {
                        crate::discovery::sources::Ipv4Subnet::parse(&s.cidr.to_string())
                    })
                    .collect();
                let obs = crate::discovery::sources::neighbour_observations(
                    &neigh, &names, &subnets, unow,
                );
                let neighbor = SourceId::fixed("neighbor");
                out.push(adapters::batch_from_observations(&obs, neighbor, now));
            }
            Err(e) => tracing::debug!(error = %e, "the CMDB: the neighbour table is unreadable"),
        }
    }
    if let Some(view) = &feeds.routers {
        out.extend(adapters::from_lease_view(
            &view.load(),
            &adapters::router_kinds(&cfg),
            now,
        ));
    }
    // REQ: OPS-008, DSC-918 (T51.5) — own DHCPv4 leases as `dhcp:<node>` at privacy levels 0 and 1.
    if cfg.dhcp.enabled
        && cfg.telemetry.qlog.privacy_level < 2
        && let Some(view) = &feeds.dhcp
    {
        out.extend(adapters::from_dhcp_leases(&view.load(), &args.node, now));
    }
    if let Some(view) = &feeds.mdns {
        let obs = crate::discovery::sources::lease_observations(&view.load(), Source::Mdns, unow);
        let mdns = SourceId::fixed("mdns");
        out.push(adapters::batch_from_observations(&obs, mdns, now));
    }
    out.push(adapters::from_config(&cfg, &args.node, now));
    let nodes = feeds.nodes.as_ref().map_or_else(
        || {
            vec![NodeRow {
                id: args.node.clone(),
                address: cfg.api.listen.to_string(),
                primary: true,
                version: crate::build_info::VERSION.to_owned(),
            }]
        },
        |f| f(),
    );
    out.push(adapters::from_cluster(&nodes, now));
    let mut nets: Vec<NetRow> = Vec::new();
    if let Some(n) = &feeds.networks {
        let kinds = adapters::router_kinds(&cfg);
        for r in n.load().iter() {
            let kind = kinds.get(&r.router).copied().unwrap_or("unifi");
            nets.push(NetRow {
                source: SourceId::named(kind, &r.router).with_feed("networks"),
                name: r.name.clone(),
                cidr: format!("{}/{}", r.subnet, r.prefix),
                vlan: r.vlan,
                gateway: r.gateway.map(|g| g.to_string()),
                domain: r.domain.clone(),
                purpose: r.purpose.clone(),
            });
        }
    }
    if feeds.own_networks {
        for n in &crate::own_networks::current() {
            nets.push(NetRow {
                source: SourceId::fixed("cluster"),
                name: n.name.clone(),
                cidr: format!("{}/{}", n.subnet, n.prefix),
                vlan: n.vlan,
                gateway: None,
                domain: None,
                purpose: None,
            });
        }
    }
    out.extend(adapters::from_networks(&nets, now));
    // The queries are read at privacy levels 0 and 1 only (ADR-1005 section 12).
    if cfg.telemetry.qlog.privacy_level < 2
        && let Some(f) = &feeds.clients
    {
        out.push(adapters::from_queries(&f(unow_secs(now)), &cfg, now));
    }
    if cfg.kubernetes.enabled
        && let Some(f) = &feeds.workloads
    {
        out.push(adapters::from_workloads(&f(), now));
    }
    out
}

fn unow_secs(now: i64) -> i64 {
    now
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::redundant_closure_for_method_calls,
        clippy::manual_assert,
        clippy::type_complexity
    )]
    use super::*;
    use crate::cmdb::model::{RecKind, Record, SourceBatch};

    fn args(
        dir: &std::path::Path,
        clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> (
        Args,
        Arc<Inbox>,
        Arc<ArcSwap<Snapshot>>,
        Arc<ArcSwap<Option<Arc<CmdbDb>>>>,
    ) {
        let inbox = Arc::new(Inbox::default());
        let snap = Arc::new(ArcSwap::from_pointee(Snapshot::default()));
        let db = Arc::new(ArcSwap::from_pointee(None));
        let a = Args {
            data_dir: dir.to_path_buf(),
            inbox: Arc::clone(&inbox),
            snapshot: Arc::clone(&snap),
            db: Arc::clone(&db),
            cfg: Arc::new(ArcSwap::from_pointee(Config::default())),
            feeds: Feeds::default(),
            node: "n1".into(),
            clock: Some(clock),
            cmdb: true,
            feed: None,
        };
        (a, inbox, snap, db)
    }

    /// REQ: DSC-906 - the thread takes pushed batches, writes records, publishes a status that counts
    /// them, and a stop flushes and exits; the database is readable while it runs.
    #[test]
    fn dsc_906_thread_ingests_pushed_batches_and_stops_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let clock: Arc<dyn Fn() -> i64 + Send + Sync> = Arc::new(|| 1_000_000);
        let (a, inbox, snap, dbslot) = args(dir.path(), clock);
        let h = spawn(a).unwrap();
        let mut r = Record::new("neighbor", "n1", RecKind::Device, 1_000_000);
        r.text("mac", "aa:bb:cc:00:00:01");
        inbox.push(SourceBatch::new(
            SourceId::fixed("neighbor"),
            vec![r],
            true,
            1_000_000,
        ));
        let mut ok = false;
        for _ in 0..100 {
            std::thread::sleep(Duration::from_millis(50));
            if snap
                .load()
                .sources
                .iter()
                .any(|x| x.source == "neighbor" && x.held == 1)
                && dbslot.load().is_some()
            {
                ok = true;
                break;
            }
        }
        assert!(
            ok,
            "the record was ingested and the status counts it: {:?}",
            snap.load()
        );
        let s = snap.load();
        assert!(s.cis.iter().any(|(t, n)| t == "device" && *n >= 1));
        assert!(
            s.sources
                .iter()
                .any(|x| x.source == "neighbor" && x.held == 1)
        );
        inbox.stop();
        h.join().unwrap();
    }

    /// REQ: DSC-918 (T31.9b fourth review; ADR-1118 note (m) item (29)) - the thread wires a
    /// reconcile to the producer: once a source's batch left records out (`cmdb_feed_full`), a
    /// `Cmd::Tick` through the inbox makes the producer forget it, so the reason clears.
    #[test]
    fn dsc_918_a_reconcile_through_the_inbox_forgets_what_was_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let clock: Arc<dyn Fn() -> i64 + Send + Sync> = Arc::new(|| 1_000_000);
        let (mut a, inbox, ..) = args(dir.path(), clock);
        let feed = Arc::new(Feed::default());
        feed.start("n1", 1, 0);
        a.cmdb = false;
        a.feed = Some(FeedArgs {
            feed: Arc::clone(&feed),
            prefix: "c1".into(),
            named_prefix: false,
            collector: "n1".into(),
        });
        let h = spawn(a).unwrap();
        // The feed offers no event for these states, so they are polled. The bound is for a slow,
        // loaded runner: encoding the 800 records below took 0.2 s alone and 20 s with the whole
        // test binary on one core; a pass returns as soon as the state holds.
        let wait = |what: &str, ok: &dyn Fn() -> bool| {
            for _ in 0..4_800 {
                if ok() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            panic!("timed out: {what}");
        };
        // The first tick's own records (configuration, this node) are tracked first, so they
        // never wait for room below.
        wait("the first tick", &|| feed.status(true, 0).records > 0);
        // More than the snapshot store holds: records are left out.
        let records: Vec<Record> = (0..800u32)
            .map(|n| {
                let mut r = Record::new(
                    "unifi:home",
                    &format!("aa:bb:cc:00:{:02x}:{:02x}", n >> 8, n & 0xff),
                    RecKind::Device,
                    1_000_000,
                );
                r.text(
                    "mac",
                    format!("aa:bb:cc:00:{:02x}:{:02x}", n >> 8, n & 0xff),
                )
                .text("note", "z".repeat(6 * 1024));
                r
            })
            .collect();
        inbox.push(SourceBatch::new(
            SourceId::named("unifi", "home"),
            records,
            true,
            1_000_000,
        ));
        wait("records left out", &|| feed.left_out().is_some());
        inbox.command(Cmd::Tick);
        wait("the reconcile forgets them", &|| feed.left_out().is_none());
        inbox.stop();
        h.join().unwrap();
    }

    /// REQ: DSC-906 - the once-a-minute tick builds the configuration, cluster and network batches
    /// without any feed (a node alone is its own node), and reads the queries at privacy level 1 but
    /// not at 2.
    #[test]
    fn dsc_906_tick_reads_config_cluster_and_queries() {
        let dir = tempfile::tempdir().unwrap();
        let clock: Arc<dyn Fn() -> i64 + Send + Sync> = Arc::new(|| 1_000_000);
        let (mut a, ..) = args(dir.path(), clock);
        let client = std::net::Ipv4Addr::new(192, 168, 1, 20)
            .to_ipv6_mapped()
            .octets();
        a.feeds.clients = Some(Arc::new(move |_| vec![(client, 3)]));
        let b = tick_batches(&a, 1_000_000);
        let sources: Vec<&str> = b.iter().map(|x| x.source.as_str()).collect();
        assert!(
            sources.contains(&"config") && sources.contains(&"cluster"),
            "{sources:?}"
        );
        assert!(sources.contains(&"queries"), "{sources:?}");
        let node = b.iter().find(|x| x.source == "cluster").unwrap();
        assert_eq!(node.records.len(), 1, "a node alone is its own node");
        a.cfg.store(Arc::new(
            wrendns_config::Loader::new()
                .toml_str("t", "[telemetry.qlog]\nprivacy_level = 2\n")
                .load()
                .unwrap()
                .config,
        ));
        let b = tick_batches(&a, 1_000_000);
        assert!(
            !b.iter().any(|x| x.source == "queries"),
            "not read at level 2"
        );
    }

    const URL: &str = "https://me:plantedpw4b2d@doh.example/dns-query?token=plantedq9";
    const NODE: &str = "https://adv:S3CRadv@192.0.2.50:8443";
    const NODE_PW: &[u8] = b"S3CRadv";
    // REQ: API-014 (review of 2026-12-01) - records no source reports again: an upstream since
    // removed from the configuration, and a member that left the cluster.
    const GONE_URL: &str = "https://me:ZQgoneUP77@old.example/dns-query?token=ZQgoneTK78";
    const LEFT: &str = "https://adv:ZQgoneND79@192.0.2.60:8443";
    const LEFT_PW: &[u8] = b"ZQgoneND79";
    /// The planted secrets a byte check looks for: short values a node advertised (which the
    /// compression of its record keeps readable) and the removed upstream's.
    const PLANTED: [&[u8]; 4] = [NODE_PW, LEFT_PW, b"ZQgoneUP77", b"ZQgoneTK78"];

    /// Whether the database file or its WAL holds `what`.
    fn holds(file: &std::path::Path, what: &[u8]) -> bool {
        ["", "-wal"].iter().any(|s| {
            std::fs::read(format!("{}{s}", file.display()))
                .is_ok_and(|b| b.windows(what.len()).any(|w| w == what))
        })
    }

    /// The planted secrets `file` or its WAL holds, readable.
    fn held(file: &std::path::Path) -> Vec<String> {
        PLANTED
            .iter()
            .filter(|pw| holds(file, pw))
            .map(|pw| String::from_utf8_lossy(pw).into_owned())
            .collect()
    }

    /// What an older version wrote: the addresses as configured.
    fn plant_old_store(file: &std::path::Path) {
        {
            let db = Arc::new(CmdbDb::open(file).unwrap());
            let mut e = Engine::open(&db, 999_000).unwrap();
            let mut r = Record::new("config", "upstream:nextdns", RecKind::Upstream, 999_000);
            r.text("key", "upstream:nextdns")
                .text("name", "nextdns")
                .text("address", URL)
                .text("protocol", "https");
            let mut gone = Record::new("config", "upstream:oldone", RecKind::Upstream, 999_000);
            gone.text("key", "upstream:oldone")
                .text("name", "oldone")
                .text("address", GONE_URL)
                .text("protocol", "https");
            let node = |key: &str, name: &str, address: &str| {
                let mut n = Record::new("cluster", key, RecKind::Node, 999_000);
                n.text("key", key)
                    .text("name", name)
                    .text("address", address)
                    .text("role", "replica")
                    .text("version", "1.0.0");
                n
            };
            for (source, records) in [
                ("config", vec![r, gone]),
                (
                    "cluster",
                    vec![node("node:n2", "n2", NODE), node("node:n9", "n9", LEFT)],
                ),
            ] {
                e.ingest(
                    SourceBatch::new(SourceId::fixed(source), records, true, 999_000),
                    999_000,
                )
                .unwrap();
            }
            e.flush(999_000, true).unwrap();
        }
        // The node addresses are short enough to stay readable in the compressed records.
        assert!(
            holds(file, NODE_PW) && holds(file, LEFT_PW),
            "the planted addresses are readable in the file"
        );
    }

    /// REQ: API-014, DSC-902 (ADR-1118, note of 2026-12-01) - an upstream record an older version
    /// stored with the password in its address is rewritten at start, so an upgrade cleans the
    /// store without waiting for a reload. The old value is left neither in unused space of the
    /// database nor in its WAL (`secure_delete`, and a truncating checkpoint after the first
    /// pass): checked on the running node once it publishes its first status, before the stop,
    /// and again once it is closed.
    #[test]
    fn api_014_start_rewrites_an_upstream_address_stored_with_its_password() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(FILE_NAME);
        plant_old_store(&file);
        let clock: Arc<dyn Fn() -> i64 + Send + Sync> = Arc::new(|| 1_000_000);
        let (mut a, inbox, snap, dbslot) = args(dir.path(), clock);
        a.feeds.nodes = Some(Arc::new(|| {
            vec![NodeRow {
                id: "n2".into(),
                address: NODE.into(),
                primary: false,
                version: "1.0.0".into(),
            }]
        }));
        a.cfg.store(Arc::new(
            wrendns_config::Loader::new()
                .toml_str(
                    "t",
                    format!("[[upstream]]\nname = \"nextdns\"\nurl = \"{URL}\"\n"),
                )
                .load()
                .unwrap()
                .config,
        ));
        let h = spawn(a).unwrap();
        let mut attrs = String::new();
        let mut left_behind = Vec::new();
        let mut running = vec!["not reached".to_owned()];
        for _ in 0..100 {
            std::thread::sleep(Duration::from_millis(50));
            if let Some(db) = dbslot.load().as_ref() {
                attrs = db
                    .read(|o| o.record_get("config", "upstream:nextdns"))
                    .unwrap()
                    .map(|r| r.attrs)
                    .unwrap_or_default();
                // The start rewrite runs before the first pass; that pass checkpoints the WAL
                // and then publishes the first status.
                if attrs.contains("<redacted>") && snap.load().disk_bytes > 0 {
                    left_behind = [("config", "upstream:oldone"), ("cluster", "node:n9")]
                        .iter()
                        .map(|(s, k)| db.read(|o| o.record_get(s, k)).unwrap().unwrap())
                        .collect();
                    // REQ: API-014 (review of 2026-12-01) - on the running node, before the
                    // stop: the checkpoint after the pass did it, not the one at stop.
                    running = held(&file);
                    break;
                }
            }
        }
        inbox.stop();
        h.join().unwrap();
        assert!(
            running.is_empty(),
            "running: {running:?} in the file or its WAL"
        );
        // The records no source reports keep their rows, rewritten.
        assert_eq!(left_behind.len(), 2);
        for r in &left_behind {
            assert!(
                r.attrs.contains("<redacted>")
                    && !r.attrs.contains("ZQgoneUP77")
                    && !r.attrs.contains("ZQgoneTK78")
                    && !r.attrs.contains("ZQgoneND79"),
                "{}: {}",
                r.skey,
                r.attrs
            );
        }
        assert!(
            attrs.contains("https://me:<redacted>@doh.example/dns-query?token=<redacted>"),
            "{attrs}"
        );
        assert!(
            !attrs.contains("plantedpw4b2d") && !attrs.contains("plantedq9"),
            "{attrs}"
        );
        // Once it is closed.
        dbslot.store(Arc::new(None));
        assert_eq!(held(&file), Vec::<String>::new(), "closed");
    }

    /// REQ: API-014 (ADR-1118, review of 2026-12-01) - a stop that comes before the first pass
    /// still empties the WAL of the start rewrite: checked while the database is still open.
    #[test]
    fn api_014_a_stop_before_the_first_pass_still_empties_the_wal() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(FILE_NAME);
        plant_old_store(&file);
        let clock: Arc<dyn Fn() -> i64 + Send + Sync> = Arc::new(|| 1_000_000);
        let (a, inbox, snap, dbslot) = args(dir.path(), clock);
        // Stopped before it starts: the first `take` returns the stop, before any pass.
        inbox.stop();
        spawn(a).unwrap().join().unwrap();
        assert_eq!(
            snap.load().disk_bytes,
            0,
            "no pass ran (no status was published)"
        );
        assert!(dbslot.load().is_some(), "the database is still open");
        assert_eq!(held(&file), Vec::<String>::new(), "open, after the stop");
    }

    /// REQ: API-014 (ADR-1118, review of 2026-12-01) - a truncating checkpoint another
    /// connection kept from finishing is tried again on every later pass and warned about once;
    /// once it finishes, it is not run again.
    #[test]
    fn api_014_an_unfinished_checkpoint_is_retried_and_said_once() {
        let mut w = WalClean::default();
        assert!(w.due());
        assert!(w.answer(false), "the first `false` is said");
        assert!(w.due(), "and tried again");
        assert!(!w.answer(false), "said once");
        assert!(w.due());
        assert!(!w.answer(true));
        assert!(!w.due(), "done");
    }
}
