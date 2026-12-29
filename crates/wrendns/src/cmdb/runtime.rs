//! REQ: DSC-901, DSC-906 (T31.2, ADR-1005 sections 1 and 13) - the CMDB on this node: whether it runs
//! here, its `wrendns-cmdb` thread, the sink the feeds push to, its status and its metrics. Started
//! and stopped by [`Runtime::reconcile`] at start-up and on every reload, so `[cmdb] enabled` takes
//! effect without a restart. It runs on the node `[discovery]` designates (the named node, else the
//! primary or the standalone node, never an ephemeral pod or a witness), even when `[discovery]`
//! itself is off. With a **named** node down nothing runs and there is no failover; the CMDB's
//! writes answer 503 with a hint until an admin clears or changes the name, and DNS is unaffected.
//!
//! REQ: DSC-918 (T31.9b, ADR-1118 point 4) - the same thread runs the observation feed's producer
//! while `[cmdb_feed] enabled` is on, whether or not `[cmdb]` is: with the feed on and the CMDB off
//! the thread opens no database and keeps no CI, it only produces observations into the ring.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;

use arc_swap::ArcSwap;
use wrendns_api::cmdb_api::{
    CmdbCaps, CmdbChange, CmdbCount, CmdbDropped, CmdbMove, CmdbOp, CmdbSourceStatus, CmdbStatus,
    CmdbWrite,
};
use wrendns_api::problem::{Code, Problem};
use wrendns_config::{CmdbConfig, CmdbFeedConfig, Config};
use wrendns_store::cmdb::CmdbDb;

use super::feed::Feed;
use super::inbox::{Cmd, Inbox, SinkSlot};
use super::manual::{ManualError, ManualOp, RecRef};
use super::model::{MAX_CIS, MAX_RECORDS, MAX_RECORDS_PER_CI};
use super::thread::{self, Feeds, Snapshot};
use crate::discovery::gate::{self, Me};
use crate::discovery::runtime::Own;

/// What the reconcile knows about this node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Header {
    enabled: bool,
    designated: bool,
    node: Option<String>,
}

struct Running {
    inbox: Arc<Inbox>,
    join: JoinHandle<()>,
    section: CmdbConfig,
    /// The CMDB itself runs (not only the feed).
    cmdb: bool,
    /// The feed's section, privacy level, and topology flag while the producer runs.
    feed: Option<(CmdbFeedConfig, u8, bool)>,
}

/// The CMDB's runtime on this node.
pub(crate) struct Runtime {
    header: ArcSwap<Header>,
    /// Where the other feeds find the queue (empty while the CMDB doesn't run here).
    sink: Arc<SinkSlot>,
    snapshot: Arc<ArcSwap<Snapshot>>,
    /// The database while the thread runs, for the API's reads.
    db: Arc<ArcSwap<Option<Arc<CmdbDb>>>>,
    /// The configuration the thread reads once a minute (`config` records).
    cfg: Arc<ArcSwap<Config>>,
    /// The privacy level the API shows names at (0 or 1: the CMDB cannot be on above).
    level: Arc<AtomicU64>,
    running: Mutex<Option<Running>>,
    /// REQ: DSC-918 (T31.9b) - the observation feed: its ring and reads (empty unless the producer
    /// runs here).
    feed: Arc<Feed>,
    /// `[cmdb_feed] enabled`, for the status of a node that does not produce.
    feed_enabled: std::sync::atomic::AtomicBool,
    /// `[discovery] enabled`, for `default_ring_mib` in the feed status.
    discovery_enabled: std::sync::atomic::AtomicBool,
    /// REQ: DSC-918 (T31.9c) - the export's identity prefix and whether it is the node's name: the
    /// feed's, so the companion's crosswalk matches what it pulls (set with each apply).
    export_node: ArcSwap<(String, bool)>,
    generation: AtomicU64,
    applied: Mutex<u64>,
}

impl std::fmt::Debug for Runtime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cmdb::Runtime")
    }
}

impl Default for Runtime {
    fn default() -> Self {
        Self {
            header: ArcSwap::from_pointee(Header::default()),
            sink: Arc::new(SinkSlot::default()),
            snapshot: Arc::new(ArcSwap::from_pointee(Snapshot::default())),
            db: Arc::new(ArcSwap::from_pointee(None)),
            cfg: Arc::new(ArcSwap::from_pointee(Config::default())),
            level: Arc::new(AtomicU64::new(0)),
            running: Mutex::new(None),
            feed: Arc::new(Feed::default()),
            feed_enabled: std::sync::atomic::AtomicBool::new(false),
            discovery_enabled: std::sync::atomic::AtomicBool::new(false),
            export_node: ArcSwap::from_pointee((String::new(), false)),
            generation: AtomicU64::new(0),
            applied: Mutex::new(0),
        }
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// REQ: DSC-906 (owner decision 2026-12-01; T31.9b sixth review) - one source's counts as the
/// status shows them: the source by its label at `level` (its configured name hashed whole at
/// level 1, matched whole against the configured `sources`).
fn source_status(
    x: &thread::SourceSnap,
    sources: &super::privacy::Sources,
    level: u8,
) -> CmdbSourceStatus {
    CmdbSourceStatus {
        source: super::privacy::source_label(&sources.resolve(&x.source), level),
        records: x.records,
        held: x.held,
        last_batch_unix: x.last_at,
        complete: x.complete,
        batches: x.batches,
    }
}

impl Runtime {
    /// The queue the feeds push to (the discovery thread's SNMP, UniFi and Home Assistant reads).
    pub(crate) fn sink(&self) -> Arc<SinkSlot> {
        Arc::clone(&self.sink)
    }

    /// A new generation for one reconcile, taken where the reload is handled so that reconciles
    /// that run late can be ordered.
    pub(crate) fn next_generation(&self) -> u64 {
        self.generation
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1)
    }

    /// Starts, stops or restarts the CMDB so that it runs exactly when the configuration says this
    /// node should run it. Reconciles run one at a time, and one older than the newest applied is
    /// skipped (two quick reloads, on then off, cannot leave it running).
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
        let me: Me<'_> = own.me();
        // REQ: DSC-918 (T31.9c) - the identity prefix the export names records by (the feed's).
        self.export_node.store(Arc::new((
            feeds
                .prefix
                .clone()
                .unwrap_or_else(|| crate::http::node_name(cfg)),
            feeds.prefix.is_none(),
        )));
        // The CMDB shares `[discovery]`'s gate: its node, else the primary, never a pod or a witness.
        let designated = gate::designated(&cfg.discovery, me);
        let want_cmdb = cfg.cmdb.enabled && designated;
        // REQ: DSC-918 (ADR-1005 section 12) - never at privacy level 2 and above (a validation
        // error, so a loaded configuration cannot ask for it; checked again here).
        let level = cfg.telemetry.qlog.privacy_level;
        let topology = cfg.discovery.enabled && cfg.cmdb_feed.enabled && level < 2;
        let want_feed = (cfg.cmdb_feed.enabled && designated && level < 2)
            .then(|| (cfg.cmdb_feed.clone(), level, topology));
        let want = want_cmdb || want_feed.is_some();
        self.feed_enabled
            .store(cfg.cmdb_feed.enabled, Ordering::Relaxed);
        self.discovery_enabled
            .store(cfg.discovery.enabled, Ordering::Relaxed);
        self.header.store(Arc::new(Header {
            enabled: cfg.cmdb.enabled,
            designated,
            node: cfg.discovery.node.as_ref().map(|n| n.as_str().to_owned()),
        }));
        self.cfg.store(Arc::new(cfg.clone()));
        self.level.store(
            u64::from(cfg.telemetry.qlog.privacy_level),
            Ordering::Relaxed,
        );
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(r) = running.as_ref()
            && want
            && r.section == cfg.cmdb
            && r.cmdb == want_cmdb
            && r.feed == want_feed
        {
            // The configuration may have changed under it (a client, a subnet, an upstream): read
            // the feeds now, not at the next minute.
            r.inbox.command(Cmd::Tick);
            return;
        }
        if let Some(r) = running.take() {
            self.stop_running(r);
        }
        if !want {
            return;
        }
        let inbox = Arc::new(Inbox::default());
        let node = crate::http::node_name(cfg);
        let feed_args = want_feed.as_ref().map(|(f, level, topology)| {
            // A new epoch: the companion's cursor of the old one answers 410 and it takes a
            // snapshot (design section 3.3).
            self.feed.start_with_topology(
                &own.node_id,
                f.effective_ring_mib(*topology),
                *level,
                *topology,
            );
            thread::FeedArgs {
                feed: Arc::clone(&self.feed),
                prefix: feeds.prefix.clone().unwrap_or_else(|| node.clone()),
                named_prefix: feeds.prefix.is_none(),
                collector: own.node_id.clone(),
            }
        });
        let args = thread::Args {
            data_dir: data_dir.to_path_buf(),
            inbox: Arc::clone(&inbox),
            snapshot: Arc::clone(&self.snapshot),
            db: Arc::clone(&self.db),
            cfg: Arc::clone(&self.cfg),
            feeds,
            node,
            clock: None,
            cmdb: want_cmdb,
            feed: feed_args,
        };
        match thread::spawn(args) {
            Ok(join) => {
                self.sink.set(Some(Arc::clone(&inbox)));
                tracing::info!(
                    node = %own.node_id,
                    cmdb = want_cmdb,
                    feed = want_feed.is_some(),
                    "the CMDB's thread started on this node"
                );
                *running = Some(Running {
                    inbox,
                    join,
                    section: cfg.cmdb.clone(),
                    cmdb: want_cmdb,
                    feed: want_feed,
                });
            }
            Err(e) => {
                self.feed.stop();
                tracing::warn!(error = %e, "the CMDB could not start; DNS is unaffected");
            }
        }
    }

    fn stop_running(&self, r: Running) {
        // Feeds stop pushing first, then the thread flushes and exits, then the API's handle goes.
        self.sink.set(None);
        r.inbox.stop();
        let _ = r.join.join();
        self.feed.stop();
        self.db.store(Arc::new(None));
        self.snapshot.store(Arc::new(Snapshot::default()));
    }

    /// Stops the CMDB, if it runs (shutdown).
    pub(crate) fn stop(&self) {
        let r = self
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(r) = r {
            self.stop_running(r);
        }
    }

    /// The database, while the CMDB runs here.
    pub(crate) fn db(&self) -> Option<Arc<CmdbDb>> {
        (**self.db.load()).clone()
    }

    /// Opens a test CMDB database at `path`, seeds one CI row, and attaches it without spawning
    /// the full CMDB thread. Kept inside `cmdb/` so no file outside `cmdb/` touches the store.
    #[cfg(test)]
    pub(crate) fn seed_test_ci(
        &self,
        path: &std::path::Path,
        id: &str,
        ty: &str,
        kind: Option<&str>,
        name: Option<&str>,
    ) {
        let db = CmdbDb::open(path).expect("open test cmdb");
        db.write(|ops| {
            ops.ci_put(&wrendns_store::cmdb::CiRow {
                id: id.to_owned(),
                ty: ty.to_owned(),
                kind: kind.map(ToOwned::to_owned),
                name: name.map(ToOwned::to_owned),
                parent: None,
                flags: 0,
                first_seen: 1,
            })
        })
        .expect("seed test ci");
        self.db.store(Arc::new(Some(Arc::new(db))));
    }

    /// REQ: DSC-918 (T31.9b) - the observation feed on this node.
    pub(crate) fn feed(&self) -> Arc<Feed> {
        Arc::clone(&self.feed)
    }

    /// REQ: DSC-918 - the feed's status as this node sees it.
    pub(crate) fn feed_status(&self) -> wrendns_api::observations_api::ObservationStatus {
        let level = u8::try_from(self.level.load(Ordering::Relaxed)).unwrap_or(u8::MAX);
        self.feed.status_with_discovery(
            self.feed_enabled.load(Ordering::Relaxed),
            level,
            self.discovery_enabled.load(Ordering::Relaxed),
        )
    }

    /// The privacy level names are shown at.
    pub(crate) fn level(&self) -> u8 {
        u8::try_from(self.level.load(Ordering::Relaxed)).unwrap_or(u8::MAX)
    }

    /// The problem a request gets when the CMDB does not run on this node (503 with a hint).
    /// REQ: DSC-918 (owner decision 2026-12-01; T31.9b tenth round) - the hint names the
    /// designated node by [`Self::designated_node`], hashed at level 1 as everywhere it shows.
    pub(crate) fn not_here(&self) -> Problem {
        let h = (**self.header.load()).clone();
        let node = self.designated_node(h.node.as_deref());
        wrendns_api::cmdb_api::not_here(h.enabled, node.as_deref())
    }

    /// REQ: DSC-918 (owner decision 2026-12-01; ADR-1118 note (m) item (54)) - the node
    /// `[discovery] node` names, as the status and the 503 hint show it: clear at level 0, at
    /// level 1 by [`super::privacy::node_label`], the label a listener's `node` and the node's own
    /// record show (a cluster member's ID stays clear).
    fn designated_node(&self, node: Option<&str>) -> Option<String> {
        node.map(|n| super::privacy::node_label(n, self.level()))
    }

    /// REQ: DSC-918 (T31.9b eleventh round) - the clear `[discovery] node`, for readers inside the
    /// node that match it against the cluster's members (a forwarded feed read finds its producer
    /// by it). Never shown: the status and the hint show [`Self::designated_node`].
    pub(crate) fn designated_node_clear(&self) -> Option<String> {
        self.header.load().node.clone()
    }

    /// The database for a request, or the 503 that says where the CMDB is.
    pub(crate) fn db_or_503(&self) -> Result<Arc<CmdbDb>, Problem> {
        self.db().ok_or_else(|| self.not_here())
    }

    /// REQ: DSC-918 (T31.9c, ADR-1118 point 10) - one page of the CMDB export (`wrendns.cmdb-export/1`)
    /// on this node: 503 unless the CMDB runs here, 422 at privacy level 2 and above (the feed's rule).
    pub(crate) fn export(&self, after: Option<&str>, limit: usize) -> Result<String, Problem> {
        let level = self.level();
        if level >= 2 {
            return Err(wrendns_api::observations_api::privacy_refused(level));
        }
        let db = self.db_or_503()?;
        let sources = self.sources();
        let node = self.export_node.load();
        let ctx = super::export::Ctx {
            prefix: &node.0,
            named_prefix: node.1,
            level,
            sources: &sources,
        };
        super::export::page(&db, &ctx, after, limit)
    }

    /// REQ: DSC-906, DSC-918 (T31.9b sixth review) - the configured sources, for the labels of the
    /// sources the store holds by their composed key.
    pub(crate) fn sources(&self) -> super::privacy::Sources {
        super::privacy::Sources::configured(&self.cfg.load())
    }

    /// The status the API shows. REQ: DSC-906 (owner decision 2026-12-01; T31.9b sixth review) - at
    /// privacy level 1 each source's configured name is its label, as in the inventory view and the
    /// feed, for every role: the status is shown on the inventory page.
    pub(crate) fn status(&self) -> CmdbStatus {
        let h = (**self.header.load()).clone();
        let s = self.snapshot.load();
        let running = self.db().is_some();
        let level = self.level();
        let sources = self.sources();
        CmdbStatus {
            enabled: h.enabled,
            designated: h.designated,
            node_is_label: self.designated_node(h.node.as_deref()) != h.node,
            node: self.designated_node(h.node.as_deref()),
            running,
            learning_until: (running && s.learning_until > unix_now()).then_some(s.learning_until),
            cis: s
                .cis
                .iter()
                .map(|(ty, n)| CmdbCount {
                    ty: ty.clone(),
                    count: *n,
                })
                .collect(),
            records: s.records,
            records_present: s.records_present,
            proposals_open: s.proposals_open,
            sources: s
                .sources
                .iter()
                .map(|x| source_status(x, &sources, level))
                .collect(),
            queue_depth: s.queue_depth,
            dropped: CmdbDropped {
                ci: s.dropped_ci,
                record: s.dropped_record,
                batch: s.dropped_batch,
            },
            caps: CmdbCaps {
                cis: u64::try_from(MAX_CIS).unwrap_or(0),
                records: u64::try_from(MAX_RECORDS).unwrap_or(0),
                records_per_ci: u64::try_from(MAX_RECORDS_PER_CI).unwrap_or(0),
            },
            disk_bytes: s.disk_bytes,
            index_bytes: s.index_bytes,
            head_epoch: s.head.0,
            head_seq: s.head.1,
            last_error: s.last_error.clone(),
        }
    }

    /// REQ: DSC-906 - the Prometheus series (`wrendns_cmdb_*`): CIs by type, records by source,
    /// merge proposals, what was dropped and how long the last batch took. Nothing when the CMDB
    /// does not run on this node.
    pub(crate) fn render_metrics(&self, w: &mut wrendns_telemetry::prom::PromWriter) {
        if self.db().is_none() {
            return;
        }
        let s = self.snapshot.load();
        w.family("wrendns_cmdb_cis", "gauge", "Configuration items by type.");
        for (ty, n) in &s.cis {
            w.sample("wrendns_cmdb_cis", &[("type", ty)], *n);
        }
        w.family(
            "wrendns_cmdb_records",
            "gauge",
            "Source records held, by source instance.",
        );
        // REQ: DSC-906, DSC-918 (T31.9b seventh review; ADR-1118 note (m)) - each source by its
        // label at level 1, as the status shows it: metrics leave the node.
        let (level, sources) = (self.level(), self.sources());
        for x in &s.sources {
            let label = super::privacy::source_label(&sources.resolve(&x.source), level);
            w.sample("wrendns_cmdb_records", &[("source", &label)], x.held);
        }
        w.family(
            "wrendns_cmdb_proposals_open",
            "gauge",
            "Merge proposals waiting for a person.",
        );
        w.sample("wrendns_cmdb_proposals_open", &[], s.proposals_open);
        w.family(
            "wrendns_cmdb_dropped_total",
            "counter",
            "Things dropped at a cap: a CI refused, a record dropped, a batch the sink dropped.",
        );
        w.sample(
            "wrendns_cmdb_dropped_total",
            &[("kind", "ci")],
            s.dropped_ci,
        );
        w.sample(
            "wrendns_cmdb_dropped_total",
            &[("kind", "record")],
            s.dropped_record,
        );
        w.sample(
            "wrendns_cmdb_dropped_total",
            &[("kind", "batch")],
            s.dropped_batch,
        );
        w.family(
            "wrendns_cmdb_queue_depth",
            "gauge",
            "Source batches waiting in the CMDB's sink.",
        );
        w.sample("wrendns_cmdb_queue_depth", &[], s.queue_depth);
        w.family(
            "wrendns_cmdb_batch_seconds",
            "gauge",
            "How long the last ingested batch took.",
        );
        #[allow(clippy::cast_precision_loss)]
        let secs = (s.batch_micros as f64) / 1_000_000.0;
        w.sample("wrendns_cmdb_batch_seconds", &[], secs);
    }

    /// REQ: DSC-903 - a manual change on the CMDB's thread (a dry run only previews). The API asks
    /// the thread, which does it between batches, and waits at most 20 seconds.
    pub(crate) async fn manual(&self, w: CmdbWrite) -> Result<CmdbChange, Problem> {
        let inbox = {
            let r = self.running.lock().unwrap_or_else(PoisonError::into_inner);
            r.as_ref().map(|r| Arc::clone(&r.inbox))
        };
        // The thread may run for the observation feed alone: then there is no CMDB to change.
        let Some(inbox) = inbox.filter(|_| self.db().is_some()) else {
            return Err(self.not_here());
        };
        // REQ: DSC-903, DSC-918 (T31.9b seventh review; ADR-1118 note (m)) - at privacy level 1
        // a change names a record as the inventory shows it (its source's label and its key as
        // shown), and its answer shows the records it moves the same way.
        let level = self.level();
        let sources = self.sources();
        // REQ: DSC-918 (T31.9b eighth review; ADR-1118 note (m)) - labels the page chose the
        // records with that are no longer the node's (a new hash key, another privacy level) name
        // nothing now: the page is told to reload, not that the record is gone.
        if let Some(sent) = &w.labels
            && !matches!(w.op, CmdbOp::Merge { .. })
            && *sent != super::view::labels(level)
        {
            return Err(Problem::new(
                Code::LabelsChanged,
                "the inventory's labels changed since the page was loaded",
            )
            .hint(
                "The node took a new hash key or another privacy level. Reload the inventory and choose the record again.",
            ));
        }
        let op = match w.op {
            CmdbOp::Link { source, key, to } => ManualOp::Link {
                record: RecRef { source, key },
                to,
            },
            CmdbOp::Unlink { source, key, .. } => ManualOp::Unlink {
                record: RecRef { source, key },
            },
            CmdbOp::Merge { from, into } => ManualOp::Merge { from, into },
            CmdbOp::Split { device, records } => ManualOp::Split {
                device,
                records: records
                    .into_iter()
                    .map(|r| RecRef {
                        source: r.source,
                        key: r.key,
                    })
                    .collect(),
            },
        };
        let op = if level == 0 {
            op
        } else {
            let db = self.db().ok_or_else(|| self.not_here())?;
            let s = sources.clone();
            tokio::task::spawn_blocking(move || shown_op(&db, op, level, &s))
                .await
                .map_err(|_| Problem::internal("the CMDB's record lookup did not finish"))??
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        inbox.command(Cmd::Manual {
            op,
            by: w.by,
            reason: w.reason.unwrap_or_default(),
            dry_run: w.dry_run,
            reply: tx,
        });
        let out = tokio::time::timeout(std::time::Duration::from_secs(20), rx)
            .await
            .map_err(|_| {
                Problem::unavailable("the CMDB did not answer in time")
                    .hint("It is busy ingesting; try again in a moment. DNS is unaffected.")
            })?
            .map_err(|_| self.not_here())?;
        match out {
            Ok(o) => Ok(CmdbChange {
                op: o.preview.op,
                applied: o.applied,
                moves: o
                    .preview
                    .moves
                    .into_iter()
                    .map(|m| {
                        let own = sources.resolve(&m.source);
                        CmdbMove {
                            source: super::privacy::source_label(&own, level),
                            key: super::view::shown_key(&own, &m.key, level),
                            from: m.from,
                            to: m.to,
                            why: m.why.to_owned(),
                        }
                    })
                    .collect(),
                devices: o.preview.devices,
                notes: o.preview.notes,
                result: o.result,
            }),
            Err(e) => Err(manual_problem(e, level)),
        }
    }
}

/// REQ: DSC-903, DSC-918 (T31.9b seventh and eighth reviews) - a refused manual change as the API
/// answers it. At level 1 nothing the CMDB names a record by is echoed: a record not found after
/// the lookup (it left since the page was loaded) and a split that names a record of another
/// device get generic texts, since their texts hold the stored (clear) source and key; a CI id is
/// the caller's own. At level 0 the texts name the record, as before the seventh review.
fn manual_problem(e: ManualError, level: u8) -> Problem {
    let hint = "Preview it first with ?dryRun=true, and pick a record or device it applies to.";
    match e {
        ManualError::NotFound(s) if level > 0 && !s.starts_with("no CI") => {
            Problem::not_found("the record is gone (it may have left since the page was loaded)")
        }
        ManualError::NotFound(s) => Problem::not_found(s),
        ManualError::NotOnDevice(_) if level > 0 => {
            Problem::new(Code::Conflict, "a chosen record is not on this device").hint(hint)
        }
        ManualError::Invalid(s) | ManualError::NotOnDevice(s) => {
            Problem::new(Code::Conflict, s).hint(hint)
        }
        ManualError::Db(s) => Problem::internal(s),
    }
}

/// REQ: DSC-903, DSC-918 (T31.9b seventh review) - a manual change's record references, given as
/// the inventory shows them at level 1, as the stored records they name (`view::find_shown`). A
/// reference that names no record as shown is not found: the answer is the same whether or not a
/// record holds the clear name, so a caller cannot confirm one.
fn shown_op(
    db: &CmdbDb,
    op: ManualOp,
    level: u8,
    sources: &super::privacy::Sources,
) -> Result<ManualOp, Problem> {
    let find = |r: RecRef| -> Result<RecRef, Problem> {
        match super::view::find_shown(db, &r.source, &r.key, level, sources) {
            Ok(Some((source, key))) => Ok(RecRef { source, key }),
            // The reference is not echoed: the answer is the same for any reference that names
            // no record as shown.
            Ok(None) => Err(Problem::not_found(
                "no record with that source and key as the inventory shows them",
            )
            .hint(
                "At privacy level 1 a record is named by the source and key the inventory page shows; they change when the node takes a new hash key or privacy level, so reload the inventory.",
            )),
            Err(e) => Err(Problem::internal(e.to_string())),
        }
    };
    Ok(match op {
        ManualOp::Link { record, to } => ManualOp::Link {
            record: find(record)?,
            to,
        },
        ManualOp::Unlink { record } => ManualOp::Unlink {
            record: find(record)?,
        },
        ManualOp::Split { device, records } => ManualOp::Split {
            device,
            records: records.into_iter().map(find).collect::<Result<_, _>>()?,
        },
        m @ ManualOp::Merge { .. } => m,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own(primary: bool) -> Own {
        Own {
            node_id: "n1".into(),
            name: "n1".into(),
            primary,
            ephemeral: false,
            witness: false,
        }
    }

    fn cfg(toml: &str) -> Config {
        wrendns_config::Loader::new()
            .toml_str("t", toml)
            .load()
            .unwrap()
            .config
    }

    /// REQ: DSC-906 (owner decision 2026-12-01; T31.9b sixth review) - the status's per-source
    /// counts show each configured source by its label at level 1, whatever its name holds (a
    /// router's name matched whole, with its feed), and as it is at level 0; a source that is not
    /// one of several keeps its name.
    #[test]
    fn dsc_906_the_status_shows_a_sources_label_at_level_1() {
        // REQ: DSC-918 (T31.9b seventh review) - labels computed now are compared with output
        // made later: no test may change the process-wide key between.
        let _key = crate::privacy::test_key_lock();
        let c = cfg(
            "[[router]]\nname = \"secret#secret-hash\"\ntype = \"unifi\"\nurl = \"https://192.0.2.1\"\n\
             api_key_ref = \"k\"\n\
             [[router]]\nname = \"secret|secret-pipe\"\ntype = \"unifi\"\nurl = \"https://192.0.2.2\"\n\
             api_key_ref = \"k\"\n",
        );
        let sources = super::super::privacy::Sources::configured(&c);
        let snap = |source: &str| thread::SourceSnap {
            source: source.into(),
            ..thread::SourceSnap::default()
        };
        let shown = |s: &str| super::super::view::shown(s, 1);
        for (stored, label) in [
            (
                "unifi:secret#secret-hash#devices",
                format!("unifi:{}#devices", shown("secret#secret-hash")),
            ),
            (
                "unifi:secret|secret-pipe",
                format!("unifi:{}", shown("secret|secret-pipe")),
            ),
            ("snmp:secret-gone", format!("snmp:{}", shown("secret-gone"))),
            ("neighbor", "neighbor".to_owned()),
        ] {
            let s = source_status(&snap(stored), &sources, 1);
            assert_eq!(s.source, label, "{stored}");
            assert!(!s.source.contains("secret"), "{stored}");
            assert_eq!(source_status(&snap(stored), &sources, 0).source, stored);
        }
    }

    /// REQ: DSC-903, DSC-918 (T31.9b eighth review) - a refused manual change names no stored
    /// record at level 1: a record gone after the lookup (404) and a split naming a record of
    /// another device (409) get generic texts; a CI id, the caller's own, is still named. At level
    /// 0 both name the record as before.
    #[test]
    fn dsc_918_a_refused_manual_change_names_no_record_at_level_1() {
        let gone = || ManualError::NotFound("no record `zqmark-key` from `unifi:zqmark`".into());
        let split = || {
            ManualError::NotOnDevice(
                "the record `zqmark-key` from `unifi:zqmark` is not on this device".into(),
            )
        };
        for (e, status) in [(gone(), 404), (split(), 409)] {
            let p = manual_problem(e.clone(), 1);
            assert_eq!(p.code_status().as_u16(), status, "{e:?}");
            let text = serde_json::to_string(&p).unwrap();
            assert!(!text.contains("zqmark"), "{text}");
            let open = manual_problem(e, 0);
            assert_eq!(open.code_status().as_u16(), status);
            assert!(open.detail.contains("`zqmark-key` from `unifi:zqmark`"));
        }
        let ci = manual_problem(ManualError::NotFound("no CI `ci_0`".into()), 1);
        assert_eq!(ci.detail, "no CI `ci_0`");
    }

    /// REQ: DSC-901 (`dsc_901_off_by_default_starts_nothing`) - a node with the section off reports it
    /// off, starts no thread and writes no file; asking it for CIs is 503 with a hint.
    #[test]
    fn dsc_901_off_by_default_starts_nothing() {
        let rt = Runtime::default();
        let dir = tempfile::tempdir().unwrap();
        let g = rt.next_generation();
        rt.reconcile(
            g,
            &Config::default(),
            dir.path(),
            &own(true),
            Feeds::default(),
        );
        let s = rt.status();
        assert!(!s.enabled && !s.running);
        assert!(
            s.designated,
            "the standalone node would run it if it were enabled"
        );
        assert!(!dir.path().join("cmdb.db").exists());
        let e = rt.db_or_503().unwrap_err();
        assert_eq!(e.status, 503);
    }

    /// REQ: DSC-901, DSC-906 (ADR-1005 section 1) - the CMDB shares `[discovery]`'s gate: with a node
    /// named, only that node runs it; with none, the primary; `[discovery]` need not be on.
    #[test]
    fn dsc_906_runs_on_the_node_discovery_designates() {
        let on = "[cmdb]\nenabled = true\n";
        let dir = tempfile::tempdir().unwrap();
        // A replica with no node named does not run it.
        let rt = Runtime::default();
        let g = rt.next_generation();
        rt.reconcile(g, &cfg(on), dir.path(), &own(false), Feeds::default());
        assert!(!rt.status().designated && !rt.status().running);
        // The primary does, with discovery itself off.
        let g = rt.next_generation();
        rt.reconcile(g, &cfg(on), dir.path(), &own(true), Feeds::default());
        for _ in 0..100 {
            if rt.status().running {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let s = rt.status();
        assert!(s.designated && s.running, "{s:?}");
        assert!(dir.path().join("cmdb.db").exists());
        // Naming another node stops it here, and the 503 names that node.
        let named = format!("{on}[discovery]\nnode = \"pi-b\"\n");
        let g = rt.next_generation();
        rt.reconcile(g, &cfg(&named), dir.path(), &own(true), Feeds::default());
        let s = rt.status();
        assert!(!s.designated && !s.running);
        assert_eq!(s.node.as_deref(), Some("pi-b"));
        let e = rt.db_or_503().unwrap_err();
        assert!(
            e.hint.as_deref().is_some_and(|h| h.contains("pi-b")),
            "{e:?}"
        );
        rt.stop();
    }

    /// REQ: DSC-918 (T31.9b; `dsc_918_producer_follows_the_switch_and_the_gate`) - with the feed off
    /// (no companion paired) the producer does not run and the ring holds nothing; with it on, the
    /// designated node produces even with `[discovery]` and `[cmdb]` off, opens no CMDB database, and
    /// a replica does not; a change of `ring_mib` starts a new epoch; turning it off frees the ring.
    #[test]
    fn dsc_918_producer_follows_the_switch_and_the_gate() {
        let dir = tempfile::tempdir().unwrap();
        let rt = Runtime::default();
        let g = rt.next_generation();
        rt.reconcile(
            g,
            &Config::default(),
            dir.path(),
            &own(true),
            Feeds::default(),
        );
        assert!(!rt.feed().running(), "off by default: nothing runs");
        assert!(rt.running.lock().unwrap().is_none(), "no thread either");
        let s = rt.feed_status();
        assert!(!s.enabled && !s.running && s.ring_capacity_bytes == 0);
        // On, on the primary, with discovery and the CMDB off.
        let on = cfg("[cmdb_feed]\nenabled = true\n");
        assert!(!on.discovery.enabled && !on.cmdb.enabled);
        let g = rt.next_generation();
        rt.reconcile(g, &on, dir.path(), &own(true), Feeds::default());
        assert!(rt.feed().running());
        let s = rt.feed_status();
        assert!(s.enabled && s.running);
        assert_eq!(s.ring_capacity_bytes, 2 << 20);
        assert_eq!(s.producer.as_deref(), Some("n1"));
        assert!(
            !dir.path().join("cmdb.db").exists(),
            "no CMDB database for the feed"
        );
        assert!(rt.db().is_none(), "and no CMDB reads");
        let epoch = s.epoch.clone().unwrap();
        // A new ring size: a new epoch.
        let g = rt.next_generation();
        rt.reconcile(
            g,
            &cfg("[cmdb_feed]\nenabled = true\nring_mib = 4\n"),
            dir.path(),
            &own(true),
            Feeds::default(),
        );
        let s = rt.feed_status();
        assert_eq!(s.ring_capacity_bytes, 4 << 20);
        assert_ne!(s.epoch.unwrap(), epoch);
        // A replica (no node named) does not produce.
        let g = rt.next_generation();
        rt.reconcile(g, &on, dir.path(), &own(false), Feeds::default());
        assert!(!rt.feed().running());
        // A named replica does.
        let named = cfg("[cmdb_feed]\nenabled = true\n[discovery]\nnode = \"n1\"\n");
        let g = rt.next_generation();
        rt.reconcile(g, &named, dir.path(), &own(false), Feeds::default());
        assert!(rt.feed().running());
        // Off again: the ring is freed.
        let g = rt.next_generation();
        rt.reconcile(
            g,
            &Config::default(),
            dir.path(),
            &own(true),
            Feeds::default(),
        );
        assert!(!rt.feed().running());
        assert!(rt.running.lock().unwrap().is_none());
        rt.stop();
    }

    /// REQ: DSC-901 - two reloads whose reconciles run out of order: the older one (on) is skipped.
    #[test]
    fn dsc_901_reconciles_apply_in_order() {
        let rt = Runtime::default();
        let dir = tempfile::tempdir().unwrap();
        let g_on = rt.next_generation();
        let g_off = rt.next_generation();
        rt.reconcile(
            g_off,
            &Config::default(),
            dir.path(),
            &own(true),
            Feeds::default(),
        );
        rt.reconcile(
            g_on,
            &cfg("[cmdb]\nenabled = true\n"),
            dir.path(),
            &own(true),
            Feeds::default(),
        );
        assert!(!rt.status().enabled && !rt.status().running);
        rt.stop();
    }
}
