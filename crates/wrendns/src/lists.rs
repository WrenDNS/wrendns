//! Wiring for the list fetcher and compiler (`spec/05` §3.4): startup, reload, and the
//! `wrendns lists` commands.
//!
//! REQ: FLT-003, FLT-004. Both run only where lists are compiled: role `all` or `controller`.
//! Failures here are logged and never affect DNS (AGENTS.md rule 5).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{error, info, warn};
use wrendns_config::{Config, Role};
use wrendns_filter::compile::{CompileOptions, CompileReport, ListData, ListInput, compile_live};
use wrendns_filter::fetch::{Client, FetchSettings, Fetcher, ListSpec, Outcome, Store};
use wrendns_filter::matcher::{Lookup, Matcher};
use wrendns_filter::parse::{ListOptions, parse_list};
use wrendns_filter::snapshot::{MANIFEST, Manifest, Snapshot};

use crate::pipeline::Pipeline;

fn build_fetcher(cfg: &Config) -> Result<Arc<Fetcher>, String> {
    let data_dir = Path::new(cfg.node.data_dir.as_str());
    let store = Store::open(data_dir).map_err(|e| format!("{}/lists: {e}", data_dir.display()))?;
    // REQ: UPS-009 (T26.8) — the node's own resolver, like every other fetch it makes.
    // REQ: API-002 (review 06 q5) — link-local list URLs only when the operator allows them.
    let client = Client::new(crate::node_resolver::shared(), &[])?
        .allow_link_local(cfg.filter.allow_link_local_urls);
    Ok(Arc::new(Fetcher::new(
        store,
        client,
        FetchSettings::from_config(cfg),
    )))
}

/// What `/metrics` reads: fetch state and the last compile.
#[derive(Debug)]
pub(crate) struct ListsShared {
    pub(crate) fetcher: Arc<Fetcher>,
    pub(crate) compiled: Mutex<Option<Compiled>>,
}

/// The newest snapshot on disk.
#[derive(Debug, Clone)]
pub(crate) struct Compiled {
    pub(crate) manifest: Manifest,
    /// Wall time of the compile that produced it (0 if it was already on disk).
    pub(crate) seconds: f64,
}

/// What to compile: enabled lists in config order (a list's position is its ID).
#[derive(Debug, Clone, PartialEq, Eq)]
struct CompileSpec {
    name: String,
    options: ListOptions,
}

fn compile_specs(cfg: &Config) -> Vec<CompileSpec> {
    cfg.list
        .iter()
        .filter(|l| l.enabled)
        .map(|l| CompileSpec {
            name: l.name.to_string(),
            options: ListOptions {
                kind: l.kind,
                match_mode: l.match_mode,
                format: l.format,
            },
        })
        .collect()
}

/// The running fetcher and compiler.
pub(crate) struct Lists {
    pub(crate) shared: Arc<ListsShared>,
    specs: watch::Sender<Arc<Vec<ListSpec>>>,
    compile_specs: watch::Sender<Arc<Vec<CompileSpec>>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Lists {
    /// Starts the background fetcher and compiler if this node compiles lists and any are
    /// configured. Compiled snapshots are published to `pipeline`'s filter.
    pub(crate) fn start(cfg: &Config, pipeline: &Arc<Pipeline>) -> Option<Self> {
        let any_service = cfg.group.iter().any(|g| !g.blocked_services.is_empty());
        // REQ: FLT-901 — a group with categories or ad block brings its own lists.
        let any_category = !wrendns_config::categories::used_sources(cfg).is_empty();
        if cfg.node.role == Role::Resolver || (cfg.list.is_empty() && !any_service && !any_category)
        {
            return None;
        }
        let fetcher = match build_fetcher(cfg) {
            Ok(f) => f,
            Err(e) => {
                error!("lists: {e}; lists won't be downloaded (DNS is unaffected)");
                return None;
            }
        };
        let specs = ListSpec::from_config(&wrendns_config::categories::expand_lists(cfg));
        info!(
            lists = specs.iter().filter(|s| s.enabled).count(),
            dir = %fetcher.store().dir().display(),
            "list fetcher started"
        );
        let (specs_tx, specs_rx) = watch::channel(Arc::new(specs));
        let (changed_tx, changed) = watch::channel(0);
        let (compile_tx, compile_rx) = watch::channel(Arc::new(compile_specs(
            &wrendns_config::categories::expand_lists(cfg),
        )));
        let shared = Arc::new(ListsShared {
            fetcher: Arc::clone(&fetcher),
            compiled: Mutex::new(None),
        });
        let settings = CompileSettings::from_config(cfg);
        let tasks = vec![
            tokio::spawn(Arc::clone(&fetcher).run(specs_rx, changed_tx)),
            tokio::spawn(compile_loop(
                Arc::clone(&shared),
                settings,
                compile_rx,
                changed,
                Publisher::new(Arc::clone(pipeline)),
            )),
        ];
        Some(Self {
            shared,
            specs: specs_tx,
            compile_specs: compile_tx,
            tasks,
        })
    }

    /// Applies a reloaded config: new, removed, or edited lists take effect at once.
    /// Fetch settings (`[filter]`) and `data_dir` need a restart.
    pub(crate) fn reload(&self, cfg: &Config) {
        let specs = ListSpec::from_config(&wrendns_config::categories::expand_lists(cfg));
        self.specs.send_if_modified(|cur| {
            if **cur == specs {
                false
            } else {
                *cur = Arc::new(specs);
                true
            }
        });
        let compile = compile_specs(&wrendns_config::categories::expand_lists(cfg));
        self.compile_specs.send_if_modified(|cur| {
            if **cur == compile {
                false
            } else {
                *cur = Arc::new(compile);
                true
            }
        });
    }

    pub(crate) fn stop(self) {
        for t in self.tasks {
            t.abort();
        }
    }
}

/// Where and how snapshots are compiled.
#[derive(Debug, Clone)]
struct CompileSettings {
    snapshots: PathBuf,
    /// Threads when nothing is filtering yet: blocking should start as soon as possible.
    threads: usize,
    /// Threads while a snapshot is already serving (list refresh, reload): nobody waits for
    /// the result, but every query competes with it for cores and memory bandwidth (T2.7).
    live_threads: usize,
    memory: usize,
    /// `[filter] fsync`.
    sync: bool,
    /// `[filter] max_regexes`.
    max_regexes: usize,
}

/// Rejected regex rules named one by one in the log and in `wrendns lists compile`.
const MAX_REGEX_LOGGED: usize = 20;

/// Snapshots kept on disk (`spec/02` §6).
const KEEP_SNAPSHOTS: usize = 3;
/// Changes arriving together (several lists updated in one refresh) compile once.
const DEBOUNCE: Duration = Duration::from_secs(2);

impl CompileSettings {
    fn from_config(cfg: &Config) -> Self {
        Self {
            snapshots: Path::new(cfg.node.data_dir.as_str()).join("snapshots"),
            threads: compile_threads(cfg.filter.compile_threads),
            live_threads: live_compile_threads(cfg.filter.compile_threads),
            // REQ: FLT-901 (ADR-994 item 5): the sort's memory is the configured amount, or a
            // quarter of what the node may use when that is less (more passes, the same result), so a
            // small node's compile peak stays inside what its category budget assumed.
            memory: usize::try_from(wrendns_config::categories::merge_budget(
                cfg.filter.compile_memory.bytes(),
                crate::host::memory_limit(),
            ))
            .unwrap_or(usize::MAX),
            sync: cfg.filter.fsync,
            max_regexes: usize::try_from(cfg.filter.max_regexes).unwrap_or(usize::MAX),
        }
    }
}

/// `0` = auto: half the available cores (cgroup-aware), between 1 and 4. Measured on a Pi 4:
/// 2M names compile in 11.6 s on one thread, 6.4 s on two, 4.7 s on three (ADR-018).
fn compile_threads(configured: u8) -> usize {
    if configured > 0 {
        return usize::from(configured);
    }
    (wrendns_net::default_workers() / 2).clamp(1, 4)
}

/// `0` = auto: one thread for a recompile under a serving snapshot. Measured on a test host
/// (12 threads, 20k qps `realistic-home`, 2.7M names): 4 threads compile in 2.1 s and raise
/// p99 by 143%; one thread takes 5.9 s and raises it by 7.5% (ADR-023).
fn live_compile_threads(configured: u8) -> usize {
    if configured > 0 {
        return usize::from(configured);
    }
    1
}

/// Snapshot versions on disk with a manifest, ascending.
fn snapshot_versions(dir: &Path) -> Vec<(u64, PathBuf)> {
    let mut out: Vec<(u64, PathBuf)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|e| {
            let v = e.file_name().to_str()?.parse::<u64>().ok()?;
            e.path().join(MANIFEST).is_file().then(|| (v, e.path()))
        })
        .collect();
    out.sort_by_key(|(v, _)| *v);
    out
}

fn read_manifest(dir: &Path) -> Option<Manifest> {
    serde_json::from_slice(&std::fs::read(dir.join(MANIFEST)).ok()?).ok()
}

/// Lists that have a stored source, with their content hashes, in ID order.
fn gather(store: &Store, specs: &[CompileSpec]) -> Vec<(CompileSpec, String, u64)> {
    specs
        .iter()
        .filter_map(|s| {
            let meta = store.load_meta(&s.name);
            Some((s.clone(), meta.content_hash?, meta.bytes))
        })
        .collect()
}

/// True if `manifest` was compiled from exactly these lists, options, and sources.
fn up_to_date(manifest: &Manifest, inputs: &[(CompileSpec, String, u64)]) -> bool {
    manifest.lists.len() == inputs.len()
        && manifest.lists.iter().zip(inputs).all(|(m, (s, hash, _))| {
            m.name == s.name
                && m.source_hash == *hash
                && m.kind == s.options.kind
                && m.match_mode == s.options.match_mode
        })
}

/// What gets a compile's matcher before its snapshot is finished, with the snapshot's directory.
type LiveFn<'a> = &'a dyn Fn(Matcher, &Path);

/// Compiles a new snapshot if the inputs changed. Blocking: call from a blocking thread.
/// REQ: FLT-003 (T10.3, ADR-145) — `live` gets the new rules' matcher before the FSTs are
/// written, with the snapshot directory it will be finished in.
fn compile_if_changed(
    store: &Store,
    settings: &CompileSettings,
    specs: &[CompileSpec],
    force: bool,
    live: Option<LiveFn<'_>>,
) -> Result<Option<(CompileReport, PathBuf)>, String> {
    let inputs = gather(store, specs);
    // Nothing downloaded yet (first start): wait for the fetcher rather than publish an
    // empty snapshot.
    if inputs.is_empty() && !specs.is_empty() {
        return Ok(None);
    }
    let versions = snapshot_versions(&settings.snapshots);
    if !force
        && let Some((_, dir)) = versions.last()
        && read_manifest(dir).is_some_and(|m| up_to_date(&m, &inputs))
    {
        return Ok(None);
    }
    std::fs::create_dir_all(&settings.snapshots)
        .map_err(|e| format!("{}: {e}", settings.snapshots.display()))?;
    let version = versions.last().map_or(1, |(v, _)| v + 1);
    let out = settings.snapshots.join(version.to_string());
    let lists: Vec<ListInput> = inputs
        .into_iter()
        .map(|(s, hash, size)| ListInput {
            name: s.name,
            options: s.options,
            data: ListData::Stored(store.clone()),
            source_hash: hash,
            size,
        })
        .collect();
    let report = compile_live(
        lists,
        &out,
        &CompileOptions {
            threads: settings.threads,
            memory_budget: settings.memory,
            version,
            sync: settings.sync,
            max_regexes: settings.max_regexes,
        },
        live.map(|f| |m: Matcher| f(m, &out)),
    )
    .map_err(|e| e.to_string())?;
    // Keep the newest few; older ones are only useful for rollback. Snapshots set aside as
    // unusable (`.broken`) have served their purpose once a new one compiled.
    let versions = snapshot_versions(&settings.snapshots);
    for (_, dir) in versions.iter().rev().skip(KEEP_SNAPSHOTS) {
        if let Err(e) = std::fs::remove_dir_all(dir) {
            warn!("cannot remove old snapshot {}: {e}", dir.display());
        }
    }
    for entry in std::fs::read_dir(&settings.snapshots)
        .into_iter()
        .flatten()
        .flatten()
    {
        if entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.ends_with(".broken"))
        {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
    Ok(Some((report, out)))
}

/// Loads compiled snapshots into the pipeline's filter (FLT-004 atomic swap). A snapshot is
/// served with the FST walk as soon as it's loaded, then again with the hash index once that
/// is built (ADR-020), so neither a cold start nor a recompile waits for the index.
#[derive(Clone)]
pub(crate) struct Publisher {
    pipeline: Arc<Pipeline>,
    /// Bumped per publish; a slow index build for an older snapshot is discarded.
    generation: Arc<AtomicU64>,
    /// REQ: FLT-003 (T10.3, ADR-145) — the matcher serving a compile's rules before its
    /// snapshot was finished, and the one it replaced (put back if the compile then fails).
    live: Arc<Mutex<Option<Live>>>,
}

/// See [`Publisher::live`].
struct Live {
    matcher: Arc<Matcher>,
    previous: Option<Arc<Matcher>>,
}

impl Publisher {
    /// A publisher of its own (a replica installs snapshots it didn't compile, CLU-003).
    pub(crate) fn new(pipeline: Arc<Pipeline>) -> Self {
        Self {
            pipeline,
            generation: Arc::new(AtomicU64::new(0)),
            live: Arc::new(Mutex::new(None)),
        }
    }

    /// REQ: FLT-003 (T10.3, ADR-145) — serves a compile's rules right away, before the FSTs
    /// of `dir` are written; [`Publisher::load`] then reuses its index. Not while the cluster
    /// is pinned to another snapshot (CLU-013).
    pub(crate) fn activate_live(&self, matcher: Matcher, dir: &Path) {
        if self.pinned_elsewhere(dir) {
            return;
        }
        self.generation.fetch_add(1, Ordering::SeqCst);
        let matcher = Arc::new(matcher);
        let previous = self
            .pipeline
            .filter
            .load_full()
            .map(|f| Arc::clone(&f.matcher));
        self.pipeline.set_filter(Some(Arc::clone(&matcher)));
        #[allow(clippy::cast_precision_loss)] // MiB for a log line
        let mib = matcher.index_bytes() as f64 / f64::from(1u32 << 20);
        info!(
            version = matcher.snapshot().map_or(0, |s| s.manifest.version),
            index_mib = format!("{mib:.1}"),
            "filter active (new rules from the merge; writing the snapshot)"
        );
        *self.live.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(Live { matcher, previous });
    }

    /// REQ: FLT-003 (ADR-145), FLT-004 — the compile that went live failed after all: the
    /// filter it replaced serves again, so a node never serves rules it has no snapshot of.
    /// (With nothing before it, the new rules stay: better than no filter.)
    pub(crate) fn revert_live(&self) {
        let Some(live) = self
            .live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        else {
            return;
        };
        let serving = self
            .pipeline
            .filter
            .load_full()
            .is_some_and(|f| Arc::ptr_eq(&f.matcher, &live.matcher));
        if let (true, Some(prev)) = (serving, live.previous) {
            self.generation.fetch_add(1, Ordering::SeqCst);
            self.pipeline.set_filter(Some(prev));
            warn!(
                "the list compile failed after its rules went live: the previous filter serves again"
            );
        }
    }

    pub(crate) fn publish(&self, dir: PathBuf) {
        // REQ: CLU-013 — a pinned cluster serves the pinned snapshot only.
        if self.pinned_elsewhere(&dir) {
            info!(dir = %dir.display(), "the cluster is pinned: the new snapshot waits until it's unpinned");
            return;
        }
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let this = self.clone();
        let spawned = std::thread::Builder::new()
            .name("wrendns-load".into())
            .spawn(move || this.load(&dir, generation));
        if let Err(e) = spawned {
            error!("cannot start the snapshot loader: {e}");
        }
    }

    /// REQ: CLU-013 — whether a pin holds another snapshot than `dir` in place.
    fn pinned_elsewhere(&self, dir: &Path) -> bool {
        self.pipeline
            .filter_pin
            .load()
            .as_deref()
            .is_some_and(|p| p.as_path() != dir)
    }

    /// REQ: FLT-004 — at a cold start (nothing is serving yet), a newest snapshot that can't
    /// be used (a torn write after a crash, a regex set the engine refuses) is set aside as
    /// `<version>.broken` and the next older one is tried, so the resolver doesn't run
    /// unfiltered until the next list change. While a snapshot is serving, the current
    /// filter simply stays, as before.
    fn fall_back(&self, dir: &Path, generation: u64) {
        if generation != 1 {
            return;
        }
        let mut broken = dir.as_os_str().to_owned();
        broken.push(".broken");
        if let Err(e) = std::fs::rename(dir, &broken) {
            warn!(dir = %dir.display(), "cannot set the unusable snapshot aside: {e}");
            return;
        }
        warn!(dir = %dir.display(), "unusable filter snapshot set aside as .broken");
        if let Some(parent) = dir.parent()
            && let Some((_, older)) = snapshot_versions(parent).last()
        {
            info!(dir = %older.display(), "trying the previous filter snapshot");
            self.load(older, generation);
        }
    }

    fn load(&self, dir: &Path, generation: u64) {
        let t = std::time::Instant::now();
        let snap = match Snapshot::open(dir) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                error!(dir = %dir.display(), "cannot load filter snapshot; keeping the current filter: {e}");
                self.fall_back(dir, generation);
                return;
            }
        };
        let version = snap.manifest.version;
        // REQ: FLT-003 (T10.3, ADR-145) — the snapshot whose rules already went live: same
        // rules, and the index is built; serve it from the snapshot without another build.
        let live = self
            .live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(live) = live
            && let Ok(Some(m)) = Matcher::reuse_index(&snap, &live.matcher)
        {
            if self.generation.load(Ordering::SeqCst) == generation && !self.pinned_elsewhere(dir) {
                self.pipeline.set_filter(Some(Arc::new(m)));
                snap.release_pages();
                info!(
                    version,
                    seconds = t.elapsed().as_secs_f64(),
                    "filter snapshot active (its lookup index was built during the compile)"
                );
                crate::server::trim_code_pages("filter index");
            }
            return;
        }
        let store = |m: Matcher| {
            if self.generation.load(Ordering::SeqCst) == generation && !self.pinned_elsewhere(dir) {
                self.pipeline.set_filter(Some(Arc::new(m)));
                true
            } else {
                false
            }
        };
        let walk = match Matcher::with_lookup(Some(Arc::clone(&snap)), Lookup::Walk) {
            Ok(m) => m,
            Err(e) => {
                error!(
                    version,
                    "cannot activate filter snapshot; keeping the current filter: {e}"
                );
                self.fall_back(dir, generation);
                return;
            }
        };
        if !store(walk) {
            return; // a newer snapshot was published meanwhile
        }
        info!(
            version,
            seconds = t.elapsed().as_secs_f64(),
            "filter active (building lookup index)"
        );
        // The index build is background work like compiling: never at the cost of queries.
        wrendns_net::background_thread();
        let t = std::time::Instant::now();
        if let Ok(m) = Matcher::with_lookup(Some(Arc::clone(&snap)), Lookup::Indexed) {
            #[allow(clippy::cast_precision_loss)] // MiB for a log line
            let mib = m.index_bytes() as f64 / f64::from(1u32 << 20);
            let lookup = m.lookup();
            if store(m) {
                // REQ: NFR-002 (T10.2) — the index answers now: the FSTs' pages can go.
                if lookup == Lookup::Indexed {
                    snap.release_pages();
                }
                // REQ: NFR-001 (T10.2) — and so can the compile's and the index build's code.
                crate::server::trim_code_pages("filter index");
                info!(
                    version,
                    ?lookup,
                    index_mib = format!("{mib:.1}"),
                    seconds = t.elapsed().as_secs_f64(),
                    "filter lookup index ready"
                );
                // REQ: FLT-003, OBS-011 (review 02-09) — the fallback must be visible.
                if lookup == Lookup::Walk {
                    warn!(
                        version,
                        list_sets = snap.manifest.stats.listsets,
                        limit = wrendns_filter::matcher::MAX_INDEXED_LISTSETS,
                        "filter lookup index not built: the snapshot has more distinct list combinations than the index holds, so lookups use the slower FST walk and its pages stay in memory (see wrendns_filter_lookup_mode)"
                    );
                }
            }
        }
    }
}

/// Recompiles whenever stored list content or the list configuration changes, and publishes
/// every new snapshot to the pipeline.
async fn compile_loop(
    shared: Arc<ListsShared>,
    settings: CompileSettings,
    mut specs: watch::Receiver<Arc<Vec<CompileSpec>>>,
    mut changed: watch::Receiver<u64>,
    publisher: Publisher,
) {
    let store = shared.fetcher.store().clone();
    // Serve the newest snapshot on disk right away (cold start, CLU-004), before any compile.
    if let Some((_, dir)) = snapshot_versions(&settings.snapshots).last()
        && let Some(manifest) = read_manifest(dir)
    {
        publisher.publish(dir.clone());
        *shared
            .compiled
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Compiled {
            manifest,
            seconds: 0.0,
        });
    }
    loop {
        let current = Arc::clone(&specs.borrow_and_update());
        changed.borrow_and_update();
        let (store2, mut settings2) = (store.clone(), settings.clone());
        // REQ: FLT-004 — a snapshot is (being) served: compile gently, off the query cores.
        if publisher.generation.load(Ordering::SeqCst) > 0 {
            settings2.threads = settings.live_threads;
        }
        // A dedicated thread, not tokio's blocking pool: compiling lowers its thread's
        // priority, and pool threads are reused for other work.
        let (tx, rx) = tokio::sync::oneshot::channel();
        let live_pub = publisher.clone();
        let spawned = std::thread::Builder::new()
            .name("wrendns-compile".into())
            .spawn(move || {
                let live = move |m: Matcher, dir: &Path| live_pub.activate_live(m, dir);
                let _ = tx.send(compile_if_changed(
                    &store2,
                    &settings2,
                    &current,
                    false,
                    Some(&live),
                ));
            });
        let result = match spawned {
            Ok(_) => rx
                .await
                .map_err(|_| "compile thread exited without a result".to_owned()),
            Err(e) => Err(format!("cannot start compile thread: {e}")),
        };
        match result {
            Ok(Ok(Some((report, dir)))) => {
                publisher.publish(dir.clone());
                // REQ: OBS-033 — a marker when the rules changed (a forced compile of the
                // same lists writes none).
                let marker = {
                    let before = shared
                        .compiled
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    crate::annotations::lists_line(
                        before.as_ref().map(|c| &c.manifest),
                        &report.manifest,
                        crate::annotations::now_ms(),
                    )
                };
                if let Some(m) = marker {
                    crate::annotations::record(m);
                }
                let st = &report.manifest.stats;
                info!(
                    version = report.manifest.version,
                    lists = report.manifest.lists.len(),
                    names = st.subtree_names + st.exact_names + st.subdomains_names,
                    regexes = st.regexes,
                    modifier_rules = st.modrules,
                    bytes_per_name = st.bytes_per_name,
                    seconds = report.timings.total.as_secs_f64(),
                    dir = %dir.display(),
                    "filter snapshot compiled"
                );
                // The first few by name; a list shipping thousands over the limit would
                // otherwise flood the log with one line each.
                for (list, line, why) in report.regex_errors.iter().take(MAX_REGEX_LOGGED) {
                    warn!(list = %list, line, "regex rejected: {why}");
                }
                if report.regex_errors.len() > MAX_REGEX_LOGGED {
                    warn!(
                        "{} more regex rules rejected (see the Lists page, or `wrendns lists compile`)",
                        report.regex_errors.len() - MAX_REGEX_LOGGED
                    );
                }
                *shared
                    .compiled
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(Compiled {
                    seconds: report.timings.total.as_secs_f64(),
                    manifest: report.manifest,
                });
            }
            Ok(Ok(None)) => {}
            // REQ: FLT-004 — a failed compile keeps the previous snapshot.
            Ok(Err(e)) | Err(e) => {
                publisher.revert_live();
                error!("list compile failed; keeping the previous snapshot: {e}");
            }
        }
        tokio::select! {
            r = changed.changed() => if r.is_err() { return },
            r = specs.changed() => if r.is_err() { return },
        }
        tokio::time::sleep(DEBOUNCE).await;
    }
}

/// `wrendns lists compile`: compile the stored lists into a new snapshot now.
pub(crate) fn compile_now(
    cfg: &Config,
    threads: Option<usize>,
    out: &mut dyn Write,
) -> Result<bool, String> {
    let data_dir = Path::new(cfg.node.data_dir.as_str());
    let store = Store::open(data_dir).map_err(|e| format!("{}/lists: {e}", data_dir.display()))?;
    let mut settings = CompileSettings::from_config(cfg);
    if let Some(t) = threads {
        settings.threads = t.max(1);
    }
    let io = |e: std::io::Error| e.to_string();
    let specs = compile_specs(&wrendns_config::categories::expand_lists(cfg));
    let missing: Vec<&str> = specs
        .iter()
        .filter(|s| store.load_meta(&s.name).content_hash.is_none())
        .map(|s| s.name.as_str())
        .collect();
    if !missing.is_empty() {
        writeln!(out, "not downloaded yet (skipped): {}", missing.join(", ")).map_err(io)?;
    }
    let Some((report, dir)) = compile_if_changed(&store, &settings, &specs, true, None)? else {
        return Ok(true);
    };
    let st = &report.manifest.stats;
    let t = &report.timings;
    writeln!(
        out,
        "snapshot {} in {}\n  names {} (subtree {}, exact {}, subdomains {}), regexes {}, modifier rules {}, list sets {}, $badfilter removed {}",
        report.manifest.version,
        dir.display(),
        st.subtree_names + st.exact_names + st.subdomains_names,
        st.subtree_names,
        st.exact_names,
        st.subdomains_names,
        st.regexes,
        st.modrules,
        st.listsets,
        st.badfiltered
    )
    .map_err(io)?;
    writeln!(
        out,
        "  {:.2} bytes/name; {:.2?} total (parse {:.2?}, merge {:.2?}, tables {:.2?}) on {} thread(s); {} sort runs spilled",
        st.bytes_per_name, t.total, t.parse, t.merge, t.tables, settings.threads, report.spilled_runs
    )
    .map_err(io)?;
    for (i, l) in st.per_list.iter().enumerate() {
        writeln!(
            out,
            "  {:<24} entries {:>9}  unique {:>9}  unsupported {:>6}  invalid {:>6}",
            report.manifest.lists[i].name, l.entries, l.unique, l.unsupported, l.invalid
        )
        .map_err(io)?;
    }
    for (list, line, why) in report.regex_errors.iter().take(MAX_REGEX_LOGGED) {
        writeln!(out, "  regex rejected: {list} line {line}: {why}").map_err(io)?;
    }
    if report.regex_errors.len() > MAX_REGEX_LOGGED {
        writeln!(
            out,
            "  ... and {} more regex rules rejected",
            report.regex_errors.len() - MAX_REGEX_LOGGED
        )
        .map_err(io)?;
    }
    Ok(report.regex_errors.is_empty())
}

/// The newest compiled snapshot as a matcher (FST walk: no index build for a one-off
/// lookup), for `wrendns explain`. `None` if nothing has been compiled yet.
pub(crate) fn newest_matcher(cfg: &Config) -> Result<Option<Matcher>, String> {
    let dir = Path::new(cfg.node.data_dir.as_str()).join("snapshots");
    let Some((_, newest)) = snapshot_versions(&dir).pop() else {
        return Ok(None);
    };
    let snap = Snapshot::open(&newest).map_err(|e| format!("{}: {e}", newest.display()))?;
    Matcher::with_lookup(Some(Arc::new(snap)), Lookup::Walk).map(Some)
}

/// Reads stored list sources (for explain's line lookups).
pub(crate) fn source_reader(cfg: &Config) -> impl Fn(&str) -> Option<Vec<u8>> + use<> {
    let store = Store::open(Path::new(cfg.node.data_dir.as_str())).ok();
    move |name| store.as_ref()?.read_source(name).ok()
}

/// `wrendns lists fetch`: refresh every enabled list once and print the result.
pub(crate) async fn fetch_once(cfg: &Config, out: &mut dyn Write) -> Result<bool, String> {
    let fetcher = build_fetcher(cfg)?;
    let specs: Vec<ListSpec> =
        ListSpec::from_config(&wrendns_config::categories::expand_lists(cfg))
            .into_iter()
            .filter(|s| s.enabled)
            .collect();
    if specs.is_empty() {
        writeln!(out, "no enabled lists in the configuration").map_err(|e| e.to_string())?;
        return Ok(true);
    }
    let results = fetcher.refresh(&specs).await;
    let status = fetcher.status();
    let mut all_ok = true;
    writeln!(
        out,
        "{:<24} {:<10} {:>12} {:>10}  note",
        "list", "result", "bytes", "lines"
    )
    .map_err(|e| e.to_string())?;
    for (name, outcome) in &results {
        let meta = status
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, m)| m.clone())
            .unwrap_or_default();
        let (result, note) = match outcome {
            Outcome::Updated => ("updated", String::new()),
            Outcome::Unchanged => ("unchanged", String::new()),
            Outcome::Held(why) => ("held", why.clone()),
            Outcome::Failed(e) => {
                all_ok = false;
                let kept = if meta.has_content() {
                    " (kept previous copy)"
                } else {
                    ""
                };
                ("FAILED", format!("{e}{kept}"))
            }
        };
        writeln!(
            out,
            "{name:<24} {result:<10} {:>12} {:>10}  {note}",
            meta.bytes, meta.lines
        )
        .map_err(|e| e.to_string())?;
    }
    writeln!(out, "stored in {}", fetcher.store().dir().display()).map_err(|e| e.to_string())?;
    Ok(all_ok)
}

/// `wrendns lists check`: parse stored sources and report (FLT-001, `spec/05` §6 stats).
pub(crate) fn check(
    cfg: &Config,
    only: &[String],
    print_rules: bool,
    out: &mut dyn Write,
) -> Result<bool, String> {
    let data_dir = Path::new(cfg.node.data_dir.as_str());
    let store = Store::open(data_dir).map_err(|e| format!("{}/lists: {e}", data_dir.display()))?;
    let io = |e: std::io::Error| e.to_string();
    let mut clean = true;
    for list in &cfg.list {
        if !only.is_empty() && !only.iter().any(|n| n == list.name.as_str()) {
            continue;
        }
        let name = list.name.as_str();
        let Ok(data) = store.read_source(name) else {
            writeln!(
                out,
                "{name}: not downloaded yet (run `wrendns lists fetch`)"
            )
            .map_err(io)?;
            continue;
        };
        let opts = ListOptions {
            kind: list.kind,
            match_mode: list.match_mode,
            format: list.format,
        };
        let mut rules = Vec::new();
        let stats = parse_list(&data, opts, |line, rule| {
            if print_rules {
                rules.push(format!("  L{line} {rule}"));
            }
        });
        writeln!(
            out,
            "{name}: {} lines, {} rules, {} comments, {} ignored, {} unsupported, {} invalid",
            stats.lines,
            stats.rules,
            stats.comments,
            stats.ignored,
            stats.unsupported,
            stats.invalid
        )
        .map_err(io)?;
        for r in &rules {
            writeln!(out, "{r}").map_err(io)?;
        }
        for s in &stats.samples {
            let kind = if s.unsupported {
                "unsupported"
            } else {
                "invalid"
            };
            writeln!(out, "  L{} {kind}: {}: {}", s.line, s.reason, s.text).map_err(io)?;
        }
        clean &= stats.invalid == 0;
    }
    Ok(clean)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrendns_filter::compile::compile;

    /// REQ: FLT-004 — at a cold start, a newest snapshot that can't be loaded (here: a torn
    /// FST file, as after a crash mid-write) is set aside and the previous one serves.
    #[test]
    fn flt_004_cold_start_falls_back_to_the_previous_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let snapshots = tmp.path().join("snapshots");
        for v in 1..=2u64 {
            let text = "||ads.example.com^\n";
            compile(
                vec![ListInput {
                    name: "ads".into(),
                    options: ListOptions::default(),
                    data: ListData::Bytes(text.as_bytes().to_vec()),
                    source_hash: wrendns_filter::fetch::content_hash(text.as_bytes()),
                    size: text.len() as u64,
                }],
                &snapshots.join(v.to_string()),
                &CompileOptions {
                    version: v,
                    ..CompileOptions::default()
                },
            )
            .unwrap();
        }
        // Version 2's FST is torn: the manifest vouches for bytes that aren't there.
        let fst = snapshots.join("2").join("subtree-0.fst");
        let bytes = std::fs::read(&fst).unwrap();
        std::fs::write(&fst, &bytes[..bytes.len() / 2]).unwrap();
        let pipeline = Pipeline::new(
            crate::pipeline::Settings::default(),
            Arc::new(wrendns_cache::Cache::new(
                wrendns_cache::CachePolicy::default(),
            )),
            Arc::new(wrendns_upstream::Router::default()),
            crate::pipeline::Policy::open(),
        );
        let publisher = Publisher::new(Arc::clone(&pipeline));
        let generation = publisher.generation.fetch_add(1, Ordering::SeqCst) + 1;
        publisher.load(&snapshots.join("2"), generation);
        let active = pipeline.filter.load();
        let version = active
            .as_ref()
            .and_then(|f| f.matcher.snapshot().map(|s| s.manifest.version));
        assert_eq!(version, Some(1), "the previous snapshot serves");
        assert!(snapshots.join("2.broken").is_dir());
        assert!(!snapshots.join("2").exists());
    }

    /// REQ: FLT-003, FLT-004 (T10.3, ADR-145) — a recompile's rules serve from the merge (a
    /// pending snapshot), the finished snapshot then serves with the same index, and a compile
    /// that fails after going live puts the previous filter back.
    #[test]
    fn flt_003_a_recompile_goes_live_before_its_snapshot_is_finished() {
        let tmp = tempfile::tempdir().unwrap();
        let snapshots = tmp.path().join("snapshots");
        let input = |text: &str| ListInput {
            name: "ads".into(),
            options: ListOptions::default(),
            data: ListData::Bytes(text.as_bytes().to_vec()),
            source_hash: wrendns_filter::fetch::content_hash(text.as_bytes()),
            size: text.len() as u64,
        };
        let opts = |version| CompileOptions {
            version,
            ..CompileOptions::default()
        };
        let pipeline = Pipeline::new(
            crate::pipeline::Settings::default(),
            Arc::new(wrendns_cache::Cache::new(
                wrendns_cache::CachePolicy::default(),
            )),
            Arc::new(wrendns_upstream::Router::default()),
            crate::pipeline::Policy::open(),
        );
        let publisher = Publisher::new(Arc::clone(&pipeline));
        let serving = || {
            let f = pipeline.filter.load_full().unwrap();
            let s = f.matcher.snapshot().unwrap();
            (s.manifest.version, s.is_pending(), f.matcher.lookup())
        };
        // Version 1 serves from its snapshot.
        compile(
            vec![input("||one.example^\n")],
            &snapshots.join("1"),
            &opts(1),
        )
        .unwrap();
        let g = publisher.generation.fetch_add(1, Ordering::SeqCst) + 1;
        publisher.load(&snapshots.join("1"), g);
        assert_eq!(serving(), (1, false, Lookup::Indexed));

        // Version 2: live from the merge, then the finished snapshot with the same index.
        let dir2 = snapshots.join("2");
        let mut was_live = None;
        compile_live(
            vec![input("||one.example^\n||two.example^\n")],
            &dir2,
            &opts(2),
            Some(|m: Matcher| {
                publisher.activate_live(m, &dir2);
                was_live = Some(serving());
            }),
        )
        .unwrap();
        assert_eq!(
            was_live,
            Some((2, true, Lookup::Indexed)),
            "served before the FSTs"
        );
        let g = publisher.generation.fetch_add(1, Ordering::SeqCst) + 1;
        publisher.load(&dir2, g);
        assert_eq!(serving(), (2, false, Lookup::Indexed));
        assert!(publisher.live.lock().unwrap().is_none());

        // Version 3 goes live, then its compile "fails": version 2 serves again.
        let dir3 = snapshots.join("3");
        compile_live(
            vec![input("||three.example^\n")],
            &dir3,
            &opts(3),
            Some(|m: Matcher| publisher.activate_live(m, &dir3)),
        )
        .unwrap();
        assert_eq!(serving().0, 3);
        publisher.revert_live();
        assert_eq!(serving(), (2, false, Lookup::Indexed));
    }

    #[test]
    fn flt_004_recompile_under_a_serving_snapshot_uses_one_thread_by_default() {
        assert_eq!(live_compile_threads(0), 1);
        assert!((1..=4).contains(&compile_threads(0)));
        // An explicit setting applies to every compile.
        assert_eq!((compile_threads(3), live_compile_threads(3)), (3, 3));
    }
}
