//! Background list fetcher (`spec/05` §3.4 step 1).
//!
//! REQ: FLT-004 — concurrent downloads (default 4) with `ETag` / `Last-Modified` conditional GETs,
//! size caps, timeouts, and per-list retries. Sources are stored as `lists/<name>.src.zst`.
//! A list that fails keeps its last good copy; the compiler (T2.3) is told only when content
//! actually changed. Nothing here touches the query path.

mod http;
mod spool;
mod store;

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};
use wrendns_config::Config;

pub use self::http::{
    BasicAuth, BodyInfo, BodySink, BodyStream, Client, Conditional, HttpError, Resolve, Response,
    Streamed, SystemResolver, is_link_local_or_metadata,
};
pub use self::store::{ListMeta, SourceInfo, Store, content_hash, count_lines};

/// Where a list's rules come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListSource {
    Url(String),
    /// REQ: FLT-901 (ADR-995 item 1) — a source whose file name changes: `meta_url` names the
    /// current one (`blocklist.raw_url` in a small JSON file), which must start with `prefix`.
    UrlMeta {
        meta_url: String,
        prefix: String,
    },
    Path(PathBuf),
    Inline(Vec<String>),
}

impl ListSource {
    /// Identifies the source in stored metadata; a change invalidates the stored copy's
    /// validators. Inline rules are identified by their hash, so editing them re-stores.
    pub fn key(&self) -> String {
        match self {
            Self::Url(u) => u.clone(),
            Self::UrlMeta { meta_url, .. } => format!("meta:{meta_url}"),
            Self::Path(p) => format!("file:{}", p.display()),
            Self::Inline(rules) => {
                format!(
                    "{}{}",
                    store::INLINE_SOURCE_PREFIX,
                    &content_hash(rules.join("\n").as_bytes())[..16]
                )
            }
        }
    }
}

/// One list to keep fresh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListSpec {
    pub name: String,
    pub source: ListSource,
    pub refresh: Duration,
    pub max_bytes: u64,
    /// Disabled in the configuration: its stored files are kept (so re-enabling it needs no
    /// download, ADR-016), but it is never refreshed.
    pub enabled: bool,
    /// REQ: FLT-906 (T40.9) - how its text is read, so a download is checked the way it is
    /// compiled (a zone file is not a list of one name per line).
    pub format: wrendns_config::ListFormat,
}

/// REQ: FLT-901 — a `cat-` list whose catalog source resolves its URL through a JSON file is
/// fetched that way; any other URL is fetched as it is.
fn category_source(name: &str, url: &str) -> ListSource {
    if let Some(s) = wrendns_config::categories::source_of_list(name)
        && s.resolve.is_some()
        && s.url == url
        && let Some(prefix) = &s.url_prefix
    {
        return ListSource::UrlMeta {
            meta_url: url.to_owned(),
            prefix: prefix.clone(),
        };
    }
    ListSource::Url(url.to_owned())
}

impl ListSpec {
    /// The configured lists, disabled ones included (marked), with `[filter]` defaults
    /// applied.
    pub fn from_config(cfg: &Config) -> Vec<Self> {
        let f = &cfg.filter;
        cfg.list
            .iter()
            .filter_map(|l| {
                let source = if let Some(u) = &l.url {
                    category_source(l.name.as_str(), u.as_str())
                } else if let Some(p) = &l.path {
                    ListSource::Path(PathBuf::from(p.as_str()))
                } else if !l.rules.is_empty() {
                    ListSource::Inline(l.rules.iter().map(ToString::to_string).collect())
                } else {
                    return None;
                };
                Some(Self {
                    name: l.name.to_string(),
                    source,
                    refresh: Duration::from_secs(u64::from(
                        l.refresh_secs.unwrap_or(f.refresh_secs),
                    )),
                    max_bytes: l.max_bytes.unwrap_or(f.max_list_bytes).bytes(),
                    enabled: l.enabled,
                    format: l.format,
                })
            })
            .collect()
    }
}

/// Download behavior.
#[derive(Debug, Clone)]
pub struct FetchSettings {
    pub concurrency: usize,
    /// Per attempt, including the body.
    pub timeout: Duration,
    /// Extra attempts after a retryable failure.
    pub retries: u8,
    /// First retry delay; each later one is 4× longer (±25% jitter, capped at 60 s).
    pub backoff: Duration,
    /// How long a finished update waits for the rest of a refresh round before the compiler
    /// is told: lists that arrive together compile once, and a slow or dead source delays
    /// the others by at most this much (ADR-061).
    pub settle: Duration,
    /// `[filter] max_invalid_percent`: a body with a larger share of invalid lines is refused.
    pub max_invalid_percent: u8,
    /// `[filter] max_shrink_percent`: a URL list that lost a larger share of its lines is held
    /// until the source serves the same content again (100 = never held).
    pub max_shrink_percent: u8,
}

impl FetchSettings {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            max_invalid_percent: cfg.filter.max_invalid_percent,
            max_shrink_percent: cfg.filter.max_shrink_percent,
            concurrency: usize::from(cfg.filter.fetch_concurrency.max(1)),
            timeout: Duration::from_secs(u64::from(cfg.filter.fetch_timeout_secs)),
            retries: cfg.filter.fetch_retries,
            backoff: Duration::from_secs(2),
            settle: Duration::from_secs(10),
        }
    }
}

/// Result of refreshing one list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// New content stored.
    Updated,
    /// The stored copy is current (304, or identical content).
    Unchanged,
    /// Nothing stored; the previous copy (if any) stays in use.
    Failed(String),
    /// REQ: FLT-004 (ADR-147) — the download lost more of the stored copy's lines than
    /// `max_shrink_percent` allows: not stored yet. The previous copy stays in use until a
    /// later refresh (the next scheduled one, or a manual one) brings the same content.
    Held(String),
}

/// Retry a failing list after 5 min, doubling up to 1 h (but never later than its normal
/// refresh), instead of waiting a whole refresh interval.
const FAIL_RETRY_BASE: u64 = 300;
const FAIL_RETRY_MAX: u64 = 3600;

/// Stored copies smaller than this many lines aren't held for shrinking: a short list's size
/// swings a lot from a few edits.
const SHRINK_MIN_LINES: u64 = 1_000;

impl std::fmt::Debug for Fetcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fetcher")
            .field("dir", &self.store.dir())
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

pub struct Fetcher {
    store: Store,
    client: Client,
    settings: FetchSettings,
    metas: Mutex<HashMap<String, ListMeta>>,
    refresh_now: Notify,
    /// REQ: FLT-004 — refreshes asked for and lists downloading now (`refreshing`).
    manual: Mutex<Manual>,
}

/// REQ: FLT-004 — what [`Fetcher::is_refreshing`] reads.
#[derive(Debug, Default)]
struct Manual {
    /// A refresh asked for that hasn't started yet. Requests made before it starts merge into
    /// it.
    queued: Option<Asked>,
    /// Lists downloading now, with how many rounds hold each (a scheduled round and an
    /// asked-for one can overlap).
    running: HashMap<String, u32>,
}

/// The lists a refresh was asked for.
#[derive(Debug)]
enum Asked {
    All,
    Some(BTreeSet<String>),
}

/// One list's place in [`Manual::running`], given back when its download ends (or is
/// cancelled with the task).
struct Running {
    fetcher: Arc<Fetcher>,
    name: String,
}

impl Drop for Running {
    fn drop(&mut self) {
        let mut m = self
            .fetcher
            .manual
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = m.running.get_mut(&self.name) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.running.remove(&self.name);
            }
        }
    }
}

impl Fetcher {
    pub fn new(store: Store, client: Client, settings: FetchSettings) -> Self {
        Self {
            store,
            client,
            settings,
            metas: Mutex::new(HashMap::new()),
            refresh_now: Notify::new(),
            manual: Mutex::new(Manual::default()),
        }
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Current metadata for each list seen so far, sorted by name (metrics, API, CLI).
    pub fn status(&self) -> Vec<(String, ListMeta)> {
        let metas = self.metas.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out: Vec<_> = metas.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Makes `run` refresh every enabled list now, regardless of schedule (`SIGUSR1`).
    pub fn request_refresh(&self) {
        self.request_refresh_of(None);
    }

    /// REQ: FLT-004 — makes `run` refresh `names` (`None`: every enabled list) now, regardless
    /// of schedule (`POST /api/v1/lists/refresh`). Requests made before the refresh starts
    /// merge into it; one made while lists are downloading starts another round after it.
    /// Names that aren't configured, and disabled lists, are skipped.
    pub fn request_refresh_of(&self, names: Option<&[String]>) {
        {
            let mut m = self.manual.lock().unwrap_or_else(PoisonError::into_inner);
            m.queued = Some(match (m.queued.take(), names) {
                (Some(Asked::All), _) | (_, None) => Asked::All,
                (Some(Asked::Some(mut set)), Some(n)) => {
                    set.extend(n.iter().cloned());
                    Asked::Some(set)
                }
                (None, Some(n)) => Asked::Some(n.iter().cloned().collect()),
            });
        }
        self.refresh_now.notify_one();
    }

    /// REQ: FLT-004 — true while `name` waits for a refresh asked for, or is downloading.
    pub fn is_refreshing(&self, name: &str) -> bool {
        let m = self.manual.lock().unwrap_or_else(PoisonError::into_inner);
        m.running.contains_key(name)
            || match &m.queued {
                Some(Asked::All) => true,
                Some(Asked::Some(set)) => set.contains(name),
                None => false,
            }
    }

    /// The refresh asked for, as the enabled lists of `specs` it covers, now marked running
    /// (in one step, so `is_refreshing` never misses them in between).
    fn start_asked(&self, specs: &[ListSpec]) -> Vec<ListSpec> {
        let mut m = self.manual.lock().unwrap_or_else(PoisonError::into_inner);
        let picked: Vec<ListSpec> = match m.queued.take() {
            None => Vec::new(),
            Some(Asked::All) => specs.iter().filter(|s| s.enabled).cloned().collect(),
            Some(Asked::Some(names)) => specs
                .iter()
                .filter(|s| s.enabled && names.contains(&s.name))
                .cloned()
                .collect(),
        };
        for s in &picked {
            *m.running.entry(s.name.clone()).or_insert(0) += 1;
        }
        picked
    }

    fn meta(&self, name: &str) -> ListMeta {
        let mut metas = self.metas.lock().unwrap_or_else(PoisonError::into_inner);
        metas
            .entry(name.to_owned())
            .or_insert_with(|| self.store.load_meta(name))
            .clone()
    }

    fn put_meta(&self, name: &str, meta: ListMeta) {
        if let Err(e) = self.store.save_meta(name, &meta) {
            warn!(list = name, "cannot save list metadata: {e}");
        }
        self.metas
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_owned(), meta);
    }

    /// `counted`: [`Self::start_asked`] already marked `specs` running.
    fn spawn_refreshes(
        self: &Arc<Self>,
        specs: &[ListSpec],
        counted: bool,
    ) -> JoinSet<(String, Outcome)> {
        let sem = Arc::new(Semaphore::new(self.settings.concurrency.max(1)));
        let mut set = JoinSet::new();
        // A disabled list is kept in the specs (its files stay) but never fetched.
        for spec in specs.iter().filter(|s| s.enabled).cloned() {
            if !counted {
                let mut m = self.manual.lock().unwrap_or_else(PoisonError::into_inner);
                *m.running.entry(spec.name.clone()).or_insert(0) += 1;
            }
            let running = Running {
                fetcher: Arc::clone(self),
                name: spec.name.clone(),
            };
            let (this, sem) = (Arc::clone(self), Arc::clone(&sem));
            set.spawn(async move {
                let _running = running;
                let _permit = sem.acquire_owned().await;
                let outcome = this.refresh_one(&spec).await;
                (spec.name, outcome)
            });
        }
        set
    }

    /// Refreshes `specs` concurrently (at most `concurrency` at a time).
    pub async fn refresh(self: &Arc<Self>, specs: &[ListSpec]) -> Vec<(String, Outcome)> {
        let mut set = self.spawn_refreshes(specs, false);
        let mut out = Vec::with_capacity(specs.len());
        while let Some(res) = set.join_next().await {
            match res {
                Ok(r) => out.push(r),
                Err(e) => warn!("list fetch task failed: {e}"),
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Refreshes `specs` like [`Self::refresh`], bumping `changed` once stored content changed:
    /// at the end of the round, or `settle` after the first update if other lists are still
    /// downloading, so one unreachable source (retrying with backoff) doesn't hold back
    /// blocking from the lists that did arrive.
    async fn refresh_and_signal(
        self: &Arc<Self>,
        specs: &[ListSpec],
        changed: &watch::Sender<u64>,
        counted: bool,
    ) {
        let mut set = self.spawn_refreshes(specs, counted);
        let mut pending: Option<tokio::time::Instant> = None;
        loop {
            let deadline = pending.map(|t| t + self.settings.settle);
            let settled = async {
                match deadline {
                    Some(d) => tokio::time::sleep_until(d).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                next = set.join_next() => match next {
                    None => break,
                    Some(Ok((_, Outcome::Updated))) => {
                        pending.get_or_insert_with(tokio::time::Instant::now);
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => warn!("list fetch task failed: {e}"),
                },
                () = settled => {
                    debug!("lists updated; compiling without waiting for the rest of the round");
                    changed.send_modify(|g| *g += 1);
                    pending = None;
                }
            }
        }
        if pending.is_some() {
            changed.send_modify(|g| *g += 1);
        }
    }

    /// Fetches one list and records the result. Never removes a good stored copy.
    pub async fn refresh_one(&self, spec: &ListSpec) -> Outcome {
        let key = spec.source.key();
        let mut meta = self.meta(&spec.name);
        let same_source = meta.source == key && meta.has_content();
        let cond = if same_source {
            Conditional {
                etag: meta.etag.clone(),
                last_modified: meta.last_modified.clone(),
                range_from: None,
            }
        } else {
            Conditional::default()
        };
        let now = unix_now();
        meta.last_attempt = Some(now);

        // REQ: FLT-901 (design 2.4): a URL list streams to disk and is checked as it arrives, so
        // a 40 MB source is never held in memory; a file or inline list is small and is buffered.
        let outcome = if matches!(spec.source, ListSource::Url(_) | ListSource::UrlMeta { .. }) {
            match self
                .refresh_streamed(spec, &cond, &mut meta, same_source, now)
                .await
            {
                Ok((outcome, etag, last_modified)) => {
                    if !matches!(outcome, Outcome::Held(_)) {
                        meta.source.clone_from(&key);
                        meta.etag = etag;
                        meta.last_modified = last_modified;
                    }
                    outcome
                }
                Err(e) => Outcome::Failed(e),
            }
        } else {
            self.refresh_buffered(spec, &mut meta, same_source, now, &key)
                .await
        };

        match &outcome {
            Outcome::Updated | Outcome::Unchanged => {
                meta.last_success = Some(now);
                meta.last_error = None;
                meta.consecutive_failures = 0;
                meta.held_hash = None;
                if outcome == Outcome::Updated {
                    info!(list = %spec.name, bytes = meta.bytes, lines = meta.lines, "list updated");
                } else {
                    debug!(list = %spec.name, "list unchanged");
                }
            }
            Outcome::Failed(e) => {
                if !same_source {
                    // Schedule retries for the new source with backoff (a stale `source`
                    // would make it due again immediately). Its validators don't apply to
                    // the previous content, which keeps serving until a download succeeds.
                    meta.source.clone_from(&key);
                    meta.etag = None;
                    meta.last_modified = None;
                }
                meta.last_error = Some(e.clone());
                meta.consecutive_failures = meta.consecutive_failures.saturating_add(1);
                let kept = if meta.has_content() {
                    "keeping the previous copy"
                } else {
                    "no copy available yet"
                };
                warn!(list = %spec.name, "list refresh failed ({kept}): {e}");
            }
            // Not a failure: no early retry, and the list's status says why it waits.
            Outcome::Held(why) => {
                meta.last_error = Some(why.clone());
                warn!(list = %spec.name, "list update held: {why}");
            }
        }
        self.put_meta(&spec.name, meta);
        outcome
    }

    /// A file or inline list: small, read whole and checked in memory.
    async fn refresh_buffered(
        &self,
        spec: &ListSpec,
        meta: &mut ListMeta,
        same_source: bool,
        now: u64,
        key: &str,
    ) -> Outcome {
        let fetched = match &spec.source {
            ListSource::Url(_) | ListSource::UrlMeta { .. } => {
                Err("internal: a URL list is fetched as a stream".to_owned())
            }
            ListSource::Path(path) => read_file(path, spec.max_bytes).await,
            ListSource::Inline(rules) => {
                let mut text = rules.join("\n");
                text.push('\n');
                Ok(Response::Body {
                    data: text.into_bytes(),
                    etag: None,
                    last_modified: None,
                })
            }
        };

        match fetched {
            Ok(Response::NotModified) if same_source => Outcome::Unchanged,
            Ok(Response::NotModified) => {
                Outcome::Failed("server answered 304 but no copy is stored".to_owned())
            }
            Ok(Response::Body {
                data,
                etag,
                last_modified,
            }) => {
                // Hashing, checking, and zstd-compressing a large list takes hundreds of ms:
                // never on a runtime worker, which also carries upstream answers (T2.7).
                let (store, name, mut m) = (self.store.clone(), spec.name.clone(), meta.clone());
                let checks = self.checks(spec);
                let from = key.to_owned();
                let processed = tokio::task::spawn_blocking(move || {
                    let r = accept_body(&store, &name, &mut m, same_source, &data, now, checks);
                    // REQ: CLD-924 — this source gave the content that is stored now.
                    if matches!(r, Ok(Outcome::Updated | Outcome::Unchanged)) {
                        m.content_source = Some(from);
                        m.info.get_or_insert_with(|| SourceInfo::of(&data));
                    }
                    (r, m)
                })
                .await;
                match processed {
                    Ok((r, m)) => {
                        *meta = m;
                        r.map_or_else(Outcome::Failed, |outcome| {
                            // A held body keeps the stored copy's validators, so the next
                            // conditional GET fetches it again rather than answering 304.
                            if !matches!(outcome, Outcome::Held(_)) {
                                meta.source.clone_from(&key.to_owned());
                                meta.etag = etag;
                                meta.last_modified = last_modified;
                            }
                            outcome
                        })
                    }
                    Err(e) => Outcome::Failed(format!("processing the list failed: {e}")),
                }
            }
            Err(e) => Outcome::Failed(e),
        }
    }

    /// REQ: FLT-901: fetches a URL list into a spool on disk and decides whether to keep it.
    /// The checks are the buffered ones (empty or HTML body, too many invalid lines, unchanged,
    /// shrunk), made from what the spool counted as the body arrived. On success the temp file
    /// replaces the stored source; otherwise it is deleted.
    #[allow(clippy::too_many_lines)] // one list: download, check, decide, store
    async fn refresh_streamed(
        &self,
        spec: &ListSpec,
        cond: &Conditional,
        meta: &mut ListMeta,
        same_source: bool,
        now: u64,
    ) -> Result<(Outcome, Option<String>, Option<String>), String> {
        let (url, cond) = match &spec.source {
            ListSource::Url(u) => (u.clone(), cond.clone()),
            // The file name changes with every update, so a validator never applies.
            ListSource::UrlMeta { meta_url, prefix } => (
                self.resolve_meta(&spec.name, meta_url, prefix).await?,
                Conditional::default(),
            ),
            _ => return Err("internal: not a URL list".to_owned()),
        };
        let mut spool = spool::Spool::new(self.store.spool_path(&spec.name), spec.format);
        let got = self
            .download_into(&spec.name, &url, &cond, spec.max_bytes, &mut spool)
            .await;
        let (etag, last_modified) = match got {
            Err(e) => {
                spool.discard();
                return Err(e);
            }
            Ok(Streamed::NotModified) => {
                spool.discard();
                // REQ: CLD-924 — a 304 says something of the content only when it was asked about.
                let asked = cond.etag.is_some() || cond.last_modified.is_some();
                let from = Some(spec.source.key());
                return if same_source && (asked || meta.content_source == from) {
                    meta.content_source = from;
                    Ok((Outcome::Unchanged, None, None))
                } else {
                    Err("server answered 304 but no copy is stored".to_owned())
                };
            }
            // A list download never asks for a range, so a `Partial` is not seen here.
            Ok(
                Streamed::Body {
                    etag,
                    last_modified,
                }
                | Streamed::Partial {
                    etag,
                    last_modified,
                    ..
                },
            ) => (etag, last_modified),
        };
        let finished = tokio::task::spawn_blocking(move || spool.finish())
            .await
            .map_err(|e| format!("processing the list failed: {e}"))?;
        let (spooled, spool) = finished.map_err(|e| format!("cannot store source: {e}"))?;
        let checks = self.checks(spec);
        let decided = (|| {
            sanity_check_head(&spooled.head, spooled.bytes)?;
            if spooled.invalid > 0
                && spooled.invalid * 100
                    > (spooled.rules + spooled.invalid) * u64::from(checks.max_invalid_percent)
            {
                return Err(format!(
                    "not a usable list: {} rules, {} invalid lines (first: {})",
                    spooled.rules, spooled.invalid, spooled.first_invalid
                ));
            }
            if same_source && meta.content_hash.as_deref() == Some(spooled.hash.as_str()) {
                return Ok(Outcome::Unchanged);
            }
            // REQ: FLT-004 (ADR-147): a list that suddenly lost most of its lines waits for the
            // source to serve the same content again.
            if same_source
                && meta.lines >= SHRINK_MIN_LINES
                && spooled.lines.saturating_mul(100)
                    < meta
                        .lines
                        .saturating_mul(100 - u64::from(checks.max_shrink_percent.min(100)))
                && meta.held_hash.as_deref() != Some(spooled.hash.as_str())
            {
                meta.held_hash = Some(spooled.hash.clone());
                return Ok(Outcome::Held(format!(
                    "it shrank from {} to {} lines, more than [filter] max_shrink_percent ({} %) \
                     allows; the previous copy stays in use until a later refresh brings the same \
                     content (\"Refresh now\" accepts it)",
                    meta.lines, spooled.lines, checks.max_shrink_percent
                )));
            }
            Ok(Outcome::Updated)
        })();
        match decided {
            Ok(Outcome::Updated) => {
                if meta.held_hash.as_deref() == Some(spooled.hash.as_str()) {
                    info!(
                        list = %spec.name,
                        from = meta.lines,
                        to = spooled.lines,
                        "list shrank; the source served the same content again, so it's accepted"
                    );
                }
                spool
                    .commit(&self.store.src_path(&spec.name))
                    .map_err(|e| format!("cannot store source: {e}"))?;
                meta.content_hash = Some(spooled.hash);
                meta.content_source = Some(spec.source.key());
                meta.info = Some(spooled.info);
                meta.bytes = spooled.bytes;
                meta.lines = spooled.lines;
                meta.last_changed = Some(now);
                Ok((Outcome::Updated, etag, last_modified))
            }
            Ok(other) => {
                spool.discard();
                // REQ: CLD-924 — the same content as is stored: this source gives it too.
                if other == Outcome::Unchanged {
                    meta.content_source = Some(spec.source.key());
                    meta.info = Some(spooled.info);
                }
                Ok((other, etag, last_modified))
            }
            Err(e) => {
                spool.discard();
                Err(e)
            }
        }
    }

    /// REQ: FLT-901 (ADR-995 item 1): the current file's URL from a source's small JSON file
    /// (`blocklist.raw_url`), refused unless it starts with the source's fixed prefix. A refusal
    /// reads `resolve_refused` in the list's status.
    async fn resolve_meta(
        &self,
        name: &str,
        meta_url: &str,
        prefix: &str,
    ) -> Result<String, String> {
        let body = match self
            .download(name, meta_url, &Conditional::default(), RESOLVE_MAX_BYTES)
            .await?
        {
            Response::Body { data, .. } => data,
            Response::NotModified => return Err("resolve_failed: unexpected 304".to_owned()),
        };
        let v: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|e| format!("resolve_failed: {meta_url} is not JSON: {e}"))?;
        let url = v
            .pointer("/blocklist/raw_url")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("resolve_failed: {meta_url} has no blocklist.raw_url"))?;
        let ok = url.strip_prefix(prefix).is_some_and(|r| {
            !r.is_empty()
                && !r.contains("..")
                // A percent sign could spell a dot segment (`%2e%2e`) that the HTTP client resolves.
                && !r.contains(['\\', '?', '#', '@', '%'])
                && !r.starts_with('/')
        });
        if ok {
            Ok(url.to_owned())
        } else {
            Err(format!(
                "resolve_refused: {url} is outside {prefix}; the list is not fetched"
            ))
        }
    }

    /// One URL download into `sink` with retries and backoff.
    async fn download_into(
        &self,
        name: &str,
        url: &str,
        cond: &Conditional,
        max_bytes: u64,
        sink: &mut dyn BodySink,
    ) -> Result<Streamed, String> {
        let attempts = u32::from(self.settings.retries) + 1;
        let mut last = String::new();
        for attempt in 0..attempts {
            if attempt > 0 {
                let delay = backoff(self.settings.backoff, attempt);
                debug!(
                    list = name,
                    attempt,
                    ?delay,
                    "retrying list download: {last}"
                );
                tokio::time::sleep(delay).await;
            }
            match tokio::time::timeout(
                self.settings.timeout,
                self.client.get_into(url, cond, max_bytes, sink),
            )
            .await
            {
                Ok(Ok(resp)) => return Ok(resp),
                Ok(Err(HttpError { message, retryable })) => {
                    last = message;
                    if !retryable {
                        break;
                    }
                }
                Err(_) => {
                    last = format!("timed out after {:?}", self.settings.timeout);
                }
            }
        }
        Err(last)
    }

    /// The checks a download of `spec` must pass.
    fn checks(&self, spec: &ListSpec) -> Checks {
        Checks {
            max_invalid_percent: self.settings.max_invalid_percent,
            format: spec.format,
            // A file or inline list shrinks because someone edited it.
            max_shrink_percent: if matches!(
                spec.source,
                ListSource::Url(_) | ListSource::UrlMeta { .. }
            ) {
                self.settings.max_shrink_percent
            } else {
                100
            },
        }
    }

    /// One URL download with retries and backoff.
    async fn download(
        &self,
        name: &str,
        url: &str,
        cond: &Conditional,
        max_bytes: u64,
    ) -> Result<Response, String> {
        let attempts = u32::from(self.settings.retries) + 1;
        let mut last = String::new();
        for attempt in 0..attempts {
            if attempt > 0 {
                let delay = backoff(self.settings.backoff, attempt);
                debug!(
                    list = name,
                    attempt,
                    ?delay,
                    "retrying list download: {last}"
                );
                tokio::time::sleep(delay).await;
            }
            match tokio::time::timeout(self.settings.timeout, self.client.get(url, cond, max_bytes))
                .await
            {
                Ok(Ok(resp)) => return Ok(resp),
                Ok(Err(HttpError { message, retryable })) => {
                    last = message;
                    if !retryable {
                        break;
                    }
                }
                Err(_) => {
                    last = format!("timed out after {:?}", self.settings.timeout);
                }
            }
        }
        Err(last)
    }

    /// Lists due for a refresh at `now` (unix seconds), and how long until the next one is.
    pub fn due(&self, specs: &[ListSpec], now: u64) -> (Vec<ListSpec>, Option<Duration>) {
        let mut due = Vec::new();
        let mut next: Option<u64> = None;
        for spec in specs {
            if !spec.enabled {
                continue;
            }
            let meta = self.meta(&spec.name);
            let at = next_attempt(spec, &meta);
            if at <= now {
                due.push(spec.clone());
            } else {
                next = Some(next.map_or(at, |n| n.min(at)));
            }
        }
        (due, next.map(|n| Duration::from_secs(n - now)))
    }

    /// Keeps `specs` fresh until `specs` is closed. Bumps `changed` whenever stored content
    /// changes (new list, new content, list removed), so the compiler can rebuild.
    pub async fn run(
        self: Arc<Self>,
        mut specs: watch::Receiver<Arc<Vec<ListSpec>>>,
        changed: watch::Sender<u64>,
    ) {
        let mut pruned_for: Option<Arc<Vec<ListSpec>>> = None;
        loop {
            let list = Arc::clone(&specs.borrow_and_update());
            if pruned_for.as_ref().is_none_or(|p| !Arc::ptr_eq(p, &list)) {
                if self.prune(&list) {
                    changed.send_modify(|g| *g += 1);
                }
                pruned_for = Some(Arc::clone(&list));
            }

            let (due, next) = self.due(&list, unix_now());
            if !due.is_empty() {
                self.refresh_and_signal(&due, &changed, false).await;
                continue;
            }
            // Wake at the next due time (re-checked at least hourly, in case the clock jumped).
            let wait = next
                .unwrap_or(Duration::from_secs(3600))
                .min(Duration::from_secs(3600));
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                // REQ: FLT-004 — a refresh asked for: the lists it names (or all), now.
                () = self.refresh_now.notified() => {
                    let asked = self.start_asked(&list);
                    self.refresh_and_signal(&asked, &changed, true).await;
                }
                r = specs.changed() => if r.is_err() { return },
            }
        }
    }

    /// Drops stored files and metadata for lists no longer configured (disabled lists keep
    /// theirs, so re-enabling one doesn't need a download). Returns true if anything went.
    fn prune(&self, specs: &[ListSpec]) -> bool {
        let keep: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        let removed = self.store.prune(&keep);
        let mut metas = self.metas.lock().unwrap_or_else(PoisonError::into_inner);
        metas.retain(|name, _| keep.contains(&name.as_str()));
        for name in &removed {
            info!(list = %name, "removed stored list (no longer configured)");
        }
        !removed.is_empty()
    }
}

/// The largest meta file a source's file name is read from.
const RESOLVE_MAX_BYTES: u64 = 1 << 20;

/// [`sanity_check`] for a body that was streamed: only its first bytes and its size are known.
fn sanity_check_head(head: &[u8], total: u64) -> Result<(), String> {
    if head.len() as u64 == total {
        return sanity_check(head);
    }
    // Longer than the head: only the HTML-page check can be made from the head alone.
    let start = head
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(&[][..], |i| &head[i..]);
    let lower: Vec<u8> = start.iter().take(15).map(u8::to_ascii_lowercase).collect();
    if lower.starts_with(b"<!doctype html") || lower.starts_with(b"<html") {
        return Err("got an HTML page, not a list".to_owned());
    }
    Ok(())
}

/// The `[filter]` checks a downloaded body must pass.
#[derive(Debug, Clone, Copy)]
struct Checks {
    max_invalid_percent: u8,
    max_shrink_percent: u8,
    format: wrendns_config::ListFormat,
}

/// Checks a downloaded body and stores it if it differs from the stored copy. Updates the
/// content fields of `meta`; the caller sets source and validators on success. Blocking.
fn accept_body(
    store: &Store,
    name: &str,
    meta: &mut ListMeta,
    same_source: bool,
    data: &[u8],
    now: u64,
    checks: Checks,
) -> Result<Outcome, String> {
    sanity_check(data)?;
    usable_check(data, checks.max_invalid_percent, checks.format)?;
    let hash = content_hash(data);
    if same_source && meta.content_hash.as_deref() == Some(hash.as_str()) {
        return Ok(Outcome::Unchanged);
    }
    let lines = count_lines(data);
    // REQ: FLT-004 (ADR-147) — a list that suddenly lost most of its lines (a truncated
    // mirror, a source mid-rewrite) waits for the source to serve the same content again.
    if same_source
        && meta.lines >= SHRINK_MIN_LINES
        && lines.saturating_mul(100)
            < meta
                .lines
                .saturating_mul(100 - u64::from(checks.max_shrink_percent.min(100)))
        && meta.held_hash.as_deref() != Some(hash.as_str())
    {
        meta.held_hash = Some(hash);
        return Ok(Outcome::Held(format!(
            "it shrank from {} to {lines} lines, more than [filter] max_shrink_percent ({} %) \
             allows; the previous copy stays in use until a later refresh brings the same \
             content (\"Refresh now\" accepts it)",
            meta.lines, checks.max_shrink_percent
        )));
    }
    if meta.held_hash.as_deref() == Some(hash.as_str()) {
        info!(
            list = name,
            from = meta.lines,
            to = lines,
            "list shrank; the source served the same content again, so it's accepted"
        );
    }
    store
        .save_source(name, data)
        .map_err(|e| format!("cannot store source: {e}"))?;
    meta.content_hash = Some(hash);
    meta.info = Some(SourceInfo::of(data));
    meta.bytes = data.len() as u64;
    meta.lines = lines;
    meta.last_changed = Some(now);
    Ok(Outcome::Updated)
}

/// When a list should next be refreshed (unix seconds).
fn next_attempt(spec: &ListSpec, meta: &ListMeta) -> u64 {
    let Some(last) = meta.last_attempt else {
        return 0;
    };
    if meta.source != spec.source.key() || !meta.has_content() && meta.consecutive_failures == 0 {
        return 0;
    }
    if let ListSource::Inline(_) = spec.source {
        // Inline rules only change with the config, which changes the key. What an older build stored
        // does not say where it came from (CLD-924): they are taken once more.
        let known = meta.content_source.as_ref() == Some(&meta.source);
        let kept = meta.has_content() && (known || meta.consecutive_failures > 0);
        return if kept { u64::MAX } else { 0 };
    }
    let refresh = spec.refresh.as_secs();
    if meta.consecutive_failures > 0 {
        let shift = (meta.consecutive_failures - 1).min(10);
        let retry = (FAIL_RETRY_BASE << shift).min(FAIL_RETRY_MAX).min(refresh);
        return last.saturating_add(retry);
    }
    last.saturating_add(refresh)
}

fn backoff(base: Duration, attempt: u32) -> Duration {
    let exp = base.saturating_mul(4u32.saturating_pow(attempt - 1));
    let capped = exp.min(Duration::from_secs(60));
    // ±25% jitter so lists sharing a host don't retry in lockstep.
    let jitter = 0.75 + rand::random::<f64>() * 0.5;
    capped.mul_f64(jitter)
}

/// Rejects responses that can't be a list: empty bodies and HTML pages (captive portals,
/// error pages served with 200).
fn sanity_check(data: &[u8]) -> Result<(), String> {
    let start = data
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(&[][..], |i| &data[i..]);
    if start.is_empty() {
        return Err("empty response".to_owned());
    }
    let head: Vec<u8> = start.iter().take(15).map(u8::to_ascii_lowercase).collect();
    if head.starts_with(b"<!doctype html") || head.starts_with(b"<html") {
        return Err("got an HTML page, not a list".to_owned());
    }
    Ok(())
}

/// Rejects a body in which more than `max_invalid_percent` of the rule-bearing lines (rules
/// plus invalid lines) are invalid, which includes one that parses to no rules at all: a JSON
/// error, a compressed blob, or an HTML page without the doctype prefix passes
/// [`sanity_check`] and would otherwise replace a good list with nothing. At the default (50)
/// that means more invalid lines than rules. REQ: FLT-004 — a list that fails keeps its last
/// good version.
fn usable_check(
    data: &[u8],
    max_invalid_percent: u8,
    format: wrendns_config::ListFormat,
) -> Result<(), String> {
    use crate::parse::{ListOptions, parse_list};
    let opts = ListOptions {
        format,
        ..ListOptions::default()
    };
    let s = parse_list(data, opts, |_, _| {});
    let (rules, invalid) = (s.rules, s.invalid);
    if invalid > 0 && invalid * 100 > (rules + invalid) * u64::from(max_invalid_percent) {
        let first = s
            .samples
            .iter()
            .find(|x| !x.unsupported)
            .map_or("", |x| x.reason.as_str());
        return Err(format!(
            "not a usable list: {} rules, {} invalid lines (first: {first})",
            s.rules, s.invalid
        ));
    }
    Ok(())
}

async fn read_file(path: &std::path::Path, max_bytes: u64) -> Result<Response, String> {
    let meta = tokio::fs::metadata(path)
        .await
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.len() > max_bytes {
        return Err(format!(
            "{}: larger than the {max_bytes}-byte limit",
            path.display()
        ));
    }
    let data = tokio::fs::read(path)
        .await
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Response::Body {
        data,
        etag: None,
        last_modified: None,
    })
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(source: ListSource) -> ListSpec {
        ListSpec {
            name: "l".into(),
            source,
            refresh: Duration::from_hours(24),
            max_bytes: 1 << 20,
            enabled: true,
            format: wrendns_config::ListFormat::Auto,
        }
    }

    /// REQ: FLT-004 (ADR-016) — a disabled list keeps its stored files (re-enabling it
    /// needs no download), so it stays in the spec set, marked, and is never due.
    #[test]
    fn flt_004_disabled_lists_stay_known_but_never_due() {
        let cfg: Config = wrendns_config::Loader::new()
            .toml_str(
                "t.toml",
                "[[list]]\nname = \"on\"\nurl = \"https://example.com/on.txt\"\n\
                 [[list]]\nname = \"off\"\nurl = \"https://example.com/off.txt\"\nenabled = false\n",
            )
            .env(Vec::<(String, String)>::new())
            .load()
            .unwrap()
            .config;
        let specs = ListSpec::from_config(&cfg);
        let flags: Vec<(&str, bool)> = specs.iter().map(|s| (s.name.as_str(), s.enabled)).collect();
        assert_eq!(flags, [("on", true), ("off", false)]);
        let tmp = tempfile::tempdir().unwrap();
        let f = Fetcher::new(
            Store::open(tmp.path()).unwrap(),
            Client::new(Arc::new(SystemResolver), &[]).unwrap(),
            FetchSettings::from_config(&cfg),
        );
        let (due, _) = f.due(&specs, unix_now());
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].name, "on"); // The prune keep-set is the whole spec set: `off`'s files survive.
        f.store().save_source("off", b"x.com\n").unwrap();
        assert!(!f.prune(&specs));
        assert!(f.store().read_source("off").is_ok());
    }

    #[test]
    fn flt_004_schedule() {
        let s = spec(ListSource::Url("https://example.com/l.txt".into()));
        let mut m = ListMeta::default();
        assert_eq!(next_attempt(&s, &m), 0, "never fetched → now");

        m.source = s.source.key();
        m.content_hash = Some("h".into());
        m.last_attempt = Some(1000);
        assert_eq!(next_attempt(&s, &m), 1000 + 86_400);

        m.consecutive_failures = 1;
        assert_eq!(next_attempt(&s, &m), 1000 + 300, "failing → retry sooner");
        m.consecutive_failures = 3;
        assert_eq!(next_attempt(&s, &m), 1000 + 1200);
        m.consecutive_failures = 30;
        assert_eq!(next_attempt(&s, &m), 1000 + 3600, "capped at an hour");

        m.consecutive_failures = 0;
        m.source = "https://example.com/other.txt".into();
        assert_eq!(next_attempt(&s, &m), 0, "source changed → now");

        let inline = spec(ListSource::Inline(vec!["||a.com^".into()]));
        let mut m = ListMeta {
            source: inline.source.key(),
            content_source: Some(inline.source.key()),
            content_hash: Some("h".into()),
            last_attempt: Some(5),
            ..ListMeta::default()
        };
        assert_eq!(
            next_attempt(&inline, &m),
            u64::MAX,
            "inline: only on config change"
        );
        // REQ: CLD-924 — stored by an older build: taken once more; not again and again when that fails.
        m.content_source = None;
        assert_eq!(next_attempt(&inline, &m), 0);
        m.consecutive_failures = 1;
        assert_eq!(next_attempt(&inline, &m), u64::MAX);
        m.consecutive_failures = 0;
        m.source = spec(ListSource::Inline(vec!["||b.com^".into()]))
            .source
            .key();
        assert_eq!(next_attempt(&inline, &m), 0);
    }

    /// REQ: FLT-004 — only inline rules count as inline: their metadata has no download to age.
    #[test]
    fn flt_004_inline_sources_are_recognised() {
        let meta = |source: ListSource| ListMeta {
            source: spec(source).source.key(),
            ..ListMeta::default()
        };
        assert!(meta(ListSource::Inline(vec!["||a.com^".into()])).is_inline());
        assert!(!meta(ListSource::Url("https://example.com/inline.txt".into())).is_inline());
        assert!(!meta(ListSource::Path("inline:a.txt".into())).is_inline());
        assert!(!ListMeta::default().is_inline());
    }

    #[test]
    fn flt_004_backoff_grows_and_caps() {
        let b = Duration::from_secs(2);
        for (attempt, nominal) in [(1, 2.0), (2, 8.0), (3, 32.0), (4, 60.0), (9, 60.0)] {
            let d = backoff(b, attempt).as_secs_f64();
            assert!(
                (nominal * 0.75..=nominal * 1.25).contains(&d),
                "attempt {attempt}: {d}"
            );
        }
    }

    #[test]
    fn flt_004_sanity() {
        assert!(sanity_check(b"ads.example.com\n").is_ok());
        assert!(sanity_check(b"").is_err());
        assert!(sanity_check(b" \n\t").is_err());
        assert!(sanity_check(b"\n<!DOCTYPE html><html>").is_err());
        assert!(sanity_check(b"<HTML><body>").is_err());
        assert!(sanity_check(b"! Title: <html> in a comment\n").is_ok());
    }

    // REQ: FLT-906 (T40.9) - a downloaded zone is checked as a zone: read as lines it would be
    // mostly invalid and refused, so a list in the RPZ format must pass as its own format.
    #[test]
    fn flt_906_a_zone_is_checked_as_an_rpz() {
        use wrendns_config::ListFormat;
        let zone = b"$ORIGIN rpz.example.net.
@ SOA ns.rpz.example.net. a.example.net. 1 2 3 4 5
bad.example.com CNAME .
*.bad.example.com CNAME .
ok.example.com CNAME rpz-passthru.
";
        assert!(usable_check(zone, 50, ListFormat::Rpz).is_ok());
        let err = usable_check(zone, 50, ListFormat::Auto).unwrap_err();
        assert!(err.contains("not a usable list"), "{err}");
    }
}
