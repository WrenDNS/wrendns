//! REQ: OBS-902, NFR-001 (T26.4, ADR-959, ADR-1008) - the GeoIP database for the world view: an
//! opt-in download at runtime, verified, kept in the data directory, refreshed in the
//! background and never on the query path.
//!
//! Nothing here runs unless an admin turned `[map.geoip] enabled` on, and a failure only changes
//! the status shown: DNS never depends on it (AGENTS rule 5). The database is never bundled.

#[cfg(test)]
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use tracing::{info, warn};
use wrendns_config::{Config, MapGeoipConfig};
use wrendns_filter::fetch::{Client, Conditional, Streamed};

pub(crate) mod disk;
pub(crate) mod editions;
pub(crate) mod mmdb;
pub(crate) mod place;
pub(crate) mod tar;
pub(crate) mod ttgeo;

use disk::{Gate, Kind, PartSink, Progress, split_code};

use ttgeo::{Collector, Db, Limits, OpenError, Reject};

/// The publisher's monthly file (ADR-959 section 1).
const DEFAULT_URL: &str = "https://download.db-ip.com/free/dbip-country-lite-";
/// REQ: OBS-902 (T26.11) - `MaxMind` direct download API base URL.
pub(crate) const MAXMIND_BASE: &str = "https://download.maxmind.com/geoip/databases/";
/// REQ: OBS-902 (T26.11) - `MaxMind` `GeoLite` EULA attribution text (default when `attribution` is unset).
pub(crate) const MAXMIND_ATTRIBUTION: &str = "This product includes GeoLite Data created by MaxMind, available from https://www.maxmind.com.";
/// REQ: OBS-902 (T26.11) - delete `MaxMind` `.prev` files after 7 days (well inside the 30-day EULA rule).
pub(crate) const MAXMIND_PREV_TTL: u64 = 7 * 86_400;
/// REQ: OBS-902 (T26.9) - a download that gets no byte for this long is given up (it resumes
/// at the next attempt). The total limit grows with the size (`disk::total_limit`).
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// A dropped link is resumed this many times within one attempt.
const RESUMES: u32 = 3;
/// How often the task looks at the settings.
const TICK: Duration = Duration::from_secs(5);
/// A check runs at most once a day, after a success.
const CHECK_EVERY: u64 = 86_400;
/// A failure backs off from an hour, doubling, up to a day.
const BACKOFF_FIRST: u64 = 3_600;
/// A node starts its scheduled checks up to this much late, so a cluster does not hit the
/// publisher at once.
const JITTER_MAX: u64 = 6 * 3_600;
/// A database this old is flagged "old" (it still works).
const OLD_AFTER: u64 = 90 * 86_400;

/// What the status says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Off,
    /// On, and no database on this node yet (not fetched, deleted, or the first attempt failed
    /// before it started).
    Missing,
    Downloading,
    Ready,
    Failed,
}

impl State {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Missing => "missing",
            Self::Downloading => "downloading",
            Self::Ready => "ready",
            Self::Failed => "failed",
        }
    }
}

/// The attribution of DB-IP's files (CC BY 4.0), shown on the card and in the world view.
pub(crate) const ATTRIBUTION: &str = "IP geolocation by DB-IP.com (CC BY 4.0)";

/// REQ: OBS-902 (T26.11) - attribution string for the configured provider.
pub(crate) fn attribution_for(g: &MapGeoipConfig) -> String {
    use wrendns_config::GeoipProvider as P;
    let custom = g
        .attribution
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match g.provider {
        P::DbipLite => ATTRIBUTION.to_owned(),
        P::Maxmind => custom.map_or_else(|| MAXMIND_ATTRIBUTION.to_owned(), str::to_owned),
        P::Url | P::File => custom.unwrap_or("").to_owned(),
    }
}

/// A snapshot of the service for the API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Status {
    pub(crate) enabled: bool,
    pub(crate) state: State,
    /// `YYYYMM` of the source.
    pub(crate) source_month: Option<u32>,
    pub(crate) updated_at: Option<u64>,
    pub(crate) rows: u64,
    pub(crate) size_bytes: u64,
    pub(crate) next_check_at: Option<u64>,
    pub(crate) last_error: Option<String>,
    /// The words that explain `last_error` (the numbers of a refusal), when it has some.
    pub(crate) last_error_detail: Option<String>,
    pub(crate) old: bool,
    /// Bytes of the download that is running (or was last), and its announced length.
    pub(crate) downloaded_bytes: u64,
    pub(crate) download_total_bytes: u64,
    /// Free bytes on the database's volume; `None` where the check is not made.
    pub(crate) free_bytes: Option<u64>,
}

/// Why a lookup was not made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unavailable {
    /// `[map.geoip] enabled` is off.
    Off,
    /// On, and there is no usable database on this node.
    Missing,
}

/// What the node is told in tests and, in a debug build, by the harness. A release build never
/// reads the environment for this (ADR-959 section 8).
#[derive(Debug, Clone)]
pub(crate) struct Options {
    pub(crate) limits: Limits,
    /// Certificates trusted besides the built-in roots (a fake HTTPS source).
    pub(crate) extra_roots: Vec<rustls::pki_types::CertificateDer<'static>>,
    /// A test's stand-in for the volume's free space.
    pub(crate) free: disk::FreeOverride,
    /// The pause before a dropped link is resumed.
    pub(crate) retry_pause: Duration,
    /// No byte for this long ends the attempt.
    pub(crate) idle: Duration,
    /// A test's stand-in for `https://download.db-ip.com/free/`, the folder the city and network
    /// owner files are fetched from. Never set outside a test.
    pub(crate) edition_base: Option<String>,
    /// REQ: OBS-902 (T26.11) - a test's stand-in for `https://download.maxmind.com/geoip/databases/`.
    /// Never set outside a test (debug builds only).
    pub(crate) maxmind_base: Option<String>,
    /// REQ: OBS-902 (T26.12) - how long one locate request may spend reading the databases
    /// (ADR-1122 section 6: 250 ms). A test shortens it.
    pub(crate) locate_budget: Duration,
    /// How long a locate request waits for its turn at the databases before it answers `budget`.
    pub(crate) permit_wait: Duration,
    /// The node's locate permits (`None`: two, one on a node of two cores or fewer).
    pub(crate) locate_permits: Option<usize>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            limits: Limits::PRODUCTION,
            extra_roots: Vec::new(),
            free: None,
            retry_pause: Duration::from_secs(2),
            idle: IDLE_TIMEOUT,
            edition_base: None,
            maxmind_base: None,
            locate_budget: mmdb::BUDGET,
            permit_wait: mmdb::BUDGET,
            locate_permits: None,
        }
    }
}

impl Options {
    /// The harness's allowance: `WRENDNS_GEOIP_TEST=1` accepts a small fake database,
    /// `WRENDNS_GEOIP_TEST_CA=<pem file>` trusts the fake source's certificate,
    /// `WRENDNS_GEOIP_TEST_EDITION_BASE=<https folder>` replaces DB-IP's folder of the city and network
    /// owner files, and `WRENDNS_GEOIP_TEST_MAXMIND_BASE=<https folder>` replaces `MaxMind`'s base URL.
    /// Debug builds only.
    pub(crate) fn from_env() -> Self {
        let mut o = Self::default();
        if cfg!(debug_assertions) && std::env::var_os("WRENDNS_GEOIP_TEST").is_some() {
            o.limits = Limits::TEST;
        }
        // REQ: OBS-902 (T26.10) - a debug build fetches the city and network owner files from this
        // folder (the e2e harness's fake source) instead of DB-IP's.
        if cfg!(debug_assertions)
            && let Some(b) = std::env::var_os("WRENDNS_GEOIP_TEST_EDITION_BASE")
        {
            o.edition_base = Some(b.to_string_lossy().into_owned());
        }
        // REQ: OBS-902 (T26.11) - a debug build fetches MaxMind databases from this folder
        // instead of download.maxmind.com.
        if cfg!(debug_assertions)
            && let Some(b) = std::env::var_os("WRENDNS_GEOIP_TEST_MAXMIND_BASE")
        {
            o.maxmind_base = Some(b.to_string_lossy().into_owned());
        }
        // REQ: OBS-902 (ADR-1008 (h)) - the bench build (`--features geoip-probe`) trusts the
        // fake source too, with the production limits, so the build is measured as shipped.
        if (cfg!(debug_assertions) || cfg!(feature = "geoip-probe"))
            && let Some(p) = std::env::var_os("WRENDNS_GEOIP_TEST_CA")
        {
            use rustls::pki_types::CertificateDer;
            use rustls::pki_types::pem::PemObject;
            match CertificateDer::pem_file_iter(&p) {
                Ok(it) => o.extra_roots = it.filter_map(Result::ok).collect(),
                Err(e) => warn!("geoip: the test CA file can't be read: {e}"),
            }
        }
        o
    }
}

/// Where the database in use came from, so a changed source is noticed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    /// The publisher's monthly file.
    Publisher,
    /// The admin's `source_url`.
    Custom(String),
}

impl Source {
    fn of(g: &MapGeoipConfig) -> Self {
        g.url
            .country
            .as_ref()
            .or(g.source_url.as_ref())
            .map_or(Self::Publisher, |u| Self::Custom(u.as_str().to_owned()))
    }
}

#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)] // independent flags of one small state machine
struct Inner {
    downloading: bool,
    last_error: Option<String>,
    next_check: Option<u64>,
    failures: u32,
    /// "Update now" was pressed.
    manual: bool,
    /// The database was deleted: nothing is fetched until an admin asks or turns it off and on.
    suppressed: bool,
    /// Bumped by `delete()`: an attempt that started before it throws its result away.
    generation: u64,
    /// Whether the toggle was on at the last tick (so an off-to-on change is noticed).
    was_enabled: bool,
    /// The configured `source_url` the database in use came from (`None`: the publisher's).
    fetched_from: Option<Source>,
    /// The disk was looked at since the toggle went on.
    probed: bool,
    /// The words that explain `last_error`.
    last_error_detail: Option<String>,
    /// The announced size of the last accepted download, for the scheduled update's 30 % rule.
    last_download: Option<u64>,
    /// REQ: OBS-902 (T26.11) - last provider observed so changing it resets handles and state.
    last_provider: Option<wrendns_config::GeoipProvider>,
}

/// The GeoIP service of one node.
#[derive(Debug)]
pub(crate) struct GeoIp {
    inner: Mutex<Inner>,
    db: RwLock<Option<Arc<Db>>>,
    wake: tokio::sync::Notify,
    opts: Options,
    dir: Mutex<Option<PathBuf>>,
    /// The data directory (the query log's volume), for the refusal's words.
    data_dir: Mutex<Option<PathBuf>>,
    /// The running download's progress, for the status and its watchdog.
    progress: Arc<Progress>,
    /// Set while the database is on disk but the toggle is off, so the status can still show it.
    jitter: u64,
    /// A test hook: the write stops after this many bytes (a crash).
    crash_after: Mutex<Option<u64>>,
    busy: AtomicBool,
    /// REQ: OBS-902 (T26.10, T26.11) - the country, city, and network owner MMDB editions.
    editions: [editions::Edition; 3],
    /// REQ: OBS-902 (T26.12) - the permits all locate work of the node goes through.
    permits: place::Permits,
    /// REQ: OBS-902, OPS-014 (T26.11) - encrypted secret store for licensed providers (`MaxMind`).
    secrets: std::sync::OnceLock<Arc<crate::secrets::SecretStore>>,
}

impl Default for GeoIp {
    fn default() -> Self {
        Self::new(Options::default(), 0)
    }
}

impl GeoIp {
    pub(crate) fn new(opts: Options, jitter: u64) -> Self {
        let permits = place::Permits::new(
            opts.locate_permits
                .unwrap_or_else(place::Permits::default_count),
        );
        Self {
            inner: Mutex::new(Inner {
                downloading: false,
                last_error: None,
                next_check: None,
                failures: 0,
                manual: false,
                suppressed: false,
                generation: 0,
                was_enabled: false,
                fetched_from: None,
                probed: false,
                last_error_detail: None,
                last_download: None,
                last_provider: None,
            }),
            db: RwLock::new(None),
            wake: tokio::sync::Notify::new(),
            opts,
            dir: Mutex::new(None),
            data_dir: Mutex::new(None),
            progress: Arc::new(Progress::new()),
            jitter: jitter % JITTER_MAX,
            crash_after: Mutex::new(None),
            busy: AtomicBool::new(false),
            editions: editions::Edition::all(),
            permits,
            secrets: std::sync::OnceLock::new(),
        }
    }

    /// REQ: OBS-902, OPS-014 (T26.11) - attaches the node's secret store (called once at startup).
    pub(crate) fn set_secrets(&self, s: Arc<crate::secrets::SecretStore>) {
        let _ = self.secrets.set(s);
    }

    /// Whether `country` is configured as a CSV download (DB-IP default or a `.csv.gz` custom URL).
    pub(super) fn country_url_is_csv(g: &MapGeoipConfig) -> bool {
        use wrendns_config::GeoipProvider as P;
        match g.provider {
            P::DbipLite => true,
            P::Url => g
                .url
                .country
                .as_deref()
                .or(g.source_url.as_deref())
                .is_some_and(|u| u.to_ascii_lowercase().ends_with(".csv.gz")),
            P::Maxmind | P::File => false,
        }
    }

    /// Whether `country` is served from the MMDB edition slot rather than `country.ttgeo`.
    pub(super) fn uses_country_mmdb(&self, g: &MapGeoipConfig) -> bool {
        self.edition(editions::EditionId::Country)
            .and_then(editions::Edition::current)
            .is_some()
            || !Self::country_url_is_csv(g)
    }

    /// The node-specific start delay of scheduled checks, from its name.
    pub(crate) fn jitter_of(node: &str) -> u64 {
        node.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
        }) % JITTER_MAX
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// REQ: OBS-902 (T26.9) - the database's directory: `[map.geoip] dir`, else `geoip` in the
    /// data directory.
    fn set_dir(&self, data_dir: &Path, g: &MapGeoipConfig) -> PathBuf {
        let d = dir_of(data_dir, g);
        *self.dir.lock().unwrap_or_else(PoisonError::into_inner) = Some(d.clone());
        *self.data_dir.lock().unwrap_or_else(PoisonError::into_inner) = Some(data_dir.to_owned());
        d
    }

    fn data_dir(&self) -> PathBuf {
        self.data_dir
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .unwrap_or_default()
    }

    fn dir(&self) -> Option<PathBuf> {
        self.dir
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn current(&self) -> Option<Arc<Db>> {
        self.db
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn store(&self, db: Option<Arc<Db>>) {
        *self.db.write().unwrap_or_else(PoisonError::into_inner) = db;
    }

    /// The status as the API shows it.
    pub(crate) fn status(&self, g: &MapGeoipConfig, now: u64) -> Status {
        let inner = self.inner();
        let db = self.current();
        // REQ: OBS-902 (T26.10) - the country file's own switch in `databases`.
        let state = if !(g.enabled && g.databases.country) {
            State::Off
        } else if inner.downloading || inner.manual {
            State::Downloading
        } else if db.is_some() {
            // A working database stays ready when only a later refresh failed: `last_error` says so.
            State::Ready
        } else if inner.last_error.is_some() {
            State::Failed
        } else {
            State::Missing
        };
        Status {
            enabled: g.enabled,
            state,
            source_month: db.as_ref().map(|d| d.month),
            updated_at: db.as_ref().map(|d| d.built_at),
            rows: db.as_ref().map_or(0, |d| u64::from(d.source_rows)),
            size_bytes: db.as_ref().map_or(0, |d| d.size),
            next_check_at: if g.enabled && !inner.suppressed {
                inner.next_check
            } else {
                None
            },
            last_error: inner.last_error.clone(),
            last_error_detail: inner.last_error_detail.clone(),
            old: db
                .as_ref()
                .is_some_and(|d| now.saturating_sub(d.built_at) > OLD_AFTER),
            downloaded_bytes: self.progress.downloaded.load(Ordering::Relaxed),
            download_total_bytes: self.progress.total.load(Ordering::Relaxed),
            free_bytes: g.enabled.then(|| self.free_now(g)).flatten(),
        }
    }

    /// The free bytes on the volume the database is kept on.
    fn free_now(&self, g: &MapGeoipConfig) -> Option<u64> {
        let dir = self
            .dir()
            .unwrap_or_else(|| dir_of(Path::new(&self.data_dir()), g));
        disk::free_of(&dir, &self.opts.free)
    }

    /// The countries of `ips`, one answer each: `None` for an address with no country (private,
    /// in a gap). The tests' reading of [`Self::place`]; the node's callers want more than the
    /// country.
    #[cfg(test)]
    pub(crate) fn locate(
        &self,
        g: &MapGeoipConfig,
        ips: &[IpAddr],
    ) -> Result<Vec<Option<[u8; 2]>>, Unavailable> {
        let p = self.place(g, ips)?;
        // REQ: OBS-902 (T26.10) - with the country file switched off, the city file's country
        // answers (a city record holds one); no other database holds a country.
        if !p.country_known {
            return Err(Unavailable::Missing);
        }
        Ok(p.places
            .into_iter()
            .map(|p| p.and_then(|p| p.country))
            .collect())
    }

    /// "Update now": the task fetches at its next tick. False when a fetch is running.
    pub(crate) fn request_update(&self) -> bool {
        let mut i = self.inner();
        if i.downloading {
            return false;
        }
        i.manual = true;
        i.suppressed = false;
        drop(i);
        self.wake.notify_one();
        true
    }

    /// "Delete database": removes the files and stops fetching until an admin asks again.
    #[cfg(test)]
    pub(crate) fn delete(&self) -> std::io::Result<()> {
        let res = self.delete_country_csv();
        self.delete_mmdb_edition(editions::EditionId::Country);
        res
    }

    pub(super) fn delete_country_csv(&self) -> std::io::Result<()> {
        let mut i = self.inner();
        i.suppressed = true;
        i.generation = i.generation.wrapping_add(1);
        i.manual = false;
        i.last_error = None;
        i.last_error_detail = None;
        i.last_download = None;
        i.next_check = None;
        drop(i);
        self.store(None);
        match self.dir() {
            Some(d) => ttgeo::remove_all(&d),
            None => Ok(()),
        }
    }

    /// Wakes the task (the settings changed: look at them now, not at the next tick).
    pub(crate) fn poke(&self) {
        self.wake.notify_one();
    }

    /// The status in the API's words.
    pub(crate) fn model(&self, g: &MapGeoipConfig, now: u64) -> wrendns_api::model::GeoipStatus {
        let editions = self.edition_models(g, now);
        let free_bytes = g.enabled.then(|| self.free_now(g)).flatten();
        let attr = attribution_for(g);
        if self.uses_country_mmdb(g)
            && let Some(c) = editions.first()
        {
            return wrendns_api::model::GeoipStatus {
                enabled: g.enabled,
                state: c.state.clone(),
                source_month: c.source_month.clone(),
                updated_at: c.updated_at.clone(),
                rows: c.node_count.unwrap_or(0),
                size_bytes: c.size_bytes,
                next_check_at: c.next_check_at.clone(),
                last_error: c.last_error.clone(),
                last_error_detail: c.last_error_detail.clone(),
                downloaded_bytes: c.downloaded_bytes,
                download_total_bytes: c.download_total_bytes,
                free_bytes,
                free_checked: free_bytes.is_some(),
                blocked_host: c.blocked_host.clone(),
                blocked_list: c.blocked_list.clone(),
                old: c.old,
                attribution: attr,
                editions,
            };
        }
        let s = self.status(g, now);
        // REQ: UPS-009, OBS-902 (T26.8) - the stored failure of a blocked fetch carries the host and
        // the list; the status shows the code and the two names apart.
        let block = s
            .last_error
            .as_deref()
            .and_then(crate::node_resolver::Block::parse);
        let last_error = if block.is_some() {
            Some(crate::node_resolver::BLOCKED_CODE.to_owned())
        } else {
            s.last_error
        };
        let at = |t: u64| wrendns_api::time::format_us(t.saturating_mul(1_000_000));
        wrendns_api::model::GeoipStatus {
            enabled: s.enabled,
            state: s.state.word().to_owned(),
            source_month: s
                .source_month
                .map(|m| format!("{:04}-{:02}", m / 100, m % 100)),
            updated_at: s.updated_at.map(at),
            rows: s.rows,
            size_bytes: s.size_bytes,
            next_check_at: s.next_check_at.map(at),
            last_error,
            last_error_detail: s.last_error_detail,
            downloaded_bytes: s.downloaded_bytes,
            download_total_bytes: s.download_total_bytes,
            free_bytes: s.free_bytes,
            free_checked: s.free_bytes.is_some(),
            blocked_host: block.as_ref().map(|b| b.host.clone()),
            blocked_list: block.map(|b| b.list),
            old: s.old,
            attribution: attr,
            editions,
        }
    }

    /// A test hook: the next write stops after `n` bytes.
    #[cfg(test)]
    pub(crate) fn crash_next_write_after(&self, n: u64) {
        *self
            .crash_after
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(n);
    }

    // -----------------------------------------------------------------------------------------
    // The task

    /// Runs until `stop`: looks at the settings every few seconds and fetches when one is due.
    pub(crate) async fn run(
        self: Arc<Self>,
        sources: Arc<crate::http::Sources>,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) {
        loop {
            let cfg = sources.config.load_full();
            self.tick(&cfg, crate::pipeline::unix_now()).await;
            tokio::select! {
                _ = stop.changed() => return,
                () = self.wake.notified() => {}
                () = tokio::time::sleep(TICK) => {}
            }
        }
    }

    /// One look at the settings. Public to the tests so they step the clock.
    pub(crate) async fn tick(self: &Arc<Self>, cfg: &Config, now: u64) {
        let g = &cfg.map.geoip;
        let data_dir = Path::new(cfg.node.data_dir.as_str());
        let before = self.dir();
        let dir = self.set_dir(data_dir, g);
        // REQ: OBS-902 (T26.11) - delete expired MaxMind `.prev` files regardless of keep_previous.
        editions::expire_maxmind_prevs(&dir, now);
        let dir_changed = before.is_some_and(|b| b != dir);
        let provider_changed = {
            let mut i = self.inner();
            let changed = i.last_provider.is_some_and(|p| p != g.provider);
            i.last_provider = Some(g.provider);
            if dir_changed || changed {
                i.probed = false;
                if changed {
                    i.suppressed = false;
                    i.last_error = None;
                    i.last_error_detail = None;
                    i.next_check = None;
                    i.fetched_from = None;
                    i.failures = 0;
                    i.manual = false;
                }
            }
            changed
        };
        if dir_changed || provider_changed {
            self.store(None);
            for e in &self.editions {
                if provider_changed {
                    e.reset_for_provider();
                } else {
                    e.forget();
                }
            }
        }
        // REQ: OBS-902 (T26.10, T26.11) - country uses `country.ttgeo` for CSV sources and the
        // `Country` MMDB edition slot for MaxMind, placed/uploaded files, and non-CSV URLs.
        if self.uses_country_mmdb(g) {
            self.inner().manual = false;
        } else {
            self.tick_country(g, &dir, now).await;
        }
        self.tick_editions(g, &dir, now).await;
    }

    /// The country file's part of a look at the settings.
    async fn tick_country(self: &Arc<Self>, g: &MapGeoipConfig, dir: &Path, now: u64) {
        if !(g.enabled && g.databases.country) {
            let mut i = self.inner();
            if i.was_enabled {
                i.was_enabled = false;
                i.probed = false;
                i.suppressed = false;
                i.next_check = None;
                i.manual = false;
                drop(i);
                // The file stays; the handle goes, so nothing can read it while it is off.
                self.store(None);
            }
            return;
        }
        let first = {
            let mut i = self.inner();
            let first = !i.was_enabled;
            i.was_enabled = true;
            if first {
                i.suppressed = false;
            }
            first || !i.probed
        };
        if first {
            self.probe(dir).await;
        }
        let want = {
            let i = self.inner();
            if i.downloading {
                return;
            }
            let db = self.current();
            let source_changed = i.fetched_from.as_ref().is_some_and(|f| *f != Source::of(g));
            i.manual
                || (!i.suppressed
                    && (source_changed
                        || match &db {
                            None => i.next_check.is_none_or(|t| now >= t),
                            Some(d) => {
                                d.month < month_of(now) && i.next_check.is_none_or(|t| now >= t)
                            }
                        }))
        };
        if want && !self.busy.swap(true, Ordering::AcqRel) {
            self.attempt(g, dir, now).await;
            self.busy.store(false, Ordering::Release);
        }
    }

    /// Opens what is on disk, once per time the toggle goes on.
    async fn probe(&self, dir: &Path) {
        let d = dir.to_owned();
        let opened = tokio::task::spawn_blocking(move || Db::open(&d))
            .await
            .map_err(|_| OpenError::Invalid)
            .and_then(|r| r);
        let mut i = self.inner();
        i.probed = true;
        match opened {
            Ok(db) => {
                drop(i);
                self.store(Some(Arc::new(db)));
            }
            Err(OpenError::Missing) => {}
            Err(OpenError::Invalid) => {
                warn!("geoip: the database on disk is damaged and is ignored; it is fetched again");
            }
            Err(OpenError::Io(e)) => warn!("geoip: the database can't be read: {e}"),
        }
    }

    async fn attempt(self: &Arc<Self>, g: &MapGeoipConfig, dir: &Path, now: u64) {
        let (generation, manual) = {
            let mut i = self.inner();
            i.downloading = true;
            // A changed source is the admin's doing: it is taken at once, as "Download" is.
            let changed = i.fetched_from.as_ref().is_some_and(|f| *f != Source::of(g));
            let manual = i.manual || changed;
            i.manual = false;
            // A changed source is fetched once, not at every look; the backoff takes it from here.
            i.fetched_from = Some(Source::of(g));
            (i.generation, manual)
        };
        self.progress.reset();
        let result = self.fetch_and_build_apart(g, dir, now, manual).await;
        let mut i = self.inner();
        i.downloading = false;
        if i.generation != generation {
            // Deleted while this attempt ran: the admin's delete wins. Remove what it wrote.
            drop(i);
            drop(result);
            self.store(None);
            if let Err(e) = ttgeo::remove_all(dir) {
                warn!("geoip: a database written during a delete could not be removed: {e}");
            }
            return;
        }
        match result {
            Ok((db, announced)) => {
                info!(
                    month = db.month,
                    rows = db.source_rows,
                    "geoip: the country database is up to date"
                );
                i.last_error = None;
                i.last_error_detail = None;
                i.last_download = announced;
                if let Some(a) = announced {
                    disk::write_last(dir, a);
                }
                i.failures = 0;
                i.next_check = Some(now + CHECK_EVERY + self.jitter);
                drop(i);
                self.store(Some(Arc::new(db)));
            }
            Err(failure) => {
                let (code, detail) = split_code(&failure);
                warn!(
                    code,
                    detail,
                    hint = hint(code, &self.opts.limits, g.max_size.bytes()),
                    "geoip: the download was not accepted; the old database is kept"
                );
                i.failures = i.failures.saturating_add(1);
                let back = BACKOFF_FIRST
                    .saturating_mul(1u64 << i.failures.saturating_sub(1).min(5))
                    .min(CHECK_EVERY);
                i.next_check = Some(now + back);
                i.last_error_detail = detail.map(str::to_owned);
                i.last_error = Some(code.to_owned());
            }
        }
    }

    /// REQ: OBS-902, NFR-001 (ADR-1008 (h)) - `fetch_and_build` on a thread of its own, with a
    /// one-thread runtime that ends with it: every buffer of the download (the TLS session, the
    /// body) and of the build is allocated by that thread's heap, so when the thread has dropped
    /// them it hands the pages back to the OS (`allocator_collect`) and exits, and the resolver
    /// returns to its idle size. On the shared runtime the body's pages stayed with the worker
    /// thread that collected it, a few MiB more after every build (`bench/geoipbuild.py`).
    async fn fetch_and_build_apart(
        self: &Arc<Self>,
        g: &MapGeoipConfig,
        dir: &Path,
        now: u64,
        manual: bool,
    ) -> Result<(Db, Option<u64>), String> {
        let (g, dir) = (g.clone(), dir.to_owned());
        self.apart(move |this| async move { this.fetch_and_build(&g, &dir, now, manual).await })
            .await
    }

    /// Runs `job` on a thread of its own with a one-thread runtime that ends with it, then hands
    /// the heap back (`fetch_and_build_apart`'s reason). The job's value crosses back.
    pub(crate) async fn apart<T, F, Fut>(self: &Arc<Self>, job: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce(Arc<Self>) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<T, String>>,
    {
        let this = Arc::clone(self);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let spawned = std::thread::Builder::new()
            .name("geoip-build".to_owned())
            .spawn(move || {
                let out = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => {
                        let out = rt.block_on(job(this));
                        drop(rt);
                        out
                    }
                    Err(_) => Err("build_failed".to_owned()),
                };
                wrendns_net::allocator_collect();
                // The code the download and the build ran (once a month) stops counting too.
                crate::server::trim_code_pages("geoip build");
                let _ = tx.send(out);
            });
        if spawned.is_err() {
            return Err("build_failed".to_owned());
        }
        rx.await.unwrap_or_else(|_| Err("build_failed".to_owned()))
    }

    /// The urls to try: the admin's, or this month's file and then last month's.
    fn candidate_urls(g: &MapGeoipConfig, now: u64) -> Vec<(String, u32)> {
        let this = month_of(now);
        match g.url.country.as_ref().or(g.source_url.as_ref()) {
            Some(u) => vec![(u.as_str().to_owned(), this)],
            None => vec![
                (default_url(this), this),
                (default_url(prev_month(this)), prev_month(this)),
            ],
        }
    }

    /// REQ: OBS-902 (T26.9) - what the install is judged against before a byte is written.
    fn gate(&self, g: &MapGeoipConfig, dir: &Path, manual: bool) -> Gate {
        let current = self.current().map(|d| d.size);
        let previous = if disk::keeps_previous(g.keep_previous, current) {
            current.unwrap_or(0)
        } else {
            0
        };
        Gate {
            kind: Kind::Csv,
            max_size: g.max_size.bytes().min(disk::CSV_MAX),
            min_free: g.min_free.map(wrendns_config::ByteSize::bytes),
            dir: dir.to_owned(),
            data_dir: self.data_dir(),
            previous,
            free: self.opts.free.clone(),
            // An admin's "Download" takes whatever size there is; the schedule follows its rule.
            last_download: if manual || current.is_none() {
                None
            } else {
                // After a restart the memory is empty: the figure kept beside the database.
                self.inner().last_download.or_else(|| disk::read_last(dir))
            },
        }
    }

    /// Downloads to the `.part`, verifies, builds and publishes; the error is a code for the
    /// status (a refusal carries its words after `disk::SEP`). Runs on the `geoip-build` thread
    /// (`fetch_and_build_apart`).
    async fn fetch_and_build(
        &self,
        g: &MapGeoipConfig,
        dir: &Path,
        now: u64,
        manual: bool,
    ) -> Result<(Db, Option<u64>), String> {
        let client = Client::new(crate::node_resolver::shared(), &self.opts.extra_roots)
            .map_err(|_| "client_failed".to_owned())?;
        let custom = g.url.country.is_some() || g.source_url.is_some();
        let gate = self.gate(g, dir, manual);
        let mut last = "download_failed".to_owned();
        let mut got: Option<(disk::Done, u32)> = None;
        for (url, month) in &Self::candidate_urls(g, now) {
            if !url.starts_with("https://") {
                return Err("not_https".to_owned());
            }
            let target = Target {
                part: ttgeo::PART,
                progress: &self.progress,
            };
            match self.download(&target, &client, url, g, dir, &gate).await {
                Ok(done) => {
                    got = Some((done, *month));
                    break;
                }
                Err(code) => {
                    // The new month's file may not be published yet: try the month before.
                    if !custom && code == "not_found" {
                        last = code;
                        continue;
                    }
                    return Err(code);
                }
            }
        }
        let Some((done, month)) = got else {
            return Err(last);
        };
        let pin = g.sha256.as_ref().map(|d| d.as_str().to_ascii_lowercase());
        let limits = self.opts.limits;
        let crash = self
            .crash_after
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let previous = self.current().map(|d| u64::from(d.source_rows));
        let current_size = self.current().map(|d| d.size);
        let keep = disk::keeps_previous(g.keep_previous, current_size);
        let announced = done.total;
        let build = BuildFrom {
            digest: &done.sha256,
            pin: pin.as_deref(),
            isize: done.isize,
            limits: &limits,
            previous_rows: previous,
            dir,
            month,
            now,
            crash_after: crash,
            keep,
        };
        let out = build_and_publish(&build);
        // Whatever the verdict, the `.part` is spent: kept only while a download is unfinished.
        disk::remove_part(dir, ttgeo::PART);
        out.map(|db| (db, announced))
    }

    /// REQ: OBS-902, NFR-001, API-901 (T26.9) - one URL to the `.part`: resumed from what a
    /// recorded earlier try left (`Range` with `If-Range`), refused by size and space before a
    /// byte is written, resumed again after a dropped link, and given up after an idle
    /// time or a total time that grows with the size.
    async fn download(
        &self,
        target: &Target<'_>,
        client: &Client,
        url: &str,
        g: &MapGeoipConfig,
        dir: &Path,
        gate: &Gate,
    ) -> Result<disk::Done, String> {
        self.download_with_auth(target, client, url, g, dir, gate, None)
            .await
    }

    /// Like [`Self::download`], with optional HTTP Basic Auth (stripped on cross-origin redirects).
    #[allow(clippy::too_many_arguments)]
    async fn download_with_auth(
        &self,
        target: &Target<'_>,
        client: &Client,
        url: &str,
        g: &MapGeoipConfig,
        dir: &Path,
        gate: &Gate,
        auth: Option<wrendns_filter::fetch::BasicAuth<'_>>,
    ) -> Result<disk::Done, String> {
        let (part, progress) = (target.part, target.progress);
        let rate = g.write_rate.bytes();
        let started = Instant::now();
        let mut resumed = 0u32;
        let mut restarted = false;
        loop {
            let (mut sink, resume) =
                PartSink::open(dir, part, url, gate.clone(), rate, Arc::clone(progress))
                    .map_err(|_| "write_failed".to_owned())?;
            let cond = Conditional {
                etag: resume.etag.clone(),
                last_modified: resume.last_modified.clone(),
                range_from: resume.range_from,
            };
            progress.touch();
            let got = tokio::select! {
                r = client.get_into_auth(url, &cond, gate.max_size, &mut sink, auth) => Some(r),
                () = disk::watchdog(progress, self.opts.idle, started) => None,
            };
            let err = match got {
                Some(Ok(Streamed::Body { .. } | Streamed::Partial { .. })) => {
                    let sha256 = sink.finish().map_err(|_| "write_failed".to_owned())?;
                    let total = {
                        let t = progress.total.load(Ordering::Relaxed);
                        (t > 0).then_some(t)
                    };
                    let len = sink.len();
                    drop(sink);
                    let isize = std::fs::File::open(disk::part_path(dir, part))
                        .and_then(|mut f| disk::gzip_isize(&mut f))
                        .ok()
                        .flatten();
                    return Ok(disk::Done {
                        sha256,
                        len,
                        total: total.or(Some(len)),
                        isize,
                    });
                }
                Some(Ok(Streamed::NotModified)) => {
                    return Err("download_failed".to_owned());
                }
                Some(Err(e)) => e,
                None => {
                    sink.persist();
                    return Err("timeout".to_owned());
                }
            };
            sink.persist();
            let m = err.message.as_str();
            // A refusal made before the first byte (size, space, the schedule's rule) carries its
            // own code and words.
            if m.contains(disk::SEP) {
                // Too large, no space, a size that does not fit: a resume cannot use the bytes.
                drop(sink);
                disk::remove_part(dir, part);
                return Err(m.to_owned());
            }
            // REQ: UPS-009, OBS-902 (T26.8) - a failure our own block list explains is named,
            // with the host and the list, for the card's "Allow this name".
            if let Some(b) = crate::node_resolver::named_block(url, m) {
                return Err(b.marker());
            }
            // The server no longer has the range (the file changed under the validator): start
            // again from nothing, once.
            if resume.range_from.is_some() && m.contains("416") && !restarted {
                restarted = true;
                drop(sink);
                disk::remove_part(dir, part);
                continue;
            }
            if err.retryable && sink.len() > 0 && resumed < RESUMES {
                resumed += 1;
                drop(sink);
                tokio::time::sleep(self.opts.retry_pause).await;
                continue;
            }
            // Only a dropped link leaves bytes a later try can resume from; any other failure
            // (a refusal, an unexpected answer) deletes the `.part` so it cannot sit on the disk.
            if !err.retryable || sink.len() == 0 {
                drop(sink);
                disk::remove_part(dir, part);
            }
            return Err(error_code(m));
        }
    }

    /// REQ: OBS-902, API-901 (T26.9) - "Check": the size the source announces and what the install
    /// would need, with nothing written. Blocking: it runs the request on a thread of its own.
    pub(crate) fn check(&self, g: &MapGeoipConfig, now: u64) -> Check {
        let data_dir = self.data_dir();
        let dir = self.dir().unwrap_or_else(|| dir_of(&data_dir, g));
        let gate = self.gate(g, &dir, true);
        let urls = Self::candidate_urls(g, now);
        let custom = g.url.country.is_some() || g.source_url.is_some();
        self.check_with(&dir, &gate, urls, custom)
    }

    /// `check` for any source: the urls to ask, and the gate that judges the answer.
    pub(crate) fn check_with(
        &self,
        dir: &Path,
        gate: &Gate,
        urls: Vec<(String, u32)>,
        custom: bool,
    ) -> Check {
        self.check_with_auth(dir, gate, urls, custom, None)
    }

    /// Like [`Self::check_with`], sending optional HTTP Basic Auth to the initial origin only.
    pub(crate) fn check_with_auth(
        &self,
        dir: &Path,
        gate: &Gate,
        urls: Vec<(String, u32)>,
        custom: bool,
        auth: Option<(String, crate::secrets::SecretValue)>,
    ) -> Check {
        let dir = dir.to_owned();
        let roots = self.opts.extra_roots.clone();
        let max = gate.max_size;
        let (tx, rx) = std::sync::mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("geoip-check".to_owned())
            .spawn(move || {
                let out = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|_| "build_failed".to_owned())
                    .and_then(|rt| {
                        rt.block_on(async {
                            let cred =
                                auth.as_ref()
                                    .map(|(u, p)| wrendns_filter::fetch::BasicAuth {
                                        user: u.as_str(),
                                        pass: p.expose(),
                                    });
                            tokio::time::timeout(
                                Duration::from_secs(30),
                                probe_urls_auth(&urls, custom, &roots, max, cred),
                            )
                            .await
                            .unwrap_or_else(|_| Err("timeout".to_owned()))
                        })
                    });
                let _ = tx.send(out);
            });
        let probed = if spawned.is_ok() {
            rx.recv().unwrap_or_else(|_| Err("build_failed".to_owned()))
        } else {
            Err("build_failed".to_owned())
        };
        let writable = dir_writable(&dir);
        let mut c = Check {
            url: None,
            size: None,
            inflated_estimate: None,
            need: None,
            free: disk::free_of(&dir, &gate.free),
            max_size: gate.max_size,
            ok: false,
            code: None,
            detail: None,
            dir: dir.to_string_lossy().into_owned(),
            dir_writable: writable,
        };
        match probed {
            Err(failure) => {
                let (code, detail) = split_code(&failure);
                c.code = Some(code.to_owned());
                c.detail = detail.map(str::to_owned);
            }
            Ok((url, total)) => {
                c.url = Some(url);
                c.size = total;
                match gate.judge(total, 0) {
                    Ok(v) => {
                        c.need = Some(v.need);
                        c.inflated_estimate = Some(v.need.inflated);
                        c.ok = writable;
                        if !writable {
                            c.code = Some("dir_unwritable".to_owned());
                        }
                    }
                    Err(failure) => {
                        let (code, detail) = split_code(&failure);
                        c.code = Some(code.to_owned());
                        c.detail = detail.map(str::to_owned);
                        c.need = Some(disk::need(
                            gate.kind,
                            total.unwrap_or(gate.max_size),
                            gate.previous,
                            gate.min_free,
                            None,
                        ));
                        c.inflated_estimate = c.need.map(|n| n.inflated);
                    }
                }
            }
        }
        c
    }
}

/// Where one download keeps its `.part` and its progress: the country file's, or an edition's.
struct Target<'a> {
    part: &'a str,
    progress: &'a Arc<Progress>,
}

/// What "Check" found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Check {
    pub(crate) url: Option<String>,
    /// The announced length of the download.
    pub(crate) size: Option<u64>,
    pub(crate) inflated_estimate: Option<u64>,
    pub(crate) need: Option<disk::Need>,
    /// `None`: not checked (Windows).
    pub(crate) free: Option<u64>,
    pub(crate) max_size: u64,
    pub(crate) ok: bool,
    pub(crate) code: Option<String>,
    pub(crate) detail: Option<String>,
    pub(crate) dir: String,
    pub(crate) dir_writable: bool,
}

/// The directory the database is kept in.
pub(crate) fn dir_of(data_dir: &Path, g: &MapGeoipConfig) -> PathBuf {
    g.dir
        .as_ref()
        .map_or_else(|| data_dir.join("geoip"), |d| PathBuf::from(d.as_str()))
}

/// Whether a file can be made in `dir` (made if it is not there yet), and removed again.
fn dir_writable(dir: &Path) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(".write-test");
    let ok = std::fs::write(&probe, b"x").is_ok();
    let _ = std::fs::remove_file(&probe);
    ok
}

/// The first url that answers: its address and the length it announces.
async fn probe_urls_auth(
    urls: &[(String, u32)],
    custom: bool,
    roots: &[rustls::pki_types::CertificateDer<'static>],
    max: u64,
    auth: Option<wrendns_filter::fetch::BasicAuth<'_>>,
) -> Result<(String, Option<u64>), String> {
    let client = Client::new(crate::node_resolver::shared(), roots)
        .map_err(|_| "client_failed".to_owned())?;
    let mut last = "download_failed".to_owned();
    for (url, _) in urls {
        if !url.starts_with("https://") {
            return Err("not_https".to_owned());
        }
        let seen = Arc::new(Mutex::new(None));
        let mut sink = disk::ProbeSink {
            seen: Arc::clone(&seen),
        };
        let r = client
            .get_into_auth(url, &Conditional::default(), max, &mut sink, auth)
            .await;
        let info = seen.lock().unwrap_or_else(PoisonError::into_inner).take();
        match (r, info) {
            (_, Some(info)) => return Ok((url.clone(), info.total)),
            (Ok(_), None) => return Ok((url.clone(), None)),
            (Err(e), None) => {
                if let Some(b) = crate::node_resolver::named_block(url, &e.message) {
                    return Err(b.marker());
                }
                last = error_code(&e.message);
                if !custom && last == "not_found" {
                    continue;
                }
                return Err(last);
            }
        }
    }
    Err(last)
}

/// What the build is given.
struct BuildFrom<'a> {
    /// The SHA-256 of the whole `.part`, taken as it streamed.
    digest: &'a str,
    pin: Option<&'a str>,
    /// The gzip trailer's inflated length (modulo 4 GiB), when believable.
    isize: Option<u64>,
    limits: &'a Limits,
    previous_rows: Option<u64>,
    dir: &'a Path,
    month: u32,
    now: u64,
    crash_after: Option<u64>,
    keep: bool,
}

/// The blocking part: digest, parse, verify, build, write, swap, open. The body is read from the
/// `.part` as a stream.
fn build_and_publish(b: &BuildFrom<'_>) -> Result<Db, String> {
    if let Some(want) = b.pin
        && b.digest != want
    {
        return Err(Reject::DigestMismatch.code().to_owned());
    }
    // The real inflated length, once the body is whole, refuses an oversize file before it is read.
    if let Some(n) = b.isize
        && n > b.limits.max_inflated
    {
        return Err(Reject::TooLarge.code().to_owned());
    }
    let limits = b.limits;
    let part = std::fs::File::open(disk::part_path(b.dir, ttgeo::PART))
        .and_then(disk::ReadBehind::new)
        .map_err(|_| "write_failed".to_owned())?;
    let mut c = Collector::with_limits(limits.max_rows, limits.max_rows_v6);
    ttgeo::read_gzip_csv_from(
        std::io::BufReader::with_capacity(64 * 1024, part),
        &mut c,
        limits.max_inflated,
    )
    .map_err(|r| r.code().to_owned())?;
    let table = c
        .finish(limits, b.previous_rows)
        .map_err(|r| r.code().to_owned())?;
    let tmp = ttgeo::write_tmp(b.dir, &table, b.month, b.now, b.crash_after)
        .map_err(|_| "write_failed".to_owned())?;
    // The built tables are on disk: free them before the file is opened for positional reads.
    drop(table);
    ttgeo::publish_with(b.dir, &tmp, b.keep, None).map_err(|_| "write_failed".to_owned())?;
    Db::open(b.dir).map_err(|_| "write_failed".to_owned())
}

/// Lower-case hexadecimal.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// What a failure code means for the admin, with the limits in effect. The source must be the
/// publisher's country-level CSV (`dbip-country-lite-YYYY-MM.csv.gz`): the city and ASN files and
/// MaxMind-format (`.mmdb`) files are other databases this node does not read.
pub(crate) fn hint(code: &str, l: &Limits, max_size: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    let country =
        "the source must be the country-level CSV, gzipped (dbip-country-lite-YYYY-MM.csv.gz)";
    match code {
        "too_large" => format!(
            "the file is larger than the limit ({} MiB compressed (max_size), {} MiB uncompressed, {} rows); {country}",
            max_size / MIB,
            l.max_inflated / MIB,
            l.max_rows
        ),
        "unsupported_format" => {
            format!("the file is not a gzip CSV of start,end,country rows; {country}")
        }
        "malformed_row" | "too_few_countries" | "missing_family" => {
            format!("the file's rows are not the expected shape; {country}")
        }
        _ => String::new(),
    }
}

/// A failure of the HTTP client as a stable code (never a response body).
fn error_code(message: &str) -> String {
    let m = message.to_ascii_lowercase();
    if m.contains("http 401") || m.contains("http 403") {
        "auth_failed"
    } else if m.contains("http 404") {
        "not_found"
    } else if m.contains("http 429") {
        "rate_limited"
    } else if m.contains("refusing redirect") {
        "redirect_refused"
    } else if m.contains("redirects") {
        "too_many_redirects"
    } else if m.contains("larger") || m.contains("too big") || m.contains("exceeds") {
        "too_large"
    } else if m.contains("tls") {
        "tls_failed"
    } else if m.contains("http ") {
        "http_error"
    } else if m.contains("cannot resolve") {
        "dns_failed"
    } else if m.contains("link-local") {
        "address_refused"
    } else {
        "download_failed"
    }
    .to_owned()
}

/// `YYYYMM` of a Unix time.
pub(crate) fn month_of(secs: u64) -> u32 {
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    u32::try_from(y * 100 + m).unwrap_or(0)
}

/// The month before a `YYYYMM`.
pub(crate) fn prev_month(ym: u32) -> u32 {
    let (y, m) = (ym / 100, ym % 100);
    if m <= 1 {
        (y - 1) * 100 + 12
    } else {
        y * 100 + m - 1
    }
}

fn default_url(ym: u32) -> String {
    format!("{DEFAULT_URL}{:04}-{:02}.csv.gz", ym / 100, ym % 100)
}

#[cfg(test)]
mod tests;
