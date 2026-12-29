// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-902, OPS-014, NFR-001, NFR-003, API-901 (T26.10, T26.11, ADR-1122 sections 2 to 5) -
//! the MMDB GeoIP editions (`country`, `city`, and `network_owner`) across all supported providers:
//! DB-IP Lite (`.mmdb.gz`), `MaxMind` `GeoLite`/`GeoIP2` (`.tar.gz` + `.sha256` + Basic Auth + 7-day
//! `.prev` expiry), custom HTTPS URLs (`.mmdb`, `.mmdb.gz`, `.tar.gz`), placed files on disk, and
//! streamed UI uploads.
//!
//! Every install streams to `<edition>.mmdb.tmp` in 64 KiB pieces paced by `write_rate` with page
//! cache eviction, opens and validates the MMDB metadata and full search tree (`Mmdb::verify_tree`
//! and `verify_records_any`), and swaps atomically via hard-link `.prev` + rename. Nothing replaces
//! the live database unless every check passes.

use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use tracing::{info, warn};
use wrendns_api::GeoipUpload;
use wrendns_api::model::{GeoipEditionStatus, GeoipStatus};
use wrendns_api::problem::{Code, Problem};
use wrendns_config::{GeoipProvider, MapGeoipConfig};
use wrendns_filter::fetch::{BasicAuth, Client, Conditional};

use super::disk::{self, Gate, Kind, Progress, SYNC_EVERY, Throttle, split_code};
use super::mmdb::{self, Mmdb};
use super::{
    BACKOFF_FIRST, CHECK_EVERY, GeoIp, MAXMIND_BASE, MAXMIND_PREV_TTL, OLD_AFTER, State, Target,
    attribution_for, hint, month_of, prev_month, tar, ttgeo,
};

/// Where DB-IP publishes its free files.
pub(crate) const DBIP_BASE: &str = "https://download.db-ip.com/free/";
const PIECE: usize = 64 * 1024;
const MAX_SHA_BODY: u64 = 4096;

/// The three editions of the database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EditionId {
    Country,
    City,
    NetworkOwner,
}

impl EditionId {
    pub(crate) fn parse(s: &str) -> Option<Self> {
        match s {
            "country" => Some(Self::Country),
            "city" => Some(Self::City),
            "network_owner" => Some(Self::NetworkOwner),
            _ => None,
        }
    }

    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Country => "country",
            Self::City => "city",
            Self::NetworkOwner => "network_owner",
        }
    }

    /// The part of DB-IP's file name: `dbip-<stem>-lite-YYYY-MM.mmdb.gz`.
    fn stem(self) -> &'static str {
        match self {
            Self::City => "city",
            Self::NetworkOwner => "asn",
            Self::Country => "country",
        }
    }

    /// REQ: OBS-902 (T26.11) - substrings accepted in MMDB `database_type` (case-insensitive).
    pub(crate) fn accepted_kinds(self) -> &'static [&'static str] {
        match self {
            Self::Country => &["country", "city", "enterprise", "db1"],
            Self::City => &["city", "enterprise", "db11", "db9", "db5"],
            Self::NetworkOwner => &["asn", "isp", "owner", "org"],
        }
    }

    /// REQ: OBS-902 (T26.11) - default `MaxMind` edition ID when `maxmind_editions` is unset.
    pub(crate) fn default_maxmind_id(self) -> &'static str {
        match self {
            Self::Country => "GeoLite2-Country",
            Self::City => "GeoLite2-City",
            Self::NetworkOwner => "GeoLite2-ASN",
        }
    }

    /// Whether the edition is switched on in the settings.
    pub(crate) fn on(self, g: &MapGeoipConfig) -> bool {
        g.enabled
            && match self {
                Self::Country => g.databases.country,
                Self::City => g.databases.city,
                Self::NetworkOwner => g.databases.network_owner,
            }
    }

    /// The file in the database directory.
    pub(crate) fn file(self) -> String {
        format!("{}.mmdb", self.word())
    }
}

/// What one edition's service remembers between looks.
#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)] // independent flags of one small state machine
struct EdState {
    downloading: bool,
    /// "Update now" was pressed.
    manual: bool,
    /// The database was deleted: nothing is fetched until an admin asks or turns it off and on.
    suppressed: bool,
    was_on: bool,
    /// The disk was looked at since the switch went on.
    probed: bool,
    /// Bumped by a delete: an attempt that started before it throws its result away.
    generation: u64,
    failures: u32,
    next_check: Option<u64>,
    last_error: Option<String>,
    last_error_detail: Option<String>,
    /// The announced size of the last accepted download, for the scheduled update's 30 % rule.
    last_download: Option<u64>,
    /// REQ: OBS-902 (T26.11) - source string (URL, placed path, or `MaxMind` edition ID) last
    /// attempted/installed, so editing a URL/path triggers a fresh install while in-place file edits
    /// are ignored until an admin presses Update.
    installed_source: Option<String>,
}

/// One of the MaxMind-format editions: its state, its open file and its download's progress.
#[derive(Debug)]
pub(crate) struct Edition {
    id: EditionId,
    st: Mutex<EdState>,
    db: RwLock<Option<Arc<Mmdb>>>,
    progress: Arc<Progress>,
}

impl Edition {
    fn new(id: EditionId) -> Self {
        Self {
            id,
            st: Mutex::new(EdState::default()),
            db: RwLock::new(None),
            progress: Arc::new(Progress::new()),
        }
    }

    /// All three MMDB editions: country, city, and network owner.
    pub(crate) fn all() -> [Self; 3] {
        [
            Self::new(EditionId::Country),
            Self::new(EditionId::City),
            Self::new(EditionId::NetworkOwner),
        ]
    }

    fn st(&self) -> std::sync::MutexGuard<'_, EdState> {
        self.st.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn current(&self) -> Option<Arc<Mmdb>> {
        self.db
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn store(&self, db: Option<Arc<Mmdb>>) {
        *self.db.write().unwrap_or_else(PoisonError::into_inner) = db;
    }

    /// The directory setting changed: the files there are others.
    pub(crate) fn forget(&self) {
        self.st().probed = false;
        self.store(None);
    }

    /// REQ: OBS-902 (T26.11) - the provider changed: drop handle and reset fetch state.
    pub(crate) fn reset_for_provider(&self) {
        let mut st = self.st();
        let generation = st.generation.wrapping_add(1);
        *st = EdState {
            generation,
            ..EdState::default()
        };
        drop(st);
        self.store(None);
    }
}

/// The urls of a DB-IP Lite edition's file: this month's, then last month's.
fn candidate_urls(id: EditionId, base: &str, now: u64) -> Vec<(String, u32)> {
    let this = month_of(now);
    [this, prev_month(this)]
        .into_iter()
        .map(|ym| {
            (
                format!(
                    "{base}dbip-{}-lite-{:04}-{:02}.mmdb.gz",
                    id.stem(),
                    ym / 100,
                    ym % 100
                ),
                ym,
            )
        })
        .collect()
}

/// The configured URL for `provider = "url"`.
fn custom_url_for(id: EditionId, g: &MapGeoipConfig) -> Option<&str> {
    g.url.get(id.word()).or_else(|| {
        if id == EditionId::Country {
            g.source_url.as_deref()
        } else {
            None
        }
    })
}

/// The `MaxMind` edition ID and archive/checksum URLs for `id`.
fn maxmind_urls(id: EditionId, g: &MapGeoipConfig, base: &str) -> (String, String, String) {
    let eid = g
        .maxmind_editions
        .get(id.word())
        .unwrap_or_else(|| id.default_maxmind_id())
        .to_owned();
    let base = base.trim_end_matches('/');
    let archive = format!("{base}/{eid}/download?suffix=tar.gz");
    let sha = format!("{base}/{eid}/download?suffix=tar.gz.sha256");
    (eid, archive, sha)
}

/// A source descriptor string used to detect config changes across ticks.
fn source_key(id: EditionId, g: &MapGeoipConfig) -> Option<String> {
    match g.provider {
        GeoipProvider::DbipLite => None,
        GeoipProvider::Maxmind => {
            let eid = g
                .maxmind_editions
                .get(id.word())
                .unwrap_or_else(|| id.default_maxmind_id());
            Some(format!("maxmind:{eid}"))
        }
        GeoipProvider::Url => custom_url_for(id, g).map(|u| format!("url:{u}")),
        GeoipProvider::File => g.path.get(id.word()).map(|p| format!("file:{p}")),
    }
}

/// REQ: OBS-902 (T26.11) - parses `MaxMind`'s `.sha256` body (`<64 hex>  <filename>\n`).
pub(super) fn parse_sha256_file(bytes: &[u8]) -> Result<String, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "bad_sha256".to_owned())?;
    let token = text
        .split_whitespace()
        .next()
        .ok_or_else(|| "bad_sha256".to_owned())?;
    if token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(token.to_ascii_lowercase())
    } else {
        Err("bad_sha256".to_owned())
    }
}

fn prev_until_path(dir: &Path, id: EditionId) -> PathBuf {
    dir.join(format!("{}.prev.until", id.file()))
}

/// REQ: OBS-902 (T26.11) - records the 7-day destruction deadline for a `MaxMind` `.prev` copy.
fn write_prev_until(dir: &Path, id: EditionId, now: u64) {
    let prev = dir.join(format!("{}.prev", id.file()));
    let mark = prev_until_path(dir, id);
    if prev.exists() {
        let _ = fs::write(mark, now.saturating_add(MAXMIND_PREV_TTL).to_string());
    } else {
        let _ = fs::remove_file(mark);
    }
}

/// REQ: OBS-902 (T26.11) - deletes any `MaxMind` `.prev` file whose 7-day TTL has elapsed,
/// regardless of `keep_previous`.
pub(super) fn expire_maxmind_prevs(dir: &Path, now: u64) {
    for id in [EditionId::Country, EditionId::City, EditionId::NetworkOwner] {
        let mark = prev_until_path(dir, id);
        let Ok(raw) = fs::read_to_string(&mark) else {
            continue;
        };
        let Ok(until) = raw.trim().parse::<u64>() else {
            continue;
        };
        if now >= until {
            let _ = fs::remove_file(dir.join(format!("{}.prev", id.file())));
            let _ = fs::remove_file(&mark);
            info!(
                edition = id.word(),
                "geoip: removed expired MaxMind .prev copy (7-day retention)"
            );
        }
    }
}

impl GeoIp {
    pub(super) fn edition(&self, id: EditionId) -> Option<&Edition> {
        self.editions.iter().find(|e| e.id == id)
    }

    fn edition_base(&self) -> &str {
        self.opts.edition_base.as_deref().unwrap_or(DBIP_BASE)
    }

    fn maxmind_base(&self) -> &str {
        self.opts.maxmind_base.as_deref().unwrap_or(MAXMIND_BASE)
    }

    /// REQ: OBS-902, OPS-014 (T26.11) - resolves `MaxMind` HTTP Basic credentials from the secret
    /// store. Never logs or echoes the key value.
    pub(super) fn resolve_maxmind_auth(
        &self,
        g: &MapGeoipConfig,
    ) -> Result<(String, crate::secrets::SecretValue), String> {
        let account = g
            .account_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing_credentials".to_owned())?;
        let key_ref = g
            .license_key_ref
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing_credentials".to_owned())?;
        let Some(store) = self.secrets.get() else {
            return Err("secrets_locked".to_owned());
        };
        match store.get(key_ref) {
            Ok(val) => Ok((account.to_owned(), val)),
            Err(crate::secrets::Unavailable::Locked(_)) => Err("secrets_locked".to_owned()),
            Err(crate::secrets::Unavailable::NotSet) => {
                if store.status().state == crate::secrets::store::StoreState::Locked {
                    Err("secrets_locked".to_owned())
                } else {
                    Err("secret_missing".to_owned())
                }
            }
            Err(_) => Err("secret_unreadable".to_owned()),
        }
    }

    /// The editions' part of a look at the settings.
    pub(super) async fn tick_editions(self: &Arc<Self>, g: &MapGeoipConfig, dir: &Path, now: u64) {
        for ed in &self.editions {
            // Skip Country MMDB tick when CSV country mode is active (unless country.mmdb exists).
            if ed.id == EditionId::Country && !self.uses_country_mmdb(g) {
                ed.st().manual = false;
                continue;
            }
            self.tick_edition(ed, g, dir, now).await;
        }
    }

    async fn tick_edition(
        self: &Arc<Self>,
        ed: &Edition,
        g: &MapGeoipConfig,
        dir: &Path,
        now: u64,
    ) {
        if !ed.id.on(g) {
            let mut st = ed.st();
            if st.was_on {
                *st = EdState::default();
                drop(st);
                // The file stays; the handle goes, so nothing can read it while it is off.
                ed.store(None);
            }
            return;
        }
        let first = {
            let mut st = ed.st();
            let first = !st.was_on;
            st.was_on = true;
            if first {
                st.suppressed = false;
            }
            first || !st.probed
        };
        if first {
            self.probe_edition(ed, g, dir).await;
        }
        let cur_key = source_key(ed.id, g);
        let want = {
            let st = ed.st();
            if st.downloading {
                return;
            }
            if g.provider == GeoipProvider::File {
                // Placed files never poll on a schedule or react to in-place edits; only an
                // initial install (when empty), a changed `path`, or an admin's Update runs.
                if g.path.get(ed.id.word()).is_none() {
                    st.manual
                } else {
                    st.manual
                        || (!st.suppressed
                            && (ed.current().is_none()
                                || st.installed_source.as_deref() != cur_key.as_deref())
                            && st.next_check.is_none_or(|t| now >= t))
                }
            } else {
                let source_changed = cur_key.is_some()
                    && st.installed_source.is_some()
                    && st.installed_source != cur_key;
                st.manual
                    || (!st.suppressed
                        && (source_changed
                            || match ed.current() {
                                None => st.next_check.is_none_or(|t| now >= t),
                                Some(d) => {
                                    month_of(d.meta.build_epoch) < month_of(now)
                                        && st.next_check.is_none_or(|t| now >= t)
                                }
                            }))
            }
        };
        if want && !self.busy.swap(true, Ordering::AcqRel) {
            self.attempt_edition(ed, g, dir, now).await;
            self.busy.store(false, Ordering::Release);
        }
    }

    /// Opens what is on disk, once per time the switch goes on: the file, else its `.prev`.
    async fn probe_edition(&self, ed: &Edition, g: &MapGeoipConfig, dir: &Path) {
        let (file, max) = (dir.join(ed.id.file()), g.max_size.bytes());
        let opened = tokio::task::spawn_blocking(move || {
            Mmdb::open_file(&file, max).or_else(|first| {
                let mut prev = file.into_os_string();
                prev.push(".prev");
                Mmdb::open_file(Path::new(&prev), max).map_err(|_| first)
            })
        })
        .await;
        ed.st().probed = true;
        match opened {
            Ok(Ok(db)) => ed.store(Some(Arc::new(db))),
            Ok(Err(mmdb::Error::Io)) | Err(_) => {}
            Ok(Err(e)) => warn!(
                edition = ed.id.word(),
                code = e.code(),
                "geoip: the database on disk is damaged and is ignored; it is fetched again"
            ),
        }
    }

    async fn attempt_edition(
        self: &Arc<Self>,
        ed: &Edition,
        g: &MapGeoipConfig,
        dir: &Path,
        now: u64,
    ) {
        let cur_key = source_key(ed.id, g);
        let (generation, manual) = {
            let mut st = ed.st();
            st.downloading = true;
            let changed = cur_key.is_some()
                && st.installed_source.is_some()
                && st.installed_source != cur_key;
            let manual = st.manual || changed;
            st.manual = false;
            st.installed_source = cur_key;
            (st.generation, manual)
        };
        ed.progress.reset();
        let (id, gc, dc) = (ed.id, g.clone(), dir.to_owned());
        let result = self
            .apart(move |this| async move { this.fetch_edition(id, &gc, &dc, now, manual).await })
            .await;
        let mut st = ed.st();
        st.downloading = false;
        if st.generation != generation {
            // Deleted while this attempt ran: the admin's delete wins. Remove what it wrote.
            drop(st);
            drop(result);
            ed.store(None);
            remove_files(dir, ed.id);
            return;
        }
        match result {
            Ok((db, announced)) => {
                info!(
                    edition = ed.id.word(),
                    nodes = db.meta.node_count,
                    "geoip: the database is up to date"
                );
                st.last_error = None;
                st.last_error_detail = None;
                st.last_download = announced;
                if let Some(a) = announced {
                    disk::write_last_for(dir, ed.id.word(), a);
                }
                st.failures = 0;
                st.next_check = if g.provider == GeoipProvider::File {
                    None
                } else {
                    Some(now + CHECK_EVERY + self.jitter)
                };
                drop(st);
                ed.store(Some(Arc::new(db)));
            }
            Err(failure) => {
                let (code, detail) = split_code(&failure);
                warn!(
                    edition = ed.id.word(),
                    code,
                    detail,
                    hint = hint(code, &self.opts.limits, g.max_size.bytes()),
                    "geoip: the install was not accepted; the old database is kept"
                );
                st.failures = st.failures.saturating_add(1);
                let back = BACKOFF_FIRST
                    .saturating_mul(1u64 << st.failures.saturating_sub(1).min(5))
                    .min(CHECK_EVERY);
                st.next_check = Some(now + back);
                st.last_error_detail = detail.map(str::to_owned);
                st.last_error = Some(code.to_owned());
            }
        }
    }

    /// What the install is judged against before a byte is written.
    fn edition_gate(&self, ed: &Edition, g: &MapGeoipConfig, dir: &Path, manual: bool) -> Gate {
        let current = ed.current().map(|d| d.size());
        let previous = if disk::keeps_previous(g.keep_previous, current) {
            current.unwrap_or(0)
        } else {
            0
        };
        Gate {
            kind: Kind::Mmdb,
            max_size: g.max_size.bytes(),
            min_free: g.min_free.map(wrendns_config::ByteSize::bytes),
            dir: dir.to_owned(),
            data_dir: self.data_dir(),
            previous,
            free: self.opts.free.clone(),
            last_download: if manual || current.is_none() {
                None
            } else {
                ed.st()
                    .last_download
                    .or_else(|| disk::read_last_for(dir, ed.id.word()))
            },
        }
    }

    /// Installs an edition according to `g.provider`. Runs on the `geoip-build` thread (`apart`).
    #[allow(clippy::too_many_lines)] // four provider branches in one install flow
    async fn fetch_edition(
        &self,
        id: EditionId,
        g: &MapGeoipConfig,
        dir: &Path,
        now: u64,
        manual: bool,
    ) -> Result<(Mmdb, Option<u64>), String> {
        let ed = self.edition(id).ok_or_else(|| "build_failed".to_owned())?;
        let gate = self.edition_gate(ed, g, dir, manual);
        let generation = ed.st().generation;
        match g.provider {
            GeoipProvider::File => {
                let p = g
                    .path
                    .get(id.word())
                    .ok_or_else(|| "path_missing".to_owned())?;
                let src = Path::new(p);
                let meta = fs::metadata(src).map_err(|_| "path_missing".to_owned())?;
                if !meta.is_file() {
                    return Err("path_unreadable".to_owned());
                }
                crate::secrets::credential::readable(p)
                    .map_err(|_| "path_unreadable".to_owned())?;
                let len = meta.len();
                gate.judge(Some(len), 0)?;
                let keep = disk::keeps_previous(g.keep_previous, ed.current().map(|d| d.size()));
                let db = install_mmdb_from_path(
                    src,
                    &Install {
                        dir,
                        id,
                        max_size: g.max_size.bytes(),
                        rate: g.write_rate.bytes(),
                        isize: None,
                        keep,
                        stop: Some(&|| ed.st().generation != generation),
                    },
                )?;
                Ok((db, Some(len)))
            }
            GeoipProvider::Maxmind => {
                // Resolve key BEFORE making any HTTP request so a locked store never dials out.
                let (account, key) = self.resolve_maxmind_auth(g)?;
                let client = Client::new(crate::node_resolver::shared(), &self.opts.extra_roots)
                    .map_err(|_| "client_failed".to_owned())?;
                let (_, archive_url, sha_url) = maxmind_urls(id, g, self.maxmind_base());
                if !archive_url.starts_with("https://") || !sha_url.starts_with("https://") {
                    return Err("not_https".to_owned());
                }
                let auth = BasicAuth {
                    user: account.as_str(),
                    pass: key.expose(),
                };
                let sha_resp = client
                    .get_auth(&sha_url, &Conditional::default(), MAX_SHA_BODY, Some(auth))
                    .await
                    .map_err(|e| {
                        if let Some(b) = crate::node_resolver::named_block(&sha_url, &e.message) {
                            return b.marker();
                        }
                        super::error_code(&e.message)
                    })?;
                let expected_sha = match sha_resp {
                    wrendns_filter::fetch::Response::Body { data, .. } => parse_sha256_file(&data)?,
                    wrendns_filter::fetch::Response::NotModified => {
                        return Err("bad_sha256".to_owned());
                    }
                };
                let target = Target {
                    part: id.word(),
                    progress: &ed.progress,
                };
                let done = self
                    .download_with_auth(&target, &client, &archive_url, g, dir, &gate, Some(auth))
                    .await?;
                if done.sha256 != expected_sha {
                    disk::remove_part(dir, id.word());
                    return Err(ttgeo::Reject::DigestMismatch.code().to_owned());
                }
                let keep = disk::keeps_previous(g.keep_previous, ed.current().map(|d| d.size()));
                let part = disk::part_path(dir, id.word());
                let out = install_mmdb_from_path(
                    &part,
                    &Install {
                        dir,
                        id,
                        max_size: g.max_size.bytes(),
                        rate: g.write_rate.bytes(),
                        isize: None,
                        keep,
                        stop: Some(&|| ed.st().generation != generation),
                    },
                );
                disk::remove_part(dir, id.word());
                let db = out?;
                write_prev_until(dir, id, now);
                Ok((db, done.total))
            }
            GeoipProvider::Url => {
                let url = custom_url_for(id, g).ok_or_else(|| "url_missing".to_owned())?;
                if !url.starts_with("https://") {
                    return Err("not_https".to_owned());
                }
                let client = Client::new(crate::node_resolver::shared(), &self.opts.extra_roots)
                    .map_err(|_| "client_failed".to_owned())?;
                let target = Target {
                    part: id.word(),
                    progress: &ed.progress,
                };
                let done = self.download(&target, &client, url, g, dir, &gate).await?;
                if let Some(pin) = g.sha256.as_ref().filter(|_| id == EditionId::Country)
                    && done.sha256 != pin.as_str().to_ascii_lowercase()
                {
                    disk::remove_part(dir, id.word());
                    return Err(ttgeo::Reject::DigestMismatch.code().to_owned());
                }
                let keep = disk::keeps_previous(g.keep_previous, ed.current().map(|d| d.size()));
                let part = disk::part_path(dir, id.word());
                let out = install_mmdb_from_path(
                    &part,
                    &Install {
                        dir,
                        id,
                        max_size: g.max_size.bytes(),
                        rate: g.write_rate.bytes(),
                        isize: None,
                        keep,
                        stop: Some(&|| ed.st().generation != generation),
                    },
                );
                disk::remove_part(dir, id.word());
                out.map(|db| (db, done.total))
            }
            GeoipProvider::DbipLite => {
                let client = Client::new(crate::node_resolver::shared(), &self.opts.extra_roots)
                    .map_err(|_| "client_failed".to_owned())?;
                let target = Target {
                    part: id.word(),
                    progress: &ed.progress,
                };
                let mut last = "download_failed".to_owned();
                let mut got: Option<disk::Done> = None;
                for (url, _) in &candidate_urls(id, self.edition_base(), now) {
                    if !url.starts_with("https://") {
                        return Err("not_https".to_owned());
                    }
                    match self.download(&target, &client, url, g, dir, &gate).await {
                        Ok(done) => {
                            got = Some(done);
                            break;
                        }
                        Err(code) => {
                            // The new month's file may not be published yet: try the month before.
                            if code == "not_found" {
                                last = code;
                                continue;
                            }
                            return Err(code);
                        }
                    }
                }
                let Some(done) = got else {
                    return Err(last);
                };
                let announced = done.total;
                let keep = disk::keeps_previous(g.keep_previous, ed.current().map(|d| d.size()));
                let out = install_mmdb(&Install {
                    dir,
                    id,
                    max_size: g.max_size.bytes(),
                    rate: g.write_rate.bytes(),
                    isize: done.isize,
                    keep,
                    stop: Some(&|| ed.st().generation != generation),
                });
                // Whatever the verdict, the `.part` is spent: kept only while a download is unfinished.
                disk::remove_part(dir, id.word());
                out.map(|db| (db, announced))
            }
        }
    }

    /// "Update now" for an edition (test helper defaulting to MMDB slot for `City`/`NetworkOwner`).
    #[cfg(test)]
    pub(crate) fn update_for(&self, id: EditionId) -> bool {
        let Some(ed) = self.edition(id) else {
            return self.request_update();
        };
        let mut st = ed.st();
        if st.downloading {
            return false;
        }
        st.manual = true;
        st.suppressed = false;
        drop(st);
        self.wake.notify_one();
        true
    }

    /// REQ: OBS-902 (T26.11) - "Update now" respecting whether `country` uses CSV or MMDB.
    pub(crate) fn update_for_config(&self, id: EditionId, g: &MapGeoipConfig) -> bool {
        if id == EditionId::Country && !self.uses_country_mmdb(g) {
            return self.request_update();
        }
        let Some(ed) = self.edition(id) else {
            return self.request_update();
        };
        let mut st = ed.st();
        if st.downloading {
            return false;
        }
        st.manual = true;
        st.suppressed = false;
        drop(st);
        self.wake.notify_one();
        true
    }

    /// "Delete database" for an edition: removes its files and stops fetching until an admin asks.
    pub(crate) fn delete_for(&self, id: EditionId) -> std::io::Result<()> {
        if id == EditionId::Country {
            let r1 = self.delete_country_csv();
            self.delete_mmdb_edition(EditionId::Country);
            return r1;
        }
        self.delete_mmdb_edition(id);
        Ok(())
    }

    pub(super) fn delete_mmdb_edition(&self, id: EditionId) {
        let Some(ed) = self.edition(id) else {
            return;
        };
        let mut st = ed.st();
        st.suppressed = true;
        st.generation = st.generation.wrapping_add(1);
        st.manual = false;
        st.last_error = None;
        st.last_error_detail = None;
        st.last_download = None;
        st.next_check = None;
        drop(st);
        ed.store(None);
        if let Some(d) = self.dir() {
            remove_files(&d, id);
        }
    }

    /// "Check" for an edition: the size the source announces and what the install would need.
    pub(crate) fn check_for(&self, id: EditionId, g: &MapGeoipConfig, now: u64) -> super::Check {
        if id == EditionId::Country && !self.uses_country_mmdb(g) {
            return self.check(g, now);
        }
        let Some(ed) = self.edition(id) else {
            return self.check(g, now);
        };
        let data_dir = self.data_dir();
        let dir = self.dir().unwrap_or_else(|| super::dir_of(&data_dir, g));
        let gate = self.edition_gate(ed, g, &dir, true);
        let fail = |code: &str, url: Option<String>| super::Check {
            url,
            size: None,
            inflated_estimate: None,
            need: None,
            free: disk::free_of(&dir, &gate.free),
            max_size: gate.max_size,
            ok: false,
            code: Some(code.to_owned()),
            detail: None,
            dir: dir.to_string_lossy().into_owned(),
            dir_writable: super::dir_writable(&dir),
        };
        match g.provider {
            GeoipProvider::DbipLite => {
                let urls = candidate_urls(id, self.edition_base(), now);
                self.check_with(&dir, &gate, urls, false)
            }
            GeoipProvider::Url => {
                let Some(u) = custom_url_for(id, g) else {
                    return fail("url_missing", None);
                };
                self.check_with(&dir, &gate, vec![(u.to_owned(), month_of(now))], true)
            }
            GeoipProvider::Maxmind => {
                // Fail immediately if locked — zero HTTP requests.
                let auth = match self.resolve_maxmind_auth(g) {
                    Ok(a) => a,
                    Err(code) => return fail(&code, None),
                };
                let (_, archive_url, _) = maxmind_urls(id, g, self.maxmind_base());
                self.check_with_auth(
                    &dir,
                    &gate,
                    vec![(archive_url, month_of(now))],
                    true,
                    Some(auth),
                )
            }
            GeoipProvider::File => {
                let Some(p) = g.path.get(id.word()) else {
                    return fail("path_missing", None);
                };
                let Ok(meta) = fs::metadata(p) else {
                    return fail("path_missing", Some(p.to_owned()));
                };
                if !meta.is_file() || crate::secrets::credential::readable(p).is_err() {
                    return fail("path_unreadable", Some(p.to_owned()));
                }
                let len = meta.len();
                let writable = super::dir_writable(&dir);
                let mut c = fail("", Some(p.to_owned()));
                c.code = None;
                c.size = Some(len);
                c.dir_writable = writable;
                match gate.judge(Some(len), 0) {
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
                            len,
                            gate.previous,
                            gate.min_free,
                            None,
                        ));
                        c.inflated_estimate = c.need.map(|n| n.inflated);
                    }
                }
                c
            }
        }
    }

    /// REQ: OBS-902, NFR-001 (T26.11) - opens a streamed upload session directly to disk under
    /// `max_size` and free-space checks.
    pub(crate) fn begin_upload(
        self: &Arc<Self>,
        id: EditionId,
        g: &MapGeoipConfig,
        data_dir: &Path,
        announced: Option<u64>,
        now: u64,
    ) -> Result<Box<dyn GeoipUpload>, Problem> {
        let dir = self.set_dir(data_dir, g);
        let ed = self
            .edition(id)
            .ok_or_else(|| Problem::internal("unknown GeoIP edition"))?;
        if !super::dir_writable(&dir) {
            return Err(Problem::new(
                Code::Conflict,
                "dir_unwritable: this node cannot write in the GeoIP directory",
            ));
        }
        let max_size = g.max_size.bytes();
        if let Some(n) = announced
            && n > max_size
        {
            return Err(Problem::new(
                Code::BodyTooLarge,
                format!(
                    "too_large: the upload is {} and the limit is {} (max_size)",
                    disk::human(n),
                    disk::human(max_size)
                ),
            ));
        }
        let gate = self.edition_gate(ed, g, &dir, true);
        if let Err(why) = gate.judge(announced, 0) {
            let (code, detail) = split_code(&why);
            let msg = detail.map_or_else(|| code.to_owned(), |d| format!("{code}: {d}"));
            let pcode = if code == "too_large" {
                Code::BodyTooLarge
            } else {
                Code::Conflict
            };
            return Err(Problem::new(pcode, msg));
        }
        if self.busy.swap(true, Ordering::AcqRel) {
            return Err(Problem::new(
                Code::Conflict,
                "a GeoIP install is already running on this node",
            ));
        }
        let part_path = dir.join(format!("{}.upload.part", id.word()));
        let file = match OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&part_path)
        {
            Ok(f) => f,
            Err(e) => {
                self.busy.store(false, Ordering::Release);
                return Err(Problem::internal(format!(
                    "write_failed: cannot create upload file: {e}"
                )));
            }
        };
        Ok(Box::new(UploadSession {
            geoip: Arc::clone(self),
            id,
            g: g.clone(),
            dir,
            part_path,
            file: Some(file),
            buf: Vec::with_capacity(PIECE),
            written: 0,
            since_sync: 0,
            dropped: 0,
            max_size,
            min_free: gate.min_free.unwrap_or(64 * disk::MIB),
            free_override: self.opts.free.clone(),
            throttle: Throttle::new(g.write_rate.bytes()),
            now,
        }))
    }

    /// The status of each edition, in the API's words (the country file first).
    pub(super) fn edition_models(&self, g: &MapGeoipConfig, now: u64) -> Vec<GeoipEditionStatus> {
        let at = |t: u64| wrendns_api::time::format_us(t.saturating_mul(1_000_000));
        let attr = attribution_for(g);
        let mut out = Vec::with_capacity(3);
        let country_mmdb = self.uses_country_mmdb(g);
        if !country_mmdb {
            let s = self.status(g, now);
            let block = s
                .last_error
                .as_deref()
                .and_then(crate::node_resolver::Block::parse);
            out.push(GeoipEditionStatus {
                edition: EditionId::Country.word().to_owned(),
                enabled: EditionId::Country.on(g),
                state: s.state.word().to_owned(),
                source_month: s
                    .source_month
                    .map(|m| format!("{:04}-{:02}", m / 100, m % 100)),
                updated_at: s.updated_at.map(at),
                size_bytes: s.size_bytes,
                database_type: None,
                description: None,
                node_count: None,
                record_size: None,
                next_check_at: s.next_check_at.map(at),
                last_error: if block.is_some() {
                    Some(crate::node_resolver::BLOCKED_CODE.to_owned())
                } else {
                    s.last_error
                },
                last_error_detail: s.last_error_detail,
                blocked_host: block.as_ref().map(|b| b.host.clone()),
                blocked_list: block.map(|b| b.list),
                downloaded_bytes: s.downloaded_bytes,
                download_total_bytes: s.download_total_bytes,
                old: s.old,
                attribution: attr.clone(),
            });
        }
        for ed in &self.editions {
            if ed.id == EditionId::Country && !country_mmdb {
                continue;
            }
            let on = ed.id.on(g);
            let db = ed.current();
            let st = ed.st();
            let state = if !on {
                State::Off
            } else if st.downloading || st.manual {
                State::Downloading
            } else if db.is_some() {
                State::Ready
            } else if st.last_error.is_some() {
                State::Failed
            } else {
                State::Missing
            };
            let block = st
                .last_error
                .as_deref()
                .and_then(crate::node_resolver::Block::parse);
            let built = db.as_ref().map(|d| d.meta.build_epoch);
            out.push(GeoipEditionStatus {
                edition: ed.id.word().to_owned(),
                enabled: on,
                state: state.word().to_owned(),
                source_month: built.map(|b| {
                    let m = month_of(b);
                    format!("{:04}-{:02}", m / 100, m % 100)
                }),
                updated_at: built.map(at),
                size_bytes: db.as_ref().map_or(0, |d| d.size()),
                database_type: db.as_ref().map(|d| d.meta.database_type.clone()),
                description: db
                    .as_ref()
                    .map(|d| d.meta.description.clone())
                    .filter(|d| !d.is_empty()),
                node_count: db.as_ref().map(|d| u64::from(d.meta.node_count)),
                record_size: db.as_ref().map(|d| d.meta.record_size),
                next_check_at: if on && !st.suppressed && g.provider != GeoipProvider::File {
                    st.next_check.map(at)
                } else {
                    None
                },
                last_error: if block.is_some() {
                    Some(crate::node_resolver::BLOCKED_CODE.to_owned())
                } else {
                    st.last_error.clone()
                },
                last_error_detail: st.last_error_detail.clone(),
                blocked_host: block.as_ref().map(|b| b.host.clone()),
                blocked_list: block.map(|b| b.list),
                downloaded_bytes: ed.progress.downloaded.load(Ordering::Relaxed),
                download_total_bytes: ed.progress.total.load(Ordering::Relaxed),
                old: built.is_some_and(|b| now.saturating_sub(b) > OLD_AFTER),
                attribution: attr.clone(),
            });
        }
        out
    }

    /// A database the test made, in place of a download: opened from its bytes and served as the
    /// edition's file, whatever the switch says (`place` still asks the switch).
    #[cfg(test)]
    pub(crate) fn load_for_test(&self, id: EditionId, bytes: Vec<u8>) {
        let db = Mmdb::open(Box::new(bytes), u64::MAX).unwrap();
        self.edition(id).unwrap().store(Some(Arc::new(db)));
    }

    /// The city database as the tests read it.
    #[cfg(test)]
    pub(crate) fn city_db(&self) -> Option<Arc<Mmdb>> {
        self.edition(EditionId::City)?.current()
    }

    /// The network owner database as the tests read it.
    #[cfg(test)]
    pub(crate) fn owner_db(&self) -> Option<Arc<Mmdb>> {
        self.edition(EditionId::NetworkOwner)?.current()
    }
}

/// Streamed upload session for `PUT /api/v1/map/geoip/file?edition=`.
struct UploadSession {
    geoip: Arc<GeoIp>,
    id: EditionId,
    g: MapGeoipConfig,
    dir: PathBuf,
    part_path: PathBuf,
    file: Option<File>,
    buf: Vec<u8>,
    written: u64,
    since_sync: u64,
    dropped: u64,
    max_size: u64,
    min_free: u64,
    free_override: disk::FreeOverride,
    throttle: Throttle,
    now: u64,
}

impl UploadSession {
    fn flush_buf(&mut self) -> Result<(), Problem> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let Some(f) = self.file.as_mut() else {
            return Err(Problem::internal("upload file closed"));
        };
        f.write_all(&self.buf)
            .map_err(|e| Problem::internal(format!("write_failed: {e}")))?;
        let n = self.buf.len() as u64;
        self.since_sync += n;
        self.throttle.pace(n);
        self.buf.clear();
        Ok(())
    }
}

impl Drop for UploadSession {
    fn drop(&mut self) {
        self.file.take();
        let _ = fs::remove_file(&self.part_path);
        self.geoip.busy.store(false, Ordering::Release);
        wrendns_net::allocator_collect();
    }
}

impl GeoipUpload for UploadSession {
    fn chunk(&mut self, mut data: &[u8]) -> Result<(), Problem> {
        while !data.is_empty() {
            let next_len = self.written.saturating_add(data.len() as u64);
            if next_len > self.max_size {
                return Err(Problem::new(
                    Code::BodyTooLarge,
                    format!(
                        "too_large: upload exceeds the {} limit (max_size)",
                        disk::human(self.max_size)
                    ),
                ));
            }
            let room = PIECE - self.buf.len();
            let take = room.min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            self.written += take as u64;
            if self.buf.len() >= PIECE {
                self.flush_buf()?;
                if self.since_sync >= SYNC_EVERY {
                    if let Some(f) = self.file.as_ref() {
                        f.sync_data()
                            .map_err(|e| Problem::internal(format!("write_failed: {e}")))?;
                        disk::drop_cache(f, self.dropped, self.written - self.dropped);
                        self.dropped = self.written;
                        self.since_sync = 0;
                    }
                    if let Some(free) = disk::free_of(&self.dir, &self.free_override)
                        && free < self.min_free
                    {
                        return Err(Problem::new(
                            Code::Conflict,
                            format!(
                                "no_space: only {} left free in {} while uploading",
                                disk::human(free),
                                self.dir.display()
                            ),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn finish(mut self: Box<Self>) -> Result<GeoipStatus, Problem> {
        self.flush_buf()?;
        if let Some(f) = self.file.take() {
            f.sync_all()
                .map_err(|e| Problem::internal(format!("write_failed: {e}")))?;
            disk::drop_cache(&f, self.dropped, self.written - self.dropped);
        }
        let ed = self
            .geoip
            .edition(self.id)
            .ok_or_else(|| Problem::internal("unknown GeoIP edition"))?;
        let keep = disk::keeps_previous(self.g.keep_previous, ed.current().map(|d| d.size()));
        let generation = ed.st().generation;
        let db = install_mmdb_from_path(
            &self.part_path,
            &Install {
                dir: &self.dir,
                id: self.id,
                max_size: self.max_size,
                rate: self.g.write_rate.bytes(),
                isize: None,
                keep,
                stop: Some(&|| ed.st().generation != generation),
            },
        )
        .map_err(|code| {
            if code == "too_large" || code == "mmdb_too_large" {
                Problem::new(Code::BodyTooLarge, code)
            } else if code == "write_failed" {
                Problem::internal(code)
            } else {
                Problem::invalid(code)
            }
        })?;
        if self.g.provider == GeoipProvider::Maxmind {
            write_prev_until(&self.dir, self.id, self.now);
        }
        if self.id == EditionId::Country {
            self.geoip.store(None);
            let _ = ttgeo::remove_all(&self.dir);
        }
        let on = self.id.on(&self.g);
        {
            let mut st = ed.st();
            st.was_on = on;
            st.probed = on;
            st.suppressed =
                self.id == EditionId::Country && self.g.provider == GeoipProvider::DbipLite;
            st.last_error = None;
            st.last_error_detail = None;
            st.failures = 0;
            st.installed_source = source_key(self.id, &self.g);
            st.next_check = if self.g.provider == GeoipProvider::File || st.suppressed {
                None
            } else {
                Some(self.now + CHECK_EVERY + self.geoip.jitter)
            };
        }
        if on {
            ed.store(Some(Arc::new(db)));
        }
        Ok(self.geoip.model(&self.g, self.now))
    }
}

/// The edition's files, as a delete or a delete that raced with a download removes them.
fn remove_files(dir: &Path, id: EditionId) {
    let file = id.file();
    disk::remove_part(dir, id.word());
    disk::remove_last_for(dir, id.word());
    for name in [
        file.clone(),
        format!("{file}.prev"),
        format!("{file}.prev.until"),
        format!("{file}.tmp"),
        format!("{}.upload.part", id.word()),
    ] {
        let _ = fs::remove_file(dir.join(name));
    }
}

/// What an install is given.
pub(super) struct Install<'a> {
    pub(super) dir: &'a Path,
    pub(super) id: EditionId,
    pub(super) max_size: u64,
    pub(super) rate: u64,
    /// The gzip trailer's inflated length (modulo 4 GiB), when believable.
    pub(super) isize: Option<u64>,
    pub(super) keep: bool,
    /// Asked between the pieces of the tree pass: true ends the install (the edition was deleted).
    pub(super) stop: Option<&'a dyn Fn() -> bool>,
}

/// Peeks up to the first 512 inflated bytes of a gzip stream to detect tar archives without
/// inflating the whole file.
fn peek_gzip_512(src: &Path) -> Result<Vec<u8>, ttgeo::Reject> {
    let f = File::open(src).map_err(|_| ttgeo::Reject::Corrupt)?;
    let mut head = Vec::with_capacity(512);
    let r = disk::inflate_gzip(
        BufReader::with_capacity(16 * 1024, f),
        1024 * 1024,
        |chunk| {
            let need = 512usize.saturating_sub(head.len());
            let take = need.min(chunk.len());
            head.extend_from_slice(&chunk[..take]);
            if head.len() >= 512 {
                // Stop early as soon as we have one full tar header block.
                return Err(ttgeo::Reject::TooLarge);
            }
            Ok(())
        },
    );
    match r {
        Ok(_) | Err(ttgeo::Reject::TooLarge) if !head.is_empty() => Ok(head),
        Ok(_) => Err(ttgeo::Reject::Corrupt),
        Err(e) => Err(e),
    }
}

/// Copies a plain `.mmdb` stream into `out` paced at `rate` with 8 MiB sync + cache drop.
fn copy_plain_to_file(src: &Path, out: &mut File, max_out: u64, rate: u64) -> Result<u64, String> {
    let f = File::open(src)
        .and_then(disk::ReadBehind::new)
        .map_err(|_| "write_failed".to_owned())?;
    let mut reader = BufReader::with_capacity(PIECE, f);
    let mut buf = vec![0u8; PIECE];
    let mut throttle = Throttle::new(rate);
    let (mut written, mut since, mut dropped) = (0u64, 0u64, 0u64);
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|_| "write_failed".to_owned())?;
        if n == 0 {
            break;
        }
        written = written.saturating_add(n as u64);
        if written > max_out {
            return Err(ttgeo::Reject::TooLarge.code().to_owned());
        }
        out.write_all(&buf[..n])
            .map_err(|_| "write_failed".to_owned())?;
        since += n as u64;
        throttle.pace(n as u64);
        if since >= SYNC_EVERY {
            out.sync_data().map_err(|_| "write_failed".to_owned())?;
            disk::drop_cache(out, dropped, written - dropped);
            dropped = written;
            since = 0;
        }
    }
    out.sync_all().map_err(|_| "write_failed".to_owned())?;
    disk::drop_cache(out, dropped, written - dropped);
    Ok(written)
}

/// REQ: OBS-902 (T26.11) - installs an MMDB from any supported local file (`.tar.gz`, `.mmdb.gz`,
/// or plain `.mmdb`), validating format, tree, and records before atomically replacing the live
/// database.
pub(super) fn install_mmdb_from_path(src: &Path, b: &Install<'_>) -> Result<Mmdb, String> {
    if let Some(n) = b.isize
        && n > b.max_size
    {
        return Err(ttgeo::Reject::TooLarge.code().to_owned());
    }
    let mut magic = [0u8; 2];
    let is_gzip = File::open(src)
        .and_then(|mut f| f.read(&mut magic))
        .is_ok_and(|n| n == 2 && magic == [0x1f, 0x8b]);
    let file = b.id.file();
    let tmp: PathBuf = b.dir.join(format!("{file}.tmp"));
    let result = (|| -> Result<Mmdb, String> {
        fs::create_dir_all(b.dir).map_err(|_| "write_failed".to_owned())?;
        let mut out = File::create(&tmp).map_err(|_| "write_failed".to_owned())?;
        if is_gzip {
            let head = peek_gzip_512(src).map_err(|r| r.code().to_owned())?;
            let inp = File::open(src)
                .and_then(disk::ReadBehind::new)
                .map_err(|_| "write_failed".to_owned())?;
            let reader = BufReader::with_capacity(PIECE, inp);
            if tar::looks_like_tar_header(&head) {
                tar::extract_mmdb_from_targz(reader, &mut out, b.max_size, b.rate)?;
            } else {
                disk::inflate_to_file(reader, &mut out, b.max_size, b.rate)
                    .map_err(|r| r.code().to_owned())?;
            }
        } else {
            copy_plain_to_file(src, &mut out, b.max_size, b.rate)?;
        }
        drop(out);
        let db = Mmdb::open_file(&tmp, b.max_size).map_err(|e| e.code().to_owned())?;
        let cache = File::open(&tmp).ok();
        let mut throttle = Throttle::new(b.rate);
        let (mut last, mut dropped) = (0u64, 0u64);
        let pass = db.verify_tree(|done| {
            throttle.pace(done.saturating_sub(last));
            last = done;
            if done.saturating_sub(dropped) >= SYNC_EVERY {
                if let Some(f) = &cache {
                    disk::drop_cache(f, dropped, done - dropped);
                }
                dropped = done;
            }
            !b.stop.is_some_and(|stop| stop())
        });
        if let Some(f) = &cache {
            disk::drop_cache(f, 0, db.size());
        }
        pass.map_err(|e| e.code().to_owned())?;
        db.verify_records_any(b.id.accepted_kinds())
            .map_err(|e| e.code().to_owned())?;
        Ok(db)
    })();
    let db = match result {
        Ok(db) => db,
        Err(code) => {
            let _ = fs::remove_file(&tmp);
            return Err(code);
        }
    };
    ttgeo::publish_named(b.dir, &file, &tmp, b.keep, None).map_err(|_| {
        let _ = fs::remove_file(&tmp);
        "write_failed".to_owned()
    })?;
    Ok(db)
}

/// The blocking part for DB-IP Lite `.mmdb.gz` downloads.
pub(super) fn install_mmdb(b: &Install<'_>) -> Result<Mmdb, String> {
    let part = disk::part_path(b.dir, b.id.word());
    let mut magic = [0u8; 2];
    let is_gzip = File::open(&part)
        .and_then(|mut f| f.read(&mut magic))
        .is_ok_and(|n| n == 2 && magic == [0x1f, 0x8b]);
    if !is_gzip {
        return Err(ttgeo::Reject::UnsupportedFormat.code().to_owned());
    }
    install_mmdb_from_path(&part, b)
}
