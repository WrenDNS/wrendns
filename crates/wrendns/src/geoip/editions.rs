// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-902, NFR-001, NFR-003, API-901 (T26.10, ADR-1122 sections 3 to 5) - the city and
//! network owner databases: DB-IP's "IP to City Lite" and "IP to ASN Lite" in the `MaxMind` DB
//! format, each with its own switch in `[map.geoip] databases`, its own file in the database
//! directory, its own status, and its own download through the same disk path as the country file
//! (size and space first, resume, streamed inflate to a `.tmp`).
//!
//! An install is: the `.part` is inflated to `<edition>.mmdb.tmp` (the `MaxMind` file is the
//! inflated stream, 64 KiB at a time), the file is opened and its metadata and layout checked, the
//! whole search tree is read once and every record checked (`Mmdb::verify_tree`), and only then
//! does the swap replace the file in use (the same hard link to `.prev` and one rename as the
//! country file). A file that fails any step never replaces the database in use.

use std::fs::{self, File};
use std::io::BufReader;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use tracing::{info, warn};
use wrendns_api::model::GeoipEditionStatus;
use wrendns_config::MapGeoipConfig;
use wrendns_filter::fetch::Client;

use super::disk::{self, Gate, Kind, Progress, split_code};
use super::mmdb::{self, Mmdb, Pages};
use super::{
    ATTRIBUTION, BACKOFF_FIRST, CHECK_EVERY, GeoIp, OLD_AFTER, State, Target, hint, month_of,
    prev_month, ttgeo,
};

/// Where DB-IP publishes its free files.
pub(crate) const DBIP_BASE: &str = "https://download.db-ip.com/free/";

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

    /// The city and network owner editions, in this order.
    pub(crate) fn both() -> [Self; 2] {
        [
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
}

/// The countries of `ips` in a city database, one answer each. At the first error that is the
/// request's time running out, the loop stops (every later address would fail the same way, and
/// each try could cost a read): the rest are `None` and the flag says the answer is partial.
pub(super) fn countries_in(
    db: &Mmdb,
    ips: &[IpAddr],
    pages: &mut Pages,
) -> (Vec<Option<[u8; 2]>>, bool) {
    let mut out = Vec::with_capacity(ips.len());
    for ip in ips {
        match db.lookup(*ip, pages) {
            Err(mmdb::Error::Budget) => {
                out.resize(ips.len(), None);
                return (out, true);
            }
            r => out.push(r.ok().flatten().and_then(|l| l.country)),
        }
    }
    (out, false)
}

/// The urls of an edition's file: this month's, then last month's.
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

impl GeoIp {
    fn edition(&self, id: EditionId) -> Option<&Edition> {
        self.editions.iter().find(|e| e.id == id)
    }

    fn edition_base(&self) -> &str {
        self.opts.edition_base.as_deref().unwrap_or(DBIP_BASE)
    }

    /// The cities' countries for the world view when the country file is switched off.
    pub(super) fn locate_in_city(&self, ips: &[IpAddr]) -> Option<Vec<Option<[u8; 2]>>> {
        let db = self.edition(EditionId::City)?.current()?;
        let mut pages = Pages::with_budget(mmdb::BUDGET);
        let (out, cut) = countries_in(&db, ips, &mut pages);
        if cut {
            warn!(
                answered = out.iter().filter(|c| c.is_some()).count(),
                asked = ips.len(),
                "geoip: the city lookup ran out of time; the addresses after it have no country"
            );
        }
        Some(out)
    }

    /// The editions' part of a look at the settings.
    pub(super) async fn tick_editions(self: &Arc<Self>, g: &MapGeoipConfig, dir: &Path, now: u64) {
        for ed in &self.editions {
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
        let want = {
            let st = ed.st();
            if st.downloading {
                return;
            }
            st.manual
                || (!st.suppressed
                    && match ed.current() {
                        None => st.next_check.is_none_or(|t| now >= t),
                        Some(d) => {
                            month_of(d.meta.build_epoch) < month_of(now)
                                && st.next_check.is_none_or(|t| now >= t)
                        }
                    })
        };
        if want && !self.busy.swap(true, std::sync::atomic::Ordering::AcqRel) {
            self.attempt_edition(ed, g, dir, now).await;
            self.busy.store(false, std::sync::atomic::Ordering::Release);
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
        let (generation, manual) = {
            let mut st = ed.st();
            st.downloading = true;
            let manual = st.manual;
            st.manual = false;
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
                st.next_check = Some(now + CHECK_EVERY + self.jitter);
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
                    "geoip: the download was not accepted; the old database is kept"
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

    /// Downloads to the `.part`, installs, and opens; the error is a code for the status. Runs on
    /// the `geoip-build` thread (`apart`).
    async fn fetch_edition(
        &self,
        id: EditionId,
        g: &MapGeoipConfig,
        dir: &Path,
        now: u64,
        manual: bool,
    ) -> Result<(Mmdb, Option<u64>), String> {
        let ed = self.edition(id).ok_or_else(|| "build_failed".to_owned())?;
        let client = Client::new(crate::node_resolver::shared(), &self.opts.extra_roots)
            .map_err(|_| "client_failed".to_owned())?;
        let gate = self.edition_gate(ed, g, dir, manual);
        let generation = ed.st().generation;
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

    /// "Update now" for an edition. False when a fetch is running.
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

    /// "Delete database" for an edition: removes its files and stops fetching until an admin asks.
    pub(crate) fn delete_for(&self, id: EditionId) -> std::io::Result<()> {
        let Some(ed) = self.edition(id) else {
            return self.delete();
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
        match self.dir() {
            Some(d) => {
                remove_files(&d, id);
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// "Check" for an edition: the size the source announces and what the install would need.
    pub(crate) fn check_for(&self, id: EditionId, g: &MapGeoipConfig, now: u64) -> super::Check {
        let Some(ed) = self.edition(id) else {
            return self.check(g, now);
        };
        let data_dir = self.data_dir();
        let dir = self.dir().unwrap_or_else(|| super::dir_of(&data_dir, g));
        let gate = self.edition_gate(ed, g, &dir, true);
        let urls = candidate_urls(id, self.edition_base(), now);
        self.check_with(&dir, &gate, urls, false)
    }

    /// The status of each edition, in the API's words (the country file first).
    pub(super) fn edition_models(&self, g: &MapGeoipConfig, now: u64) -> Vec<GeoipEditionStatus> {
        let at = |t: u64| wrendns_api::time::format_us(t.saturating_mul(1_000_000));
        let s = self.status(g, now);
        let block = s
            .last_error
            .as_deref()
            .and_then(crate::node_resolver::Block::parse);
        let mut out = vec![GeoipEditionStatus {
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
            attribution: ATTRIBUTION.to_owned(),
        }];
        for ed in &self.editions {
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
                next_check_at: if on && !st.suppressed {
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
                downloaded_bytes: ed
                    .progress
                    .downloaded
                    .load(std::sync::atomic::Ordering::Relaxed),
                download_total_bytes: ed.progress.total.load(std::sync::atomic::Ordering::Relaxed),
                old: built.is_some_and(|b| now.saturating_sub(b) > OLD_AFTER),
                attribution: ATTRIBUTION.to_owned(),
            });
        }
        out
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

/// The edition's files, as a delete or a delete that raced with a download removes them.
fn remove_files(dir: &Path, id: EditionId) {
    let file = id.file();
    disk::remove_part(dir, id.word());
    disk::remove_last_for(dir, id.word());
    for name in [file.clone(), format!("{file}.prev"), format!("{file}.tmp")] {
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

/// The blocking part: inflate the `.part` to the `.tmp`, check the file, read the whole tree, swap,
/// open. Nothing replaces the database in use unless every step passed.
pub(super) fn install_mmdb(b: &Install<'_>) -> Result<Mmdb, String> {
    // The real inflated length, once the body is whole, refuses an oversize file before it is read.
    if let Some(n) = b.isize
        && n > b.max_size
    {
        return Err(ttgeo::Reject::TooLarge.code().to_owned());
    }
    let file = b.id.file();
    let tmp: PathBuf = b.dir.join(format!("{file}.tmp"));
    let result = (|| -> Result<Mmdb, String> {
        let part = File::open(disk::part_path(b.dir, b.id.word()))
            .and_then(disk::ReadBehind::new)
            .map_err(|_| "write_failed".to_owned())?;
        let mut out = File::create(&tmp).map_err(|_| "write_failed".to_owned())?;
        disk::inflate_to_file(
            BufReader::with_capacity(64 * 1024, part),
            &mut out,
            b.max_size,
            b.rate,
        )
        .map_err(|r| r.code().to_owned())?;
        drop(out);
        let db = Mmdb::open_file(&tmp, b.max_size).map_err(|e| e.code().to_owned())?;
        // The tree is read at the write rate, in order, and dropped from the page cache every
        // 8 MiB (the Pi's memory); a delete of the edition ends the pass.
        let cache = File::open(&tmp).ok();
        let mut throttle = disk::Throttle::new(b.rate);
        let (mut last, mut dropped) = (0u64, 0u64);
        let pass = db.verify_tree(|done| {
            throttle.pace(done.saturating_sub(last));
            last = done;
            if done.saturating_sub(dropped) >= disk::SYNC_EVERY {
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
        // A valid tree over garbage records, or another kind of database, is not installed.
        db.verify_records(b.id.stem())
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
    // The handle that was checked is the one served: the rename keeps the inode.
    ttgeo::publish_named(b.dir, &file, &tmp, b.keep, None).map_err(|_| {
        let _ = fs::remove_file(&tmp);
        "write_failed".to_owned()
    })?;
    Ok(db)
}
