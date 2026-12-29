// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-902, OBS-003, NFR-001 (T26.12, ADR-1122 sections 2 and 6) - where addresses are, in all
//! the databases of the node (country, city, network owner), for located query-log rows and the
//! world view's cities and owners.
//!
//! Read time only: nothing here runs on the DNS path, the aggregator or the log writer. All locate
//! work on a node (pages, streams and the world view together) goes through one set of permits
//! (two, or one on a node of two cores or fewer); each permit holds one page set of at most 256 KiB,
//! so the memory bound is 512 KiB. A request that waits more than 250 ms for a permit, or whose
//! lookups take more than 250 ms, is cut: the addresses after the cut have no place and the answer
//! says so (`cut`).

use std::net::IpAddr;
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use wrendns_config::MapGeoipConfig;

use super::editions::EditionId;
use super::mmdb::{Location, Mmdb, Pages};
use super::{GeoIp, Unavailable, month_of};

/// What the databases say of one address. Every field is optional but `db`.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Place {
    pub(crate) country: Option<[u8; 2]>,
    pub(crate) region: Option<String>,
    pub(crate) city: Option<String>,
    pub(crate) lat: Option<f64>,
    pub(crate) lon: Option<f64>,
    pub(crate) accuracy_km: Option<u32>,
    pub(crate) asn: Option<u32>,
    pub(crate) owner: Option<String>,
    /// The database that placed it and its date: `dbip-city-lite 2026-11`.
    pub(crate) db: String,
}

impl Place {
    fn is_empty(&self) -> bool {
        self.country.is_none()
            && self.region.is_none()
            && self.city.is_none()
            && self.lat.is_none()
            && self.asn.is_none()
            && self.owner.is_none()
    }

    fn take_city(&mut self, l: Location, label: &str) {
        if l.country.is_some() {
            self.country = l.country;
        }
        let any = l.region.is_some() || l.city.is_some() || l.lat.is_some();
        self.region = l.region;
        self.city = l.city;
        self.lat = l.lat;
        self.lon = l.lon;
        self.accuracy_km = l.accuracy_km;
        // The database that gave the city names the place; one that gave only a country does not
        // take it from the country file.
        if any || self.db.is_empty() {
            label.clone_into(&mut self.db);
        }
    }

    fn take_owner(&mut self, l: &Location, label: &str) {
        self.asn = l.asn;
        self.owner.clone_from(&l.owner);
        if self.db.is_empty() {
            label.clone_into(&mut self.db);
        }
    }
}

/// The answer of [`GeoIp::place`].
#[derive(Debug, Clone, Default)]
#[allow(clippy::struct_excessive_bools)] // independent facts about one answer
pub(crate) struct Placed {
    /// One entry per address asked: `None` for no entry and for the addresses after a cut.
    pub(crate) places: Vec<Option<Place>>,
    /// The request's time (or its wait for a permit) ran out.
    pub(crate) cut: bool,
    /// Some database here knows countries (the country file or a city file).
    pub(crate) country_known: bool,
    pub(crate) has_city: bool,
    pub(crate) has_owner: bool,
}

/// A counting semaphore with a timed wait (the database is read in blocking code).
#[derive(Debug)]
pub(crate) struct Permits {
    free: Mutex<usize>,
    freed: Condvar,
}

/// A permit; dropping it gives it back.
#[derive(Debug)]
pub(crate) struct Permit<'a>(&'a Permits);

impl Permits {
    pub(crate) fn new(n: usize) -> Self {
        Self {
            free: Mutex::new(n.max(1)),
            freed: Condvar::new(),
        }
    }

    /// The default count: two permits, one on a node with two cores or fewer.
    pub(crate) fn default_count() -> usize {
        if std::thread::available_parallelism().map_or(1, usize::from) <= 2 {
            1
        } else {
            2
        }
    }

    /// A permit, or `None` after waiting `wait`.
    pub(crate) fn acquire(&self, wait: Duration) -> Option<Permit<'_>> {
        let deadline = Instant::now().checked_add(wait);
        let mut free = self.free.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if *free > 0 {
                *free -= 1;
                return Some(Permit(self));
            }
            let left = deadline.map_or(wait, |d| d.saturating_duration_since(Instant::now()));
            if left.is_zero() {
                return None;
            }
            free = self
                .freed
                .wait_timeout(free, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    #[cfg(test)]
    pub(crate) fn available(&self) -> usize {
        *self.free.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
impl GeoIp {
    /// A permit of the node's locate work, held by a test (waits the usual wait for one).
    pub(crate) fn hold_permit_for_test(&self) -> Option<Permit<'_>> {
        self.permits.acquire(self.opts.permit_wait)
    }

    /// The permits free now.
    pub(crate) fn free_permits_for_test(&self) -> usize {
        self.permits.available()
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let mut free = self.0.free.lock().unwrap_or_else(PoisonError::into_inner);
        *free += 1;
        self.0.freed.notify_one();
    }
}

/// `name YYYY-MM` for a database: its type's first word in lower case and the month it was built.
pub(crate) fn label_of(database_type: &str, build_epoch: u64) -> String {
    let word = database_type
        .split_whitespace()
        .next()
        .unwrap_or("mmdb")
        .to_ascii_lowercase();
    let word: String = word.chars().take(48).collect();
    let ym = month_of(build_epoch);
    format!("{word} {:04}-{:02}", ym / 100, ym % 100)
}

impl GeoIp {
    /// The open database of an edition that is switched on.
    fn edition_db(&self, id: EditionId, g: &MapGeoipConfig) -> Option<std::sync::Arc<Mmdb>> {
        if !id.on(g) {
            return None;
        }
        self.edition(id)?.current()
    }

    /// Where `ips` are. Reads by position (blocking: call it from `blocking()`), waits at most the
    /// permit wait for its turn, and stops after the locate budget. `Unavailable::Off` when the
    /// switch is off; `Missing` when no database is open.
    pub(crate) fn place(&self, g: &MapGeoipConfig, ips: &[IpAddr]) -> Result<Placed, Unavailable> {
        if !g.enabled {
            return Err(Unavailable::Off);
        }
        let country = if g.databases.country {
            self.current()
        } else {
            None
        };
        let country_mmdb = if g.databases.country && country.is_none() {
            self.edition_db(EditionId::Country, g)
        } else {
            None
        };
        let city = self.edition_db(EditionId::City, g);
        let owner = self.edition_db(EditionId::NetworkOwner, g);
        if country.is_none() && country_mmdb.is_none() && city.is_none() && owner.is_none() {
            return Err(Unavailable::Missing);
        }
        let mut out = Placed {
            places: vec![None; ips.len()],
            cut: false,
            country_known: country.is_some() || country_mmdb.is_some() || city.is_some(),
            has_city: city.is_some(),
            has_owner: owner.is_some(),
        };
        if ips.is_empty() {
            return Ok(out);
        }
        let Some(_permit) = self.permits.acquire(self.opts.permit_wait) else {
            out.cut = true;
            return Ok(out);
        };
        let started = Instant::now();
        let budget = self.opts.locate_budget;
        let mut slots: Vec<Place> = vec![Place::default(); ips.len()];
        // The country file: a cheap read per address, the clock checked between them.
        if let Some(db) = &country {
            let label = format!(
                "dbip-country-lite {:04}-{:02}",
                db.month / 100,
                db.month % 100
            );
            for (i, ip) in ips.iter().enumerate() {
                if started.elapsed() >= budget {
                    out.cut = true;
                    break;
                }
                if let Ok(Some(cc)) = db.lookup(*ip) {
                    slots[i].country = Some(cc);
                    label.clone_into(&mut slots[i].db);
                }
            }
        }
        // Country MMDB (when used instead of country.ttgeo), city file, then network owner file,
        // through one page set (bound to one database at a time) that refuses new reads when the
        // time is up.
        let mut pages = Pages::with_budget(budget.saturating_sub(started.elapsed()));
        if let Some(db) = &country_mmdb {
            let label = label_of(&db.meta.database_type, db.meta.build_epoch);
            for (i, ip) in ips.iter().enumerate() {
                match db.lookup(*ip, &mut pages) {
                    Ok(Some(l)) => {
                        if let Some(cc) = l.country {
                            slots[i].country = Some(cc);
                            if slots[i].db.is_empty() {
                                label.clone_into(&mut slots[i].db);
                            }
                        }
                    }
                    Err(super::mmdb::Error::Budget) => {
                        out.cut = true;
                        break;
                    }
                    Ok(None) | Err(_) => {}
                }
            }
        }
        for (db, is_city) in [(&city, true), (&owner, false)] {
            let Some(db) = db else { continue };
            let label = label_of(&db.meta.database_type, db.meta.build_epoch);
            for (i, ip) in ips.iter().enumerate() {
                match db.lookup(*ip, &mut pages) {
                    Ok(Some(l)) => {
                        if is_city {
                            slots[i].take_city(l, &label);
                        } else {
                            slots[i].take_owner(&l, &label);
                        }
                    }
                    Err(super::mmdb::Error::Budget) => {
                        // Every later address would fail the same way, and each could cost a read.
                        out.cut = true;
                        break;
                    }
                    Ok(None) | Err(_) => {}
                }
            }
        }
        for (i, p) in slots.into_iter().enumerate() {
            if !p.is_empty() {
                out.places[i] = Some(p);
            }
        }
        Ok(out)
    }
}
