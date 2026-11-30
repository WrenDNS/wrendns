// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-902, OBS-003 (T26.12, ADR-1122 sections 2 and 8) - located query-log rows: the places an
//! answer address has in the GeoIP databases of the node that serves the request, found when the
//! row is read (never when it is written), for a page of `GET /queries` and for the live stream.
//!
//! The databases and the node's limits (one semaphore for all locate work, the 250 ms budget)
//! are the backend's ([`Backend::geoip_place`]); this module is the request side: which addresses
//! a page asks for (at most [`MAX_ADDRESSES`]), what the page says when nothing or not everything
//! could be placed, and the live stream's table of recent addresses and its rate cap.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::Backend;
use crate::model::{QueryLocation, QueryPage, QueryRow};

/// Most distinct addresses one page asks the databases about; the rows past it carry no location
/// and the page says `budget`.
pub const MAX_ADDRESSES: usize = 1000;
/// Addresses (and their places) one live stream keeps.
pub const STREAM_TABLE: usize = 1024;
/// New addresses one live stream places in a second.
pub const STREAM_NEW_PER_SECOND: u32 = 200;
/// How long a stream remembers that the databases are off, missing or hidden by privacy before it
/// asks again.
const UNAVAILABLE_FOR: Duration = Duration::from_secs(2);

/// What a node can say about addresses now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PlaceState {
    /// `[map.geoip] enabled` is off.
    #[default]
    Off,
    /// On, with no usable database on this node.
    Missing,
    /// The query-log privacy level is above 0: no address is placed (ADR-1122 section 2).
    Privacy,
    Ready,
}

impl PlaceState {
    /// The word a page or row carries when nothing is placed; `None` when `Ready`.
    pub fn reason(self) -> Option<&'static str> {
        match self {
            Self::Off => Some("geoip_off"),
            Self::Missing => Some("geoip_missing"),
            Self::Privacy => Some("privacy"),
            Self::Ready => None,
        }
    }
}

/// The answer of [`Backend::geoip_place`]: one entry per address asked.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PlaceAnswer {
    pub state: PlaceState,
    /// Parallel to the addresses asked: `None` for an address no database has an entry for, and
    /// for those after a cut.
    pub places: Vec<Option<QueryLocation>>,
    /// The node's 250 ms (or its wait for a permit) ran out: some `None` are not "no entry".
    pub budget: bool,
}

/// Places the rows of a page with `locate=true`: the distinct answer addresses in row order, at
/// most [`MAX_ADDRESSES`], asked of the node's databases once. Rows keep their order; a row whose
/// address has no entry, or was left out, carries no `location`. Sets the page's
/// `locationUnavailable` (see [`QueryPage::location_unavailable`]).
pub fn locate_page(b: &dyn Backend, page: &mut QueryPage) {
    let mut index: HashMap<IpAddr, usize> = HashMap::new();
    let mut addrs: Vec<IpAddr> = Vec::new();
    let mut over = false;
    for r in &page.items {
        let Some(ip) = answer_ip(r) else { continue };
        if index.contains_key(&ip) {
            continue;
        }
        if addrs.len() >= MAX_ADDRESSES {
            over = true;
            continue;
        }
        index.insert(ip, addrs.len());
        addrs.push(ip);
    }
    let ans = b.geoip_place(&addrs);
    if let Some(why) = ans.state.reason() {
        page.location_unavailable = Some(why.to_owned());
        return;
    }
    for r in &mut page.items {
        if let Some(ip) = answer_ip(r)
            && let Some(i) = index.get(&ip)
            && let Some(Some(l)) = ans.places.get(*i)
        {
            r.location = Some(l.clone());
        }
    }
    if over || ans.budget {
        page.location_unavailable = Some("budget".to_owned());
    }
}

fn answer_ip(r: &QueryRow) -> Option<IpAddr> {
    r.answer.as_deref().and_then(|a| a.parse().ok())
}

/// One live stream's places: the last [`STREAM_TABLE`] addresses with what the databases said, and
/// the cap of [`STREAM_NEW_PER_SECOND`] new addresses a second.
#[derive(Debug)]
pub struct StreamLocator {
    table: HashMap<IpAddr, Option<QueryLocation>>,
    order: VecDeque<IpAddr>,
    window_start: Instant,
    fresh: u32,
    unavailable: Option<(Instant, &'static str)>,
}

impl StreamLocator {
    pub fn new(now: Instant) -> Self {
        Self {
            table: HashMap::new(),
            order: VecDeque::new(),
            window_start: now,
            fresh: 0,
            unavailable: None,
        }
    }

    /// Fills `row` from the table, or says why it cannot be placed now, or (the address to ask the
    /// databases about) returns it for [`Self::finish`]. A row with no answer address is left as it is.
    pub fn prepare(&mut self, row: &mut QueryRow, now: Instant) -> Option<IpAddr> {
        let ip = answer_ip(row)?;
        if let Some(known) = self.table.get(&ip) {
            row.location.clone_from(known);
            return None;
        }
        if let Some((until, why)) = self.unavailable {
            if now < until {
                row.location_unavailable = Some(why.to_owned());
                return None;
            }
            self.unavailable = None;
        }
        if now.saturating_duration_since(self.window_start) >= Duration::from_secs(1) {
            self.window_start = now;
            self.fresh = 0;
        }
        if self.fresh >= STREAM_NEW_PER_SECOND {
            row.location_unavailable = Some("budget".to_owned());
            return None;
        }
        self.fresh += 1;
        Some(ip)
    }

    /// Takes the databases' answer for the address [`Self::prepare`] returned.
    pub fn finish(&mut self, row: &mut QueryRow, ip: IpAddr, ans: PlaceAnswer, now: Instant) {
        if let Some(why) = ans.state.reason() {
            row.location_unavailable = Some(why.to_owned());
            self.unavailable = Some((now + UNAVAILABLE_FOR, why));
            return;
        }
        let place = ans.places.into_iter().next().flatten();
        if ans.budget && place.is_none() {
            // Not an entry that is missing: the time ran out. Not kept, so the next row with this
            // address asks again.
            row.location_unavailable = Some("budget".to_owned());
            return;
        }
        row.location.clone_from(&place);
        if self.order.len() >= STREAM_TABLE
            && let Some(old) = self.order.pop_front()
        {
            self.table.remove(&old);
        }
        self.order.push_back(ip);
        self.table.insert(ip, place);
    }
}
