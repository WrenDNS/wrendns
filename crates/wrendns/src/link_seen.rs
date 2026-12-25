// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-908 (T42.5, ADR-1123 point 11, ADR-1223) - what this node saw of the devices, for the read of a
//! linked computer: when each last asked a query that is surely its own, and from which addresses its
//! client ID came in a DoH path. In memory only, fed from the telemetry ring, so never on the answer path.
//!
//! The memory is bounded: [`MAX_DEVICES`] times and [`MAX_SIGHTINGS`] addresses, under 1.5 MiB in all.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use wrendns_config::{ClientConfig, Config, MatchKey};
use wrendns_telemetry::event::Record;
use wrendns_telemetry::ring::Sink;

/// How long an address counts as the device's after its client ID came from it.
pub(crate) const SIGHTING_SECS: u64 = 15 * 60;
/// The steps in which the use of a device is told.
pub(crate) const STEP_SECS: u64 = 5 * 60;
const MAX_DEVICES: usize = 4096;
const MAX_SIGHTINGS: usize = 4096;
/// At most this often, a full table is searched for what is over.
const PRUNE_EVERY: u64 = 10;
/// By then the telemetry ring holds nothing from before a change of the configuration (it is read many
/// times a second), and the time of the change is forgotten: the wall clock may step.
const SETTLED: Duration = Duration::from_secs(60);

/// What makes a configured device one computer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Host {
    pub(crate) id: Arc<str>,
    pub(crate) macs: Vec<[u8; 6]>,
    /// Addresses that the administrator marked as fixed.
    pub(crate) fixed: Vec<IpAddr>,
    /// Its client IDs, sorted.
    pub(crate) ids: Vec<String>,
    /// It has a client ID or a device key.
    pub(crate) by_id: bool,
    /// A matcher may cover more than this computer.
    pub(crate) shared: bool,
}

impl Host {
    pub(crate) fn of(c: &ClientConfig, cfg: &Config) -> Self {
        let id: Arc<str> = c.id.as_ref().map_or("", |i| i.as_str()).into();
        let one = |k: &str| MatchKey::parse(k).ok().and_then(|k| k.one_address());
        let fixed: Vec<IpAddr> = c
            .fixed
            .iter()
            .filter_map(|f| one(f))
            .map(|ip| ip.to_canonical())
            .collect();
        let mut h = Self {
            by_id: cfg.device_key.iter().any(|k| *k.device == *id),
            id,
            ..Self::default()
        };
        for k in &c.match_keys {
            match MatchKey::parse(k) {
                Ok(MatchKey::Mac(m)) => h.macs.push(m),
                Ok(MatchKey::ClientId(i)) => {
                    h.by_id = true;
                    h.ids.push(i.to_string());
                }
                Ok(k)
                    if k.one_address()
                        .is_some_and(|a| fixed.contains(&a.to_canonical())) => {}
                _ => h.shared = true,
            }
        }
        h.fixed = fixed;
        h.ids.sort_unstable();
        h
    }

    /// The matcher of one computer by which a query of this device was surely its own; `None`: it may have
    /// been another's. `mac` finds the MAC of an address.
    fn evidence(
        &self,
        ip: Option<IpAddr>,
        by_id: bool,
        mac: impl FnOnce(IpAddr) -> Option<[u8; 6]>,
    ) -> Option<Evidence> {
        if by_id {
            return Some(Evidence::Id);
        }
        if let Some(ip) = ip.filter(|ip| self.fixed.contains(ip)) {
            return Some(Evidence::Fixed(ip));
        }
        let own = ip
            .filter(|_| !self.macs.is_empty())
            .and_then(mac)
            .filter(|m| self.macs.contains(m));
        match (own, self.macs.as_slice()) {
            (Some(m), _) => Some(Evidence::Mac(m)),
            // Nothing but its MACs can have matched, and the neighbour table forgot which.
            (None, [m]) if !self.shared => Some(Evidence::Mac(*m)),
            _ if !self.shared => Some(Evidence::Whole),
            _ => None,
        }
    }

    /// REQ: API-908 (T42.6, ADR-1225) - the hash that a blocked row recognised by `e` keeps: of the device's
    /// registry ID and the matcher. A row is this device's for as long as it has that matcher.
    fn hash(&self, e: Evidence) -> u64 {
        let what = match e {
            // A device key belongs to the device: its value says nothing more.
            Evidence::Id => format!("id\0{}", self.ids.join("\0")),
            Evidence::Fixed(ip) => format!("ip\0{ip}"),
            Evidence::Mac(m) => format!("mac\0{m:?}"),
            Evidence::Whole => format!("all\0{:?}\0{:?}\0{:?}", self.ids, self.macs, self.fixed),
        };
        let text = format!("wrendns device mark 1\0{}\0{what}", self.id);
        let h = blake3::hash(text.as_bytes());
        let mut first = [0; 8];
        first.copy_from_slice(&h.as_bytes()[..8]);
        u64::from_le_bytes(first) & ((1 << wrendns_store::qlog::device::DEVICE_BITS) - 1)
    }

    /// The hashes of the rows that are this device's by the matchers it has now.
    pub(crate) fn hashes(&self) -> Vec<u64> {
        if self.id.is_empty() || !self.per_host() {
            return Vec::new();
        }
        let ids = self.by_id.then_some(Evidence::Id);
        let fixed = self.fixed.iter().map(|ip| Evidence::Fixed(*ip));
        let macs = self.macs.iter().map(|m| Evidence::Mac(*m));
        let whole = (!self.shared).then_some(Evidence::Whole);
        let all = ids.into_iter().chain(fixed).chain(macs).chain(whole);
        all.map(|e| self.hash(e)).collect()
    }

    /// The device has a matcher of one computer.
    pub(crate) fn per_host(&self) -> bool {
        self.by_id || !self.macs.is_empty() || !self.fixed.is_empty()
    }
}

/// Which matcher recognised a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Evidence {
    /// A client ID or a device key.
    Id,
    Fixed(IpAddr),
    Mac([u8; 6]),
    /// One of its matchers, each of which is of this computer alone.
    Whole,
}

#[derive(Debug, Default)]
struct Inner {
    hosts: Vec<Host>,
    /// Why the lists with the address of a category's source block, by name.
    lists: Arc<std::collections::HashMap<String, u32>>,
    /// The device table is being replaced: an event's number may be of either.
    changing: bool,
    /// When `hosts` came into force, by this process's clock and by that of the events (microseconds).
    since: Option<(Instant, u64)>,
    /// Above privacy level 0 the time of a query is not kept.
    level: u8,
    last: HashMap<Arc<str>, u64>,
    sightings: HashMap<(Arc<str>, IpAddr), u64>,
    pruned: u64,
    /// What a device was told in the current step.
    told: HashMap<Arc<str>, (u64, bool)>,
}

impl Inner {
    /// The device that an event of `ts_us` numbers `client_ref`, unless the number may be of another
    /// configuration, or the device has no matcher of one computer.
    fn host(&mut self, ts_us: u64, client_ref: u32) -> Option<&Host> {
        let at = usize::try_from(client_ref.checked_sub(1)?).ok()?;
        if self.since.is_some_and(|(at, _)| at.elapsed() >= SETTLED) {
            self.since = None;
        }
        if self.changing || self.since.is_some_and(|(_, from)| ts_us <= from) {
            return None;
        }
        let h = self.hosts.get(at)?;
        (!h.id.is_empty() && h.per_host()).then_some(h)
    }
}

#[derive(Debug, Default)]
pub(crate) struct LinkSeen(Mutex<Inner>);

/// The first second of the oldest step that counts as recent at `now`.
pub(crate) const fn recent_from(now: u64) -> u64 {
    (now - now % STEP_SECS).saturating_sub(3 * STEP_SECS)
}

impl LinkSeen {
    pub(crate) fn new(cfg: &Config) -> Self {
        let s = Self::default();
        s.change(cfg, || 0);
        s
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// REQ: API-908 (review of T42.5) - puts the devices of `cfg` in force together with the policy: `swap`
    /// replaces that one, and says when it was done on the events' clock. An event numbers its device by
    /// its place in the policy it was answered with. So one that is read while they change, and one of a
    /// query that began before both were in force, is let go: it could count for another device.
    ///
    /// What was seen of a device whose matchers changed is forgotten: it may have been another computer.
    pub(crate) fn change(&self, cfg: &Config, swap: impl FnOnce() -> u64) {
        self.lock().changing = true;
        let done = swap();
        let hosts: Vec<Host> = cfg.client.iter().map(|c| Host::of(c, cfg)).collect();
        let lists = crate::device_blocks::reasons_of(cfg);
        let mut g = self.lock();
        let i = &mut *g;
        let same = |id: &str| {
            let of = |all: &[Host]| all.iter().find(|h| *h.id == *id).cloned();
            of(&hosts).is_some_and(|h| of(&i.hosts) == Some(h))
        };
        i.last.retain(|id, _| same(id));
        i.sightings.retain(|(id, _), _| same(id));
        i.level = cfg.telemetry.qlog.privacy_level;
        if i.level > 0 {
            i.last.clear();
            i.told.clear();
        }
        i.hosts = hosts;
        if *i.lists != lists {
            i.lists = Arc::new(lists);
        }
        i.since = (done > 0).then(|| (Instant::now(), done));
        i.changing = false;
    }

    /// A query of the client `client_ref` (its place in the configuration, from 1) that began at `ts_us`.
    pub(crate) fn note(
        &self,
        ts_us: u64,
        client_ref: u32,
        ip: Option<IpAddr>,
        (by_id, in_path): (bool, bool),
        mac: impl FnOnce(IpAddr) -> Option<[u8; 6]>,
    ) {
        let t = ts_us / 1_000_000;
        let mut g = self.lock();
        let i = &mut *g;
        let Some(h) = i.host(ts_us, client_ref) else {
            return;
        };
        let own = h.evidence(ip, by_id, mac).is_some();
        let id = Arc::clone(&h.id);
        if let Some(ip) = ip.filter(|_| by_id && in_path) {
            let key = (Arc::clone(&id), ip);
            if i.sightings.len() >= MAX_SIGHTINGS
                && !i.sightings.contains_key(&key)
                && t >= i.pruned.saturating_add(PRUNE_EVERY)
            {
                i.pruned = t;
                i.sightings.retain(|_, s| *s + SIGHTING_SECS > t);
            }
            if i.sightings.len() < MAX_SIGHTINGS || i.sightings.contains_key(&key) {
                i.sightings.insert(key, t);
            }
        }
        if own && i.level == 0 && (i.last.len() < MAX_DEVICES || i.last.contains_key(&id)) {
            i.last.insert(id, t);
        }
    }

    /// REQ: API-908 (T42.6) - the hash that the row of a blocked query keeps, by the same rule as [`Self::note`]:
    /// `None` when the query may be another computer's.
    pub(crate) fn mark(
        &self,
        ts_us: u64,
        client_ref: u32,
        ip: Option<IpAddr>,
        by_id: bool,
        mac: impl FnOnce(IpAddr) -> Option<[u8; 6]>,
    ) -> Option<u64> {
        let mut g = self.lock();
        let h = g.host(ts_us, client_ref)?;
        Some(h.hash(h.evidence(ip, by_id, mac)?))
    }

    /// What the configuration says of its lists, for the marks of blocked rows.
    pub(crate) fn lists(&self) -> Arc<HashMap<String, u32>> {
        Arc::clone(&self.lock().lists)
    }

    /// Whether the client ID of `device` came from `ip` in a DoH path within the last 15 minutes.
    pub(crate) fn sighted(&self, device: &str, ip: IpAddr, now: u64) -> bool {
        let key = (Arc::from(device), ip.to_canonical());
        let seen = self.lock().sightings.get(&key).copied();
        seen.is_some_and(|t| t + SIGHTING_SECS > now)
    }

    /// Whether `device` asked a query of its own at `from` or later.
    pub(crate) fn asked_since(&self, device: &str, from: u64) -> bool {
        self.lock().last.get(device).is_some_and(|t| *t >= from)
    }

    /// REQ: API-908 (AC 5; ADR-1223) - what `device` is told in the step of `now`: once it was told "no", it
    /// is told so until the step is over. The answer so changes at a step's start only, and a reader that
    /// asks often does not learn the second at which somebody began.
    pub(crate) fn tell(&self, device: &str, recent: bool, now: u64) -> bool {
        let step = now / STEP_SECS;
        let mut g = self.lock();
        match g.told.get(device) {
            Some((s, was)) if *s == step => *was,
            _ => {
                g.told.retain(|_, (s, _)| *s == step);
                g.told.insert(device.into(), (step, recent));
                recent
            }
        }
    }
}

/// Where a query came from. A relayed query's address is only what the relay says: no address is a
/// computer's by it.
pub(crate) fn address_of(e: &wrendns_telemetry::event::QueryEvent) -> Option<IpAddr> {
    let v6 = Ipv6Addr::from(e.client_ip);
    (!e.relayed() && !v6.is_unspecified()).then(|| v6.to_canonical())
}

pub(crate) struct LinkSeenSink {
    pub(crate) store: Arc<LinkSeen>,
    pub(crate) pipeline: Arc<crate::pipeline::Pipeline>,
}

impl Sink for LinkSeenSink {
    fn record(&mut self, r: &Record) {
        let Record::Query(e, _, _) = r else {
            return;
        };
        if e.client_ref == 0 {
            return;
        }
        self.store.note(
            e.ts_us,
            e.client_ref,
            address_of(e),
            (e.by_id(), e.id_in_path()),
            |ip| self.pipeline.neighbors.get(ip),
        );
    }
}

#[cfg(test)]
#[path = "link_seen_tests.rs"]
mod tests;
