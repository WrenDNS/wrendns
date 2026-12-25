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
                Ok(MatchKey::ClientId(_)) => h.by_id = true,
                Ok(k)
                    if k.one_address()
                        .is_some_and(|a| fixed.contains(&a.to_canonical())) => {}
                _ => h.shared = true,
            }
        }
        h.fixed = fixed;
        h
    }

    /// The device has a matcher of one computer.
    pub(crate) fn per_host(&self) -> bool {
        self.by_id || !self.macs.is_empty() || !self.fixed.is_empty()
    }
}

#[derive(Debug, Default)]
struct Inner {
    hosts: Vec<Host>,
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
        let Some(at) = client_ref
            .checked_sub(1)
            .and_then(|i| usize::try_from(i).ok())
        else {
            return;
        };
        let t = ts_us / 1_000_000;
        let mut g = self.lock();
        let i = &mut *g;
        if i.since.is_some_and(|(at, _)| at.elapsed() >= SETTLED) {
            i.since = None;
        }
        if i.changing || i.since.is_some_and(|(_, from)| ts_us <= from) {
            return;
        }
        let Some(h) = i.hosts.get(at).filter(|h| !h.id.is_empty() && h.per_host()) else {
            return;
        };
        if let Some(ip) = ip.filter(|_| by_id && in_path) {
            let key = (Arc::clone(&h.id), ip);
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
        let own = by_id
            || !h.shared
            || ip.is_some_and(|ip| {
                h.fixed.contains(&ip)
                    || (!h.macs.is_empty() && mac(ip).is_some_and(|m| h.macs.contains(&m)))
            });
        if own && i.level == 0 && (i.last.len() < MAX_DEVICES || i.last.contains_key(&h.id)) {
            i.last.insert(Arc::clone(&h.id), t);
        }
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
        // A relayed query's address is only what the relay says: no address is a computer's by it.
        let v6 = Ipv6Addr::from(e.client_ip);
        let ip = (!e.relayed() && !v6.is_unspecified()).then(|| v6.to_canonical());
        self.store.note(
            e.ts_us,
            e.client_ref,
            ip,
            (e.by_id(), e.id_in_path()),
            |ip| self.pipeline.neighbors.get(ip),
        );
    }
}

#[cfg(test)]
#[path = "link_seen_tests.rs"]
mod tests;
