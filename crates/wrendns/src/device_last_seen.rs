// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-919 (T31.10b, ADR-1118 point 2, ADR-102, CLU-004) — per-device and per-matcher
//! last-seen tracking off the DNS hot path, merged across cluster members on the primary every
//! 5 minutes and flushed to `state.db` `meta` at most every 15 minutes (and on graceful shutdown).
//!
//! Privacy (`ADR-102`): at `telemetry.qlog.privacy_level >= 1`, the sink records nothing, rising
//! privacy clears in-memory and persisted state, snapshots are empty, and `device_quiet` stays off.

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tracing::warn;
use wrendns_api::model::DeviceLastSeenRecord;
use wrendns_config::{Cidr, ClientConfig, Config};
use wrendns_store::state::State;
use wrendns_telemetry::event::Record;
use wrendns_telemetry::numbered::Numbered;
use wrendns_telemetry::ring::Sink;

/// How often the primary merges per-member last-seen snapshots (5 minutes).
pub(crate) const MERGE_EVERY: Duration = Duration::from_secs(300);
/// Minimum interval between routine `state.db` flushes (15 minutes).
pub(crate) const FLUSH_EVERY: Duration = Duration::from_mins(15);
/// Node-local `state.db` `meta` key; never bumps `config_version`.
const META_KEY: &str = "device_last_seen";
/// Hard cap on tracked configured devices.
const MAX_TRACKED_DEVICES: usize = 16_384;
/// Hard cap on tracked matchers/keys per device.
const MAX_MATCHERS_PER_DEVICE: usize = 64;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn merge_interval() -> Duration {
    #[cfg(feature = "e2e")]
    {
        if let Ok(raw) = std::env::var("WRENDNS_E2E_LAST_SEEN_MERGE_SECS")
            && let Ok(secs) = raw.trim().parse::<u64>()
        {
            return Duration::from_secs(secs.clamp(1, MERGE_EVERY.as_secs()));
        }
    }
    MERGE_EVERY
}

/// Stable registry key for a configured client: its opaque `id` when present, else `name:<name>`.
pub(crate) fn device_key(c: &ClientConfig) -> String {
    c.id.as_ref().map_or_else(
        || format!("name:{}", c.name.as_str()),
        |id| id.as_str().to_owned(),
    )
}

#[derive(Debug, Clone)]
enum MatcherKind {
    Ip(IpAddr),
    Cidr(Cidr),
    Mac([u8; 6]),
    ClientId,
    Other,
}

#[derive(Debug, Clone)]
struct ParsedMatcher {
    raw: String,
    kind: MatcherKind,
}

#[derive(Debug, Clone)]
struct ClientSlot {
    key: String,
    name: String,
    matchers: Vec<ParsedMatcher>,
}

impl ClientSlot {
    /// The same device with the same matchers (its name may have changed).
    fn same(&self, other: &Self) -> bool {
        let raw = |s: &'_ Self| s.matchers.iter().map(|m| m.raw.clone()).collect::<Vec<_>>();
        self.key == other.key && raw(self) == raw(other)
    }
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut parts = s.split(':');
    let mut out = [0u8; 6];
    for byte in &mut out {
        let part = parts.next()?;
        if part.len() != 2 {
            return None;
        }
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

fn parse_matcher(raw: &str) -> ParsedMatcher {
    let trimmed = raw.trim();
    let kind = if trimmed.starts_with("id:") {
        MatcherKind::ClientId
    } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
        MatcherKind::Ip(ip.to_canonical())
    } else if let Ok(cidr) = Cidr::parse(trimmed) {
        MatcherKind::Cidr(cidr)
    } else if let Some(mac) = parse_mac(trimmed) {
        MatcherKind::Mac(mac)
    } else {
        MatcherKind::Other
    };
    ParsedMatcher {
        raw: trimmed.to_owned(),
        kind,
    }
}

fn build_slots(cfg: &Config) -> Vec<ClientSlot> {
    cfg.client
        .iter()
        .map(|c| ClientSlot {
            key: device_key(c),
            name: c.name.as_str().to_owned(),
            matchers: c
                .match_keys
                .iter()
                .map(|m| parse_matcher(m.as_str()))
                .collect(),
        })
        .collect()
}

fn decode_ip(raw: [u8; 16]) -> Option<IpAddr> {
    let v6 = Ipv6Addr::from(raw);
    if v6.is_unspecified() {
        return None;
    }
    Some(v6.to_canonical())
}

fn upsert_matcher(rec: &mut DeviceLastSeenRecord, matcher: &str, ts_s: u64) -> bool {
    if let Some(prev) = rec.matchers.get_mut(matcher) {
        if ts_s > *prev {
            *prev = ts_s;
            return true;
        }
        return false;
    }
    if rec.matchers.len() >= MAX_MATCHERS_PER_DEVICE
        && let Some(oldest) = rec
            .matchers
            .iter()
            .min_by_key(|(_, ts)| **ts)
            .map(|(k, _)| k.clone())
    {
        rec.matchers.remove(&oldest);
    }
    rec.matchers.insert(matcher.to_owned(), ts_s);
    true
}

fn upsert_device(
    map: &mut BTreeMap<String, DeviceLastSeenRecord>,
    key: &str,
    matcher: Option<&str>,
    ts_s: u64,
) -> bool {
    if ts_s == 0 {
        return false;
    }
    if !map.contains_key(key) {
        if map.len() >= MAX_TRACKED_DEVICES
            && let Some(oldest) = map
                .iter()
                .min_by_key(|(_, r)| r.last_seen)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
        map.insert(
            key.to_owned(),
            DeviceLastSeenRecord {
                device: key.to_owned(),
                last_seen: ts_s,
                matchers: BTreeMap::new(),
            },
        );
        if let Some(m) = matcher
            && let Some(rec) = map.get_mut(key)
        {
            let _ = upsert_matcher(rec, m, ts_s);
        }
        return true;
    }
    let Some(rec) = map.get_mut(key) else {
        return false;
    };
    let mut changed = false;
    if ts_s > rec.last_seen {
        rec.last_seen = ts_s;
        changed = true;
    }
    if let Some(m) = matcher {
        changed |= upsert_matcher(rec, m, ts_s);
    }
    changed
}

fn merge_record_into(
    map: &mut BTreeMap<String, DeviceLastSeenRecord>,
    incoming: &DeviceLastSeenRecord,
) -> bool {
    let mut changed = upsert_device(map, &incoming.device, None, incoming.last_seen);
    for (m, &ts) in &incoming.matchers {
        if ts > 0 {
            changed |= upsert_device(map, &incoming.device, Some(m.as_str()), ts);
        }
    }
    changed
}

/// Migrate `name:<name>` records to the client's assigned registry `id` and drop unknown keys.
fn migrate_and_prune(
    map: &mut BTreeMap<String, DeviceLastSeenRecord>,
    slots: &[ClientSlot],
) -> bool {
    let valid: HashSet<&str> = slots.iter().map(|s| s.key.as_str()).collect();
    let mut migrations: Vec<(String, String)> = Vec::new();
    for s in slots {
        let legacy = format!("name:{}", s.name);
        if s.key != legacy && map.contains_key(&legacy) {
            migrations.push((legacy, s.key.clone()));
        }
    }
    let mut changed = false;
    for (legacy, target) in migrations {
        if let Some(mut old) = map.remove(&legacy) {
            old.device = target;
            changed |= merge_record_into(map, &old);
        }
    }
    let before = map.len();
    map.retain(|k, _| valid.contains(k.as_str()));
    changed || map.len() != before
}

/// Pure cluster merge used by `Federated::device_last_seen`.
pub(crate) fn merge_snapshots(
    lists: impl IntoIterator<Item = Vec<DeviceLastSeenRecord>>,
) -> Vec<DeviceLastSeenRecord> {
    let mut merged: BTreeMap<String, DeviceLastSeenRecord> = BTreeMap::new();
    for list in lists {
        for rec in list {
            let _ = merge_record_into(&mut merged, &rec);
        }
    }
    merged.into_values().collect()
}

#[derive(Debug, Default)]
struct Inner {
    /// The devices of the last configurations, by the configurations' numbers.
    slots: Numbered<Arc<Vec<ClientSlot>>>,
    /// Strictly this node's own observations (never re-gossips peer data).
    local: BTreeMap<String, DeviceLastSeenRecord>,
    /// Primary/standalone merged view: persisted + local + peers, pruned to configured devices.
    merged: BTreeMap<String, DeviceLastSeenRecord>,
    dirty: bool,
    last_flush_s: u64,
    loaded: bool,
}

/// Thread-safe per-device and per-matcher last-seen tracker.
#[derive(Debug)]
pub(crate) struct DeviceLastSeen {
    privacy: AtomicU8,
    inner: Mutex<Inner>,
}

impl Default for DeviceLastSeen {
    fn default() -> Self {
        Self {
            privacy: AtomicU8::new(0),
            inner: Mutex::new(Inner::default()),
        }
    }
}

impl DeviceLastSeen {
    pub(crate) fn new(cfg: &Config) -> Self {
        let mut slots = Numbered::default();
        slots.put(0, Arc::new(build_slots(cfg)));
        Self {
            privacy: AtomicU8::new(cfg.telemetry.qlog.privacy_level),
            inner: Mutex::new(Inner {
                slots,
                ..Inner::default()
            }),
        }
    }

    pub(crate) fn privacy_level(&self) -> u8 {
        self.privacy.load(Ordering::Relaxed)
    }

    /// The devices by their places in the configuration `number`, before a query can be answered
    /// with it ([`wrendns_telemetry::numbered`]). [`Self::reconfigure`] follows with the rest.
    pub(crate) fn expect(&self, number: u16, cfg: &Config) {
        let slots = Arc::new(build_slots(cfg));
        lock(&self.inner).slots.put(number, slots);
    }

    /// Re-sync privacy level and configured client slots on reload. Raising privacy to `>= 1`
    /// clears in-memory and persisted state immediately (ADR-102).
    pub(crate) fn reconfigure(&self, cfg: &Config, state: Option<&State>) {
        let level = cfg.telemetry.qlog.privacy_level;
        self.privacy.store(level, Ordering::Relaxed);
        let clear_db = {
            let mut inner = lock(&self.inner);
            let slots = Arc::new(build_slots(cfg));
            let number = inner.slots.newest().map_or(0, |(n, _)| n);
            inner.slots.put(number, Arc::clone(&slots));
            if level >= 1 {
                inner.local.clear();
                inner.merged.clear();
                inner.dirty = false;
                true
            } else {
                let _ = migrate_and_prune(&mut inner.local, &slots);
                if migrate_and_prune(&mut inner.merged, &slots) {
                    inner.dirty = true;
                }
                false
            }
        };
        if clear_db
            && let Some(st) = state
            && let Err(e) = st.meta_set(META_KEY, None)
        {
            warn!("device_last_seen: failed to clear state at privacy level {level}: {e}");
        }
    }

    /// Record a query observed on this node (called off the DNS hot path by [`DeviceSeenSink`]).
    /// `client_ref` is the device's place in the configuration `numbered`. An event of one before
    /// counts for a device that is still there unchanged, and is let go otherwise.
    pub(crate) fn record_query(
        &self,
        ts_s: u64,
        (client_ref, numbered): (u32, u16),
        ip: Option<IpAddr>,
        mac: Option<[u8; 6]>,
    ) {
        if self.privacy_level() >= 1 || client_ref == 0 || ts_s == 0 {
            return;
        }
        let Some(idx) = client_ref
            .checked_sub(1)
            .and_then(|i| usize::try_from(i).ok())
        else {
            return;
        };
        let mut inner = lock(&self.inner);
        if self.privacy_level() >= 1 {
            return;
        }
        let Some(slot) = inner.slots.of(numbered).and_then(|s| s.get(idx)).cloned() else {
            return;
        };
        if let Some((now, slots)) = inner.slots.newest()
            && now != numbered
            && !slots.iter().any(|s| s.same(&slot))
        {
            return;
        }
        let mut matched: Vec<&str> = Vec::new();
        for m in &slot.matchers {
            let hit = match m.kind {
                MatcherKind::Ip(a) => ip == Some(a),
                MatcherKind::Cidr(c) => ip.is_some_and(|x| c.contains(x)),
                MatcherKind::Mac(b) => mac == Some(b),
                MatcherKind::ClientId | MatcherKind::Other => false,
            };
            if hit {
                matched.push(m.raw.as_str());
            }
        }
        if matched.is_empty() {
            let mut client_ids = slot
                .matchers
                .iter()
                .filter(|m| matches!(m.kind, MatcherKind::ClientId));
            if let (Some(only_id), None) = (client_ids.next(), client_ids.next()) {
                matched.push(only_id.raw.as_str());
            } else if slot.matchers.len() == 1 {
                matched.push(slot.matchers[0].raw.as_str());
            }
        }
        let _ = upsert_device(&mut inner.local, &slot.key, None, ts_s);
        let mut changed = upsert_device(&mut inner.merged, &slot.key, None, ts_s);
        for m in matched {
            let _ = upsert_device(&mut inner.local, &slot.key, Some(m), ts_s);
            changed |= upsert_device(&mut inner.merged, &slot.key, Some(m), ts_s);
        }
        if changed {
            inner.dirty = true;
        }
    }

    /// Record a device (and optional matcher/key) directly as seen on this node.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn note_local(&self, key: &str, matcher: Option<&str>, ts_s: u64) {
        if self.privacy_level() >= 1 || ts_s == 0 {
            return;
        }
        let mut inner = lock(&self.inner);
        if self.privacy_level() >= 1 {
            return;
        }
        let _ = upsert_device(&mut inner.local, key, matcher, ts_s);
        if upsert_device(&mut inner.merged, key, matcher, ts_s) {
            inner.dirty = true;
        }
    }

    /// Snapshot of only this node's own observations (served over `Read::DeviceLastSeen`).
    pub(crate) fn local_snapshot(&self) -> Vec<DeviceLastSeenRecord> {
        if self.privacy_level() >= 1 {
            return Vec::new();
        }
        let inner = lock(&self.inner);
        if self.privacy_level() >= 1 {
            return Vec::new();
        }
        inner.local.values().cloned().collect()
    }

    /// Merged last-seen timestamp (Unix seconds) for `key`; `None` at privacy level `>= 1`.
    pub(crate) fn merged_last_seen(&self, key: &str) -> Option<u64> {
        if self.privacy_level() >= 1 {
            return None;
        }
        let inner = lock(&self.inner);
        if self.privacy_level() >= 1 {
            return None;
        }
        inner
            .merged
            .get(key)
            .map(|r| r.last_seen)
            .filter(|&t| t > 0)
    }

    /// Full merged record for `key`; `None` at privacy level `>= 1`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn merged_record(&self, key: &str) -> Option<DeviceLastSeenRecord> {
        if self.privacy_level() >= 1 {
            return None;
        }
        let inner = lock(&self.inner);
        if self.privacy_level() >= 1 {
            return None;
        }
        inner.merged.get(key).cloned()
    }

    pub(crate) fn is_loaded(&self) -> bool {
        lock(&self.inner).loaded
    }

    /// Load persisted timestamps from `state.db` `meta` (safe on corrupt/missing data, CLU-004).
    pub(crate) fn load_from_state(&self, state: &State) {
        if self.privacy_level() >= 1 {
            let _ = state.meta_set(META_KEY, None);
            lock(&self.inner).loaded = true;
            return;
        }
        let raw = match state.meta_get(META_KEY) {
            Ok(Some(s)) if !s.is_empty() => Some(s),
            Ok(_) => None,
            Err(e) => {
                warn!("device_last_seen: failed to read persisted state: {e}");
                None
            }
        };
        let parsed: Vec<DeviceLastSeenRecord> = raw
            .and_then(|s| match serde_json::from_str(&s) {
                Ok(v) => Some(v),
                Err(e) => {
                    warn!("device_last_seen: ignoring corrupt persisted state: {e}");
                    None
                }
            })
            .unwrap_or_default();
        let mut inner = lock(&self.inner);
        let slots = inner.slots.newest().map(|(_, s)| Arc::clone(s));
        let slots = slots.unwrap_or_default();
        for rec in &parsed {
            let _ = merge_record_into(&mut inner.merged, rec);
        }
        let _ = migrate_and_prune(&mut inner.merged, &slots);
        inner.loaded = true;
    }

    /// Merge incoming snapshots into the primary view, ignoring/pruning keys not in `valid_keys`.
    pub(crate) fn merge_incoming(
        &self,
        incoming: &[DeviceLastSeenRecord],
        valid_keys: &HashSet<String>,
    ) -> bool {
        if self.privacy_level() >= 1 {
            return false;
        }
        let mut inner = lock(&self.inner);
        if self.privacy_level() >= 1 {
            return false;
        }
        let mut changed = false;
        for rec in incoming {
            if valid_keys.contains(&rec.device) {
                changed |= merge_record_into(&mut inner.merged, rec);
            }
        }
        let before = inner.merged.len();
        inner.merged.retain(|k, _| valid_keys.contains(k));
        if inner.merged.len() != before {
            changed = true;
        }
        if changed {
            inner.dirty = true;
        }
        changed
    }

    /// Flush dirty merged state to `state.db` `meta` at most once per [`FLUSH_EVERY`] (or always
    /// when `force` is true on shutdown). Never bumps `config_version`.
    pub(crate) fn maybe_flush(&self, state: &State, now_s: u64, force: bool) -> bool {
        let payload = {
            let inner = lock(&self.inner);
            if self.privacy_level() >= 1 {
                None
            } else if !inner.dirty
                || (!force
                    && inner.last_flush_s > 0
                    && now_s.saturating_sub(inner.last_flush_s) < FLUSH_EVERY.as_secs())
            {
                return false;
            } else {
                let rows: Vec<&DeviceLastSeenRecord> = inner.merged.values().collect();
                match serde_json::to_string(&rows) {
                    Ok(s) => Some(s),
                    Err(e) => {
                        warn!("device_last_seen: failed to serialize state: {e}");
                        return false;
                    }
                }
            }
        };
        if let Some(json) = payload {
            if let Err(e) = state.meta_set(META_KEY, Some(&json)) {
                warn!("device_last_seen: failed to persist state: {e}");
                return false;
            }
            let mut inner = lock(&self.inner);
            inner.dirty = false;
            inner.last_flush_s = now_s;
            true
        } else {
            let _ = state.meta_set(META_KEY, None);
            let mut inner = lock(&self.inner);
            inner.dirty = false;
            inner.last_flush_s = now_s;
            false
        }
    }
}

/// Off-hot-path telemetry sink feeding [`DeviceLastSeen`] from the aggregator thread.
pub(crate) struct DeviceSeenSink {
    store: Arc<DeviceLastSeen>,
    pipeline: Arc<crate::pipeline::Pipeline>,
}

impl DeviceSeenSink {
    pub(crate) fn new(
        store: Arc<DeviceLastSeen>,
        pipeline: Arc<crate::pipeline::Pipeline>,
    ) -> Self {
        Self { store, pipeline }
    }
}

impl Sink for DeviceSeenSink {
    fn record(&mut self, r: &Record) {
        let Record::Query(e, _, _) = r else {
            return;
        };
        if self.store.privacy_level() >= 1 || e.client_ref == 0 {
            return;
        }
        let ts_s = e.ts_us / 1_000_000;
        let (ip, mac) = if e.relayed() {
            (None, None)
        } else {
            let ip = decode_ip(e.client_ip);
            let mac = ip.and_then(|addr| {
                self.pipeline.neighbors.get(addr).or_else(|| {
                    let IpAddr::V4(v4) = addr else {
                        return None;
                    };
                    self.pipeline
                        .router_leases
                        .load()
                        .get(&v4)
                        .and_then(|l| parse_mac(&l.mac))
                        .or_else(|| {
                            self.pipeline
                                .dhcp_leases
                                .load()
                                .get(&v4)
                                .and_then(|l| parse_mac(&l.mac))
                        })
                })
            });
            (ip, mac)
        };
        self.store
            .record_query(ts_s, (e.client_ref, e.numbered), ip, mac);
    }
}

/// Run one primary merge round (plus first-time state load and rate-limited flush).
pub(crate) fn merge_once(
    sources: &crate::http::Sources,
    backend: &dyn wrendns_api::Backend,
    now_s: u64,
) {
    let cfg = sources.config.load();
    if cfg.telemetry.qlog.privacy_level >= 1 {
        sources
            .device_last_seen
            .reconfigure(&cfg, sources.auth.get().map(|a| a.state().as_ref()));
        return;
    }
    if let Some(auth) = sources.auth.get()
        && !sources.device_last_seen.is_loaded()
    {
        sources.device_last_seen.load_from_state(auth.state());
    }
    let incoming = backend.device_last_seen();
    let valid_keys: HashSet<String> = cfg.client.iter().map(device_key).collect();
    let _ = sources
        .device_last_seen
        .merge_incoming(&incoming, &valid_keys);
    if let Some(auth) = sources.auth.get() {
        let _ = sources
            .device_last_seen
            .maybe_flush(auth.state(), now_s, false);
    }
}

/// Flush pending last-seen updates on graceful shutdown (primary/standalone only).
pub(crate) fn flush_on_shutdown(sources: &crate::http::Sources) {
    if sources.cluster.as_ref().is_some_and(|c| !c.is_primary()) {
        return;
    }
    if let Some(auth) = sources.auth.get() {
        let _ =
            sources
                .device_last_seen
                .maybe_flush(auth.state(), crate::pipeline::unix_now(), true);
    }
}

/// Background loop on every node; merges from all reachable cluster members when this node is
/// primary (or standalone).
pub(crate) async fn run(
    sources: Arc<crate::http::Sources>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let local: wrendns_api::Shared = Arc::new(crate::api_backend::ApiBackend {
        src: Arc::clone(&sources),
    });
    let backend: wrendns_api::Shared = match &sources.cluster {
        Some(c) => Arc::new(crate::federated::Federated::new(
            local,
            Arc::clone(c),
            Arc::clone(&sources.cmdb),
        )),
        None => local,
    };
    let mut tick = tokio::time::interval(merge_interval());
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tick.tick() => {}
        }
        if sources.cluster.as_ref().is_some_and(|c| !c.is_primary()) {
            continue;
        }
        let (src, bk) = (Arc::clone(&sources), Arc::clone(&backend));
        let _ = tokio::task::spawn_blocking(move || {
            merge_once(&src, bk.as_ref(), crate::pipeline::unix_now());
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load_cfg(toml: &str) -> Config {
        wrendns_config::Loader::new()
            .toml_str("t.toml", toml)
            .env(Vec::<(String, String)>::new())
            .load()
            .expect("valid test config")
            .config
    }

    // REQ: DSC-919 (T31.10b, ADR-1118 point 2) — records per-device and per-matcher timestamps
    // for IP, CIDR, MAC, and single `id:` matchers while ignoring relayed IP/MAC claims.
    #[test]
    fn dsc_919_device_last_seen_tracks_device_and_matchers_and_respects_relayed() {
        let cfg = load_cfg(
            "[[client]]\nname = \"laptop\"\nid = \"dev_00000000000000000000000000000001\"\nmatch = [\"192.168.1.20\", \"192.168.1.0/24\", \"aa:bb:cc:dd:ee:ff\"]\n\
             [[client]]\nname = \"phone\"\nid = \"dev_00000000000000000000000000000002\"\nmatch = [\"id:phone-1\"]\n",
        );
        let store = DeviceLastSeen::new(&cfg);
        let laptop_id = "dev_00000000000000000000000000000001";
        let phone_id = "dev_00000000000000000000000000000002";

        store.record_query(
            1_000,
            (1, 0),
            Some("192.168.1.20".parse().unwrap()),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
        );
        let rec = store.merged_record(laptop_id).unwrap();
        assert_eq!(rec.last_seen, 1_000);
        assert_eq!(rec.matchers.get("192.168.1.20"), Some(&1_000));
        assert_eq!(rec.matchers.get("192.168.1.0/24"), Some(&1_000));
        assert_eq!(rec.matchers.get("aa:bb:cc:dd:ee:ff"), Some(&1_000));

        // Relayed query (ip=None, mac=None) still updates the unique `id:` matcher for phone.
        store.record_query(1_200, (2, 0), None, None);
        let phone = store.merged_record(phone_id).unwrap();
        assert_eq!(phone.last_seen, 1_200);
        assert_eq!(phone.matchers.get("id:phone-1"), Some(&1_200));

        // Relayed query for multi-matcher laptop updates device last_seen without guessing IP/MAC.
        store.record_query(1_300, (1, 0), None, None);
        let rec2 = store.merged_record(laptop_id).unwrap();
        assert_eq!(rec2.last_seen, 1_300);
        assert_eq!(rec2.matchers.get("192.168.1.20"), Some(&1_000));
    }

    // REQ: DSC-919 (T31.10b) — flushes at most once every 15 minutes unless forced on shutdown,
    // reloads cleanly, migrates legacy `name:<name>` entries to `id`, and never bumps config_version.
    #[test]
    fn dsc_919_device_last_seen_persists_and_flushes_at_most_every_15m() {
        let state = State::in_memory().unwrap();
        let before_ver = state.config_version().unwrap();
        let cfg_no_id = load_cfg("[[client]]\nname = \"nas\"\nmatch = [\"10.0.0.5\"]\n");
        let store = DeviceLastSeen::new(&cfg_no_id);

        store.note_local("name:nas", Some("10.0.0.5"), 1_000);
        assert!(store.maybe_flush(&state, 1_000, false), "first dirty flush");
        assert_eq!(state.config_version().unwrap(), before_ver);

        store.note_local("name:nas", Some("10.0.0.5"), 1_200);
        assert!(
            !store.maybe_flush(&state, 1_500, false),
            "suppressed within 15 minutes"
        );
        assert!(
            store.maybe_flush(&state, 1_900, false),
            "flushes after 15 minutes"
        );

        store.note_local("name:nas", Some("10.0.0.5"), 2_000);
        assert!(
            store.maybe_flush(&state, 2_010, true),
            "forced shutdown flush"
        );
        assert_eq!(state.config_version().unwrap(), before_ver);

        let cfg_with_id = load_cfg(
            "[[client]]\nname = \"nas\"\nid = \"dev_00000000000000000000000000000009\"\nmatch = [\"10.0.0.5\"]\n",
        );
        let reloaded = DeviceLastSeen::new(&cfg_with_id);
        reloaded.load_from_state(&state);
        let rec = reloaded
            .merged_record("dev_00000000000000000000000000000009")
            .unwrap();
        assert_eq!(rec.last_seen, 2_000);
        assert_eq!(rec.matchers.get("10.0.0.5"), Some(&2_000));
    }

    // REQ: DSC-919 — around a reload, a query counts for the device that asked it: the device's place
    // is read in the configuration that answered, whether the event comes before or after the change.
    #[test]
    fn dsc_919_a_query_counts_for_its_own_device_across_a_reload() {
        let tv = "[[client]]\nname = \"tv\"\nid = \"dev_00000000000000000000000000000001\"\nmatch = [\"10.0.0.7\"]\n";
        let nas = "[[client]]\nname = \"nas\"\nid = \"dev_00000000000000000000000000000002\"\nmatch = [\"10.0.0.8\"]\n";
        let (tv_id, nas_id) = (
            "dev_00000000000000000000000000000001",
            "dev_00000000000000000000000000000002",
        );
        let ip = |s: &str| Some(s.parse().unwrap());
        // The policy is swapped between `expect` and `reconfigure`: events of both sides are read at
        // each step.
        let store = DeviceLastSeen::new(&load_cfg(&format!("{tv}{nas}")));
        let swapped = load_cfg(&format!("{nas}{tv}"));
        store.expect(1, &swapped);
        store.record_query(10, (1, 0), ip("10.0.0.7"), None);
        assert_eq!(store.merged_last_seen(tv_id), Some(10));
        assert_eq!(store.merged_last_seen(nas_id), None);
        store.record_query(20, (1, 1), ip("10.0.0.8"), None);
        assert_eq!(store.merged_last_seen(nas_id), Some(20));
        store.reconfigure(&swapped, None);
        store.record_query(31, (1, 1), ip("10.0.0.8"), None);
        store.record_query(30, (1, 0), ip("10.0.0.7"), None);
        assert_eq!(store.merged_last_seen(tv_id), Some(30));
        assert_eq!(store.merged_last_seen(nas_id), Some(31));

        // A device that is gone, or is told apart in another way since, is not counted any more.
        let other = nas.replace("10.0.0.8", "10.0.0.9");
        let next = load_cfg(&other);
        store.expect(2, &next);
        store.reconfigure(&next, None);
        store.record_query(40, (2, 1), ip("10.0.0.7"), None);
        store.record_query(41, (1, 1), ip("10.0.0.8"), None);
        assert_eq!(store.merged_last_seen(tv_id), None);
        assert_eq!(store.merged_last_seen(nas_id), Some(31));
        // Nor one of a configuration that is too long ago, or of none.
        for n in 3..7 {
            store.expect(n, &next);
        }
        for n in [2, wrendns_telemetry::numbered::UNNUMBERED] {
            store.record_query(50, (1, n), ip("10.0.0.9"), None);
        }
        assert_eq!(store.merged_last_seen(nas_id), Some(31));
    }

    // REQ: DSC-919, ADR-102 (T31.10b) — privacy level >= 1 stops recording and clears both
    // in-memory and persisted timestamps.
    #[test]
    fn dsc_919_device_last_seen_clears_and_stops_at_privacy_level_1() {
        let state = State::in_memory().unwrap();
        let cfg0 = load_cfg(
            "[[client]]\nname = \"tv\"\nid = \"dev_00000000000000000000000000000003\"\nmatch = [\"10.0.0.7\"]\n",
        );
        let store = DeviceLastSeen::new(&cfg0);
        let id = "dev_00000000000000000000000000000003";
        store.record_query(500, (1, 0), Some("10.0.0.7".parse().unwrap()), None);
        assert!(store.maybe_flush(&state, 500, true));
        assert!(state.meta_get(META_KEY).unwrap().is_some());

        let cfg1 = load_cfg(
            "[telemetry.qlog]\nprivacy_level = 1\n\
             [[client]]\nname = \"tv\"\nid = \"dev_00000000000000000000000000000003\"\nmatch = [\"10.0.0.7\"]\n",
        );
        store.reconfigure(&cfg1, Some(&state));
        assert_eq!(store.local_snapshot(), []);
        assert_eq!(store.merged_last_seen(id), None);
        assert_eq!(state.meta_get(META_KEY).unwrap(), None);

        store.record_query(600, (1, 0), Some("10.0.0.7".parse().unwrap()), None);
        assert_eq!(store.local_snapshot(), []);
        assert_eq!(store.merged_last_seen(id), None);
    }
}
