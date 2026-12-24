// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918, DSC-004, API-901 (T38.11; ADR-1131 points 2 and 11; design
//! `docs/design/network-topology.md` sections 2.1 and 2.5) — bounded, in-memory network health
//! store on the node.
//!
//! Filled whenever discovery is on (even with `[cmdb_feed] enabled = false`), cleared when
//! discovery stops or privacy level rises to 2 or 3. Holds:
//! - per infrastructure device: presence across the last two poll rounds and CPU/memory/temperature;
//! - per port: latest operational state, speed, duplex, counters (populated by milestone B), and
//!   operational state-change timestamps within the last hour (capped at 16);
//! - per Wi-Fi client MAC: latest signal (dBm), channel, and roam timestamps within the last
//!   24 hours (capped at 16).
//!
//! Holds **no place**: no AP MAC, AP name, SSID, or port label is stored or exposed. Roam
//! detection compares an opaque per-store keyed 64-bit hash (`blake3::keyed_hash`) that is
//! re-randomized whenever the store is cleared. Lost on restart. Never on the DNS path (CLU-004).

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{Mutex, PoisonError};

use wrendns_api::observations_api::{
    DiscoveryHealthResponse, LiveDeviceHealth, LivePortHealth, LiveWifiHealth, ObservationLive,
};

use crate::cmdb::model::SourceId;
use crate::cmdb::privacy::{is_port_id, scoped_value, source_label};
use crate::cmdb::view::shown;

/// Maximum infrastructure devices tracked in the health store.
pub(crate) const HEALTH_MAX_DEVICES: usize = 256;
/// Maximum ports tracked per infrastructure device.
pub(crate) const HEALTH_MAX_PORTS_PER_DEVICE: usize = 128;
/// Maximum ports tracked across all devices.
pub(crate) const HEALTH_MAX_PORTS: usize = 4_096;
/// Maximum Wi-Fi client MACs tracked.
pub(crate) const HEALTH_MAX_WIFI_CLIENTS: usize = 4_096;
/// Rolling window for port operational state changes (1 hour).
pub(crate) const PORT_CHANGE_WINDOW_SECS: u64 = 3_600;
/// Rolling window for Wi-Fi access point changes (24 hours).
pub(crate) const WIFI_ROAM_WINDOW_SECS: u64 = 86_400;
/// Maximum state-change timestamps kept per port.
pub(crate) const MAX_STATE_CHANGES_PER_PORT: usize = 16;
/// Maximum roam timestamps kept per Wi-Fi client.
pub(crate) const MAX_ROAMS_PER_WIFI: usize = 16;
/// Port state changes within 1 hour that mark a port as flapping.
pub(crate) const FLAPPING_THRESHOLD_1H: usize = 3;
/// Wi-Fi signal strength at or below this threshold (dBm) counts as weak.
pub(crate) const WEAK_SIGNAL_THRESHOLD_DBM: i16 = -75;

const NO_SIGNAL: i16 = i16::MIN;
const NO_CHANNEL: u16 = 0;

/// One infrastructure device sample produced by a poll round.
#[derive(Debug, Clone, Default)]
pub(crate) struct HealthDeviceSample {
    pub(crate) device_id: String,
    pub(crate) cpu_pct: Option<f32>,
    pub(crate) mem_pct: Option<f32>,
    pub(crate) temp_c: Option<f32>,
}

/// One port sample produced by a poll round.
#[derive(Debug, Clone, Default)]
pub(crate) struct HealthPortSample {
    pub(crate) device_id: String,
    pub(crate) port_id: String,
    pub(crate) oper: Option<&'static str>,
    pub(crate) speed_mbps: Option<u64>,
    pub(crate) full_duplex: Option<bool>,
}

/// One Wi-Fi client sample read from UniFi `stat/sta`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct HealthWifiSample {
    pub(crate) mac: [u8; 6],
    /// Used only to compute an ephemeral keyed tag for roam detection; never stored.
    pub(crate) ap_mac: Option<[u8; 6]>,
    pub(crate) signal_dbm: Option<i16>,
    pub(crate) channel: Option<u16>,
}

/// Compact operational state enum (1 byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
enum OperState {
    #[default]
    Unknown = 0,
    Up = 1,
    Down = 2,
    Testing = 3,
    Dormant = 4,
    NotPresent = 5,
    LowerLayerDown = 6,
}

impl OperState {
    fn from_word(word: Option<&str>) -> Self {
        match word {
            Some("up") => Self::Up,
            Some("down") => Self::Down,
            Some("testing") => Self::Testing,
            Some("dormant") => Self::Dormant,
            Some("notPresent" | "not_present") => Self::NotPresent,
            Some("lowerLayerDown" | "lower_layer_down") => Self::LowerLayerDown,
            _ => Self::Unknown,
        }
    }

    const fn as_word(self) -> Option<&'static str> {
        match self {
            Self::Unknown => None,
            Self::Up => Some("up"),
            Self::Down => Some("down"),
            Self::Testing => Some("testing"),
            Self::Dormant => Some("dormant"),
            Self::NotPresent => Some("notPresent"),
            Self::LowerLayerDown => Some("lowerLayerDown"),
        }
    }
}

/// Compact duplex state (1 byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
enum DuplexState {
    #[default]
    Unknown = 0,
    Half = 1,
    Full = 2,
}

impl DuplexState {
    const fn from_opt(full_duplex: Option<bool>) -> Self {
        match full_duplex {
            Some(true) => Self::Full,
            Some(false) => Self::Half,
            None => Self::Unknown,
        }
    }

    const fn as_opt(self) -> Option<bool> {
        match self {
            Self::Unknown => None,
            Self::Half => Some(false),
            Self::Full => Some(true),
        }
    }
}

/// Compact numeric port key avoiding heap strings for `if<u32>` and `port<u32>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum PortKey {
    If(u32),
    Port(u32),
    Other(Box<str>),
}

impl PortKey {
    fn parse(raw: &str) -> Self {
        if let Some(d) = raw.strip_prefix("if")
            && !d.is_empty()
            && d.bytes().all(|b| b.is_ascii_digit())
            && let Ok(n) = d.parse::<u32>()
        {
            return Self::If(n);
        }
        if let Some(d) = raw.strip_prefix("port")
            && !d.is_empty()
            && d.bytes().all(|b| b.is_ascii_digit())
            && let Ok(n) = d.parse::<u32>()
        {
            return Self::Port(n);
        }
        Self::Other(raw.into())
    }

    fn format_for_level(&self, level: u8) -> String {
        match self {
            Self::If(n) => format!("if{n}"),
            Self::Port(n) => format!("port{n}"),
            Self::Other(s) => {
                if is_port_id(s) || level == 0 {
                    s.as_ref().to_owned()
                } else {
                    shown(s, level)
                }
            }
        }
    }

    fn heap_bytes(&self) -> usize {
        match self {
            Self::If(_) | Self::Port(_) => 0,
            Self::Other(s) => s.len(),
        }
    }
}

/// Reserved for milestone B rate/error counters (8 bytes when `None`).
#[derive(Debug, Clone, Copy, Default)]
struct PortCounters {
    rx_bps: u64,
    tx_bps: u64,
    rx_errors: u64,
    tx_errors: u64,
}

/// Fixed 16-slot ring of port state-change ages in seconds relative to `last_seen_unix`.
#[derive(Debug, Clone, Copy, Default)]
struct Ring16U16 {
    len: u8,
    ages: [u16; MAX_STATE_CHANGES_PER_PORT],
}

impl Ring16U16 {
    fn advance(&mut self, delta: u64) {
        let mut kept = [0u16; MAX_STATE_CHANGES_PER_PORT];
        let mut out = 0usize;
        let count = usize::from(self.len).min(MAX_STATE_CHANGES_PER_PORT);
        for age in self.ages.iter().take(count) {
            let next = u64::from(*age).saturating_add(delta);
            if next <= PORT_CHANGE_WINDOW_SECS
                && let Ok(v) = u16::try_from(next)
                && let Some(slot) = kept.get_mut(out)
            {
                *slot = v;
                out = out.saturating_add(1);
            }
        }
        self.ages = kept;
        self.len = u8::try_from(out).unwrap_or(u8::MAX);
    }

    fn push_now(&mut self) {
        let count = usize::from(self.len).min(MAX_STATE_CHANGES_PER_PORT);
        if count < MAX_STATE_CHANGES_PER_PORT {
            if let Some(slot) = self.ages.get_mut(count) {
                *slot = 0;
                self.len = self.len.saturating_add(1);
            }
            return;
        }
        let mut next = [0u16; MAX_STATE_CHANGES_PER_PORT];
        for (dst, src) in next.iter_mut().zip(self.ages.iter().skip(1)) {
            *dst = *src;
        }
        if let Some(last) = next.last_mut() {
            *last = 0;
        }
        self.ages = next;
        self.len = u8::try_from(MAX_STATE_CHANGES_PER_PORT).unwrap_or(16);
    }

    fn count_within(&self, delta: u64) -> usize {
        let count = usize::from(self.len).min(MAX_STATE_CHANGES_PER_PORT);
        self.ages
            .iter()
            .take(count)
            .filter(|age| u64::from(**age).saturating_add(delta) <= PORT_CHANGE_WINDOW_SECS)
            .count()
    }
}

/// Fixed 16-slot ring of Wi-Fi roam ages stored as little-endian 24-bit seconds (0..=16,777,215 s).
#[derive(Debug, Clone, Copy, Default)]
struct Ring16U24 {
    len: u8,
    ages: [[u8; 3]; MAX_ROAMS_PER_WIFI],
}

impl Ring16U24 {
    const fn decode(b: [u8; 3]) -> u64 {
        let [b0, b1, b2] = b;
        u64::from_le_bytes([b0, b1, b2, 0, 0, 0, 0, 0])
    }

    fn encode(v: u64) -> Option<[u8; 3]> {
        if v > 0x00ff_ffff {
            return None;
        }
        let bytes = v.to_le_bytes();
        Some([
            bytes.first().copied().unwrap_or(0),
            bytes.get(1).copied().unwrap_or(0),
            bytes.get(2).copied().unwrap_or(0),
        ])
    }

    fn advance(&mut self, delta: u64) {
        let mut kept = [[0u8; 3]; MAX_ROAMS_PER_WIFI];
        let mut out = 0usize;
        let count = usize::from(self.len).min(MAX_ROAMS_PER_WIFI);
        for raw in self.ages.iter().take(count) {
            let next = Self::decode(*raw).saturating_add(delta);
            if next <= WIFI_ROAM_WINDOW_SECS
                && let Some(enc) = Self::encode(next)
                && let Some(slot) = kept.get_mut(out)
            {
                *slot = enc;
                out = out.saturating_add(1);
            }
        }
        self.ages = kept;
        self.len = u8::try_from(out).unwrap_or(u8::MAX);
    }

    fn push_now(&mut self) {
        let count = usize::from(self.len).min(MAX_ROAMS_PER_WIFI);
        if count < MAX_ROAMS_PER_WIFI {
            if let Some(slot) = self.ages.get_mut(count) {
                *slot = [0; 3];
                self.len = self.len.saturating_add(1);
            }
            return;
        }
        let mut next = [[0u8; 3]; MAX_ROAMS_PER_WIFI];
        for (dst, src) in next.iter_mut().zip(self.ages.iter().skip(1)) {
            *dst = *src;
        }
        if let Some(last) = next.last_mut() {
            *last = [0; 3];
        }
        self.ages = next;
        self.len = u8::try_from(MAX_ROAMS_PER_WIFI).unwrap_or(16);
    }

    fn count_within(&self, delta: u64) -> usize {
        let count = usize::from(self.len).min(MAX_ROAMS_PER_WIFI);
        self.ages
            .iter()
            .take(count)
            .filter(|raw| Self::decode(**raw).saturating_add(delta) <= WIFI_ROAM_WINDOW_SECS)
            .count()
    }
}

#[derive(Debug, Default)]
struct PortEntry {
    counters: Option<Box<PortCounters>>,
    changes: Option<Box<Ring16U16>>,
    speed_mbps: u32,
    last_seen_unix: u32,
    oper: OperState,
    duplex: DuplexState,
}

#[derive(Debug)]
struct WifiEntry {
    last_ap_tag: Option<NonZeroU64>,
    roams: Option<Box<Ring16U24>>,
    last_seen_unix: u32,
    signal_dbm: i16,
    channel: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DeviceSlotKey {
    source_key: String,
    device_id: String,
}

#[derive(Debug)]
struct DeviceEntry {
    source: SourceId,
    device_id: String,
    last_seen_unix: u64,
    present_rounds: [bool; 2],
    rounds_seen: u8,
    cpu_pct: Option<f32>,
    mem_pct: Option<f32>,
    temp_c: Option<f32>,
    ports: BTreeMap<PortKey, PortEntry>,
}

struct Inner {
    epoch_unix: u64,
    ap_tag_key: [u8; 32],
    devices: BTreeMap<DeviceSlotKey, DeviceEntry>,
    total_ports: usize,
    wifi: BTreeMap<[u8; 6], WifiEntry>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            epoch_unix: 0,
            ap_tag_key: rand::random(),
            devices: BTreeMap::new(),
            total_ports: 0,
            wifi: BTreeMap::new(),
        }
    }
}

impl Inner {
    fn ensure_epoch(&mut self, at: u64) {
        if self.epoch_unix == 0
            && self.devices.is_empty()
            && self.wifi.is_empty()
            && u32::try_from(at).is_err()
        {
            self.epoch_unix = at;
        }
    }

    fn to_rel(&self, at: u64) -> u32 {
        u32::try_from(at.saturating_sub(self.epoch_unix)).unwrap_or(u32::MAX)
    }

    fn to_abs(&self, rel: u32) -> u64 {
        self.epoch_unix.saturating_add(u64::from(rel))
    }

    fn tag_ap(&self, ap_mac: [u8; 6]) -> NonZeroU64 {
        let digest = blake3::keyed_hash(&self.ap_tag_key, &ap_mac);
        let bytes = digest.as_bytes();
        let raw = u64::from_le_bytes([
            bytes.first().copied().unwrap_or(0),
            bytes.get(1).copied().unwrap_or(0),
            bytes.get(2).copied().unwrap_or(0),
            bytes.get(3).copied().unwrap_or(0),
            bytes.get(4).copied().unwrap_or(0),
            bytes.get(5).copied().unwrap_or(0),
            bytes.get(6).copied().unwrap_or(0),
            bytes.get(7).copied().unwrap_or(0),
        ]);
        NonZeroU64::new(raw | 1).unwrap_or(NonZeroU64::MIN)
    }

    fn clear(&mut self) {
        self.epoch_unix = 0;
        self.ap_tag_key = rand::random();
        self.devices.clear();
        self.total_ports = 0;
        self.wifi.clear();
    }

    fn estimated_bytes(&self) -> usize {
        // Conservative BTreeMap slot overhead per entry (node header + child pointer amortization).
        const BTREE_OVERHEAD: usize = 20;
        let mut total = std::mem::size_of::<Self>();
        for (k, d) in &self.devices {
            total = total
                .saturating_add(std::mem::size_of::<DeviceSlotKey>())
                .saturating_add(std::mem::size_of::<DeviceEntry>())
                .saturating_add(BTREE_OVERHEAD)
                .saturating_add(k.source_key.capacity())
                .saturating_add(k.device_id.capacity())
                .saturating_add(d.source.kind.capacity())
                .saturating_add(d.source.instance.as_ref().map_or(0, String::capacity))
                .saturating_add(d.source.feed.as_ref().map_or(0, String::capacity))
                .saturating_add(d.device_id.capacity());
            for (pk, pe) in &d.ports {
                total = total
                    .saturating_add(std::mem::size_of::<PortKey>())
                    .saturating_add(std::mem::size_of::<PortEntry>())
                    .saturating_add(BTREE_OVERHEAD)
                    .saturating_add(pk.heap_bytes());
                if pe.counters.is_some() {
                    total = total.saturating_add(std::mem::size_of::<PortCounters>());
                }
                if pe.changes.is_some() {
                    total = total.saturating_add(std::mem::size_of::<Ring16U16>());
                }
            }
        }
        for we in self.wifi.values() {
            total = total
                .saturating_add(std::mem::size_of::<[u8; 6]>())
                .saturating_add(std::mem::size_of::<WifiEntry>())
                .saturating_add(BTREE_OVERHEAD);
            if we.roams.is_some() {
                total = total.saturating_add(std::mem::size_of::<Ring16U24>());
            }
        }
        total
    }

    fn build_lists(
        &self,
        level: u8,
        now: u64,
    ) -> (
        Vec<LiveDeviceHealth>,
        Vec<LivePortHealth>,
        Vec<LiveWifiHealth>,
    ) {
        if level >= 2 {
            return (Vec::new(), Vec::new(), Vec::new());
        }
        let mut devices = Vec::with_capacity(self.devices.len());
        let mut ports = Vec::with_capacity(self.total_ports);
        for d in self.devices.values() {
            let src_label = source_label(&d.source, level);
            let raw_dev_key = format!("{}|{}", d.source.key(), d.device_id);
            let dev_key = scoped_value(&d.source, &raw_dev_key, level);
            let [prev, last] = d.present_rounds;
            let offline = d.rounds_seen >= 2 && !prev && !last;
            devices.push(LiveDeviceHealth {
                source: src_label.clone(),
                device_key: dev_key.clone(),
                last_seen_unix: d.last_seen_unix,
                present_rounds: d.present_rounds,
                rounds_seen: d.rounds_seen,
                offline,
                cpu_pct: d.cpu_pct,
                mem_pct: d.mem_pct,
                temp_c: d.temp_c,
            });
            for (pk, pe) in &d.ports {
                let port_last_seen = self.to_abs(pe.last_seen_unix);
                let delta = now.saturating_sub(port_last_seen);
                let changes = pe.changes.as_ref().map_or(0, |r| r.count_within(delta));
                let flapping = changes >= FLAPPING_THRESHOLD_1H;
                let (rx_bps, tx_bps, rx_errors, tx_errors) = match pe.counters.as_deref() {
                    Some(c) => (
                        Some(c.rx_bps),
                        Some(c.tx_bps),
                        Some(c.rx_errors),
                        Some(c.tx_errors),
                    ),
                    None => (None, None, None, None),
                };
                ports.push(LivePortHealth {
                    source: src_label.clone(),
                    device_key: dev_key.clone(),
                    port_id: pk.format_for_level(level),
                    oper: pe.oper.as_word().map(str::to_owned),
                    speed_mbps: (pe.speed_mbps > 0).then_some(u64::from(pe.speed_mbps)),
                    full_duplex: pe.duplex.as_opt(),
                    rx_bps,
                    tx_bps,
                    rx_errors,
                    tx_errors,
                    state_changes_1h: u16::try_from(changes).unwrap_or(u16::MAX),
                    flapping,
                    last_seen_unix: port_last_seen,
                });
            }
        }
        let mut wifi = Vec::with_capacity(self.wifi.len());
        for (mac, we) in &self.wifi {
            let last_seen = self.to_abs(we.last_seen_unix);
            let delta = now.saturating_sub(last_seen);
            let roams = we.roams.as_ref().map_or(0, |r| r.count_within(delta));
            wifi.push(LiveWifiHealth {
                mac: fmt_mac(*mac),
                signal_dbm: (we.signal_dbm != NO_SIGNAL).then_some(we.signal_dbm),
                channel: (we.channel != NO_CHANNEL).then_some(we.channel),
                roams_24h: u16::try_from(roams).unwrap_or(u16::MAX),
                last_seen_unix: last_seen,
            });
        }
        (devices, ports, wifi)
    }
}

fn fmt_mac(octets: [u8; 6]) -> String {
    let [o0, o1, o2, o3, o4, o5] = octets;
    format!("{o0:02x}:{o1:02x}:{o2:02x}:{o3:02x}:{o4:02x}:{o5:02x}")
}

/// Thread-safe, bounded, in-memory network health store (T38.11).
#[derive(Default)]
pub(crate) struct HealthStore {
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for HealthStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HealthStore")
    }
}

impl HealthStore {
    /// Records one successful poll round for `source`.
    ///
    /// Existing devices belonging to `source` that are absent from `devices` shift `[last, false]`
    /// so two consecutive misses mark them offline.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn record_source_poll(
        &self,
        source: &SourceId,
        devices: &[HealthDeviceSample],
        ports: &[HealthPortSample],
        at: u64,
    ) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.ensure_epoch(at);
        let rel_at = g.to_rel(at);
        let source_key = source.key();
        let seen_ids: std::collections::BTreeSet<&str> =
            devices.iter().map(|d| d.device_id.as_str()).collect();
        for (k, d) in &mut g.devices {
            if k.source_key == source_key && !seen_ids.contains(k.device_id.as_str()) {
                let [_, last] = d.present_rounds;
                d.present_rounds = [last, false];
                d.rounds_seen = d.rounds_seen.saturating_add(1).min(2);
            }
        }
        for sample in devices {
            let key = DeviceSlotKey {
                source_key: source_key.clone(),
                device_id: sample.device_id.clone(),
            };
            if let Some(d) = g.devices.get_mut(&key) {
                let [_, last] = d.present_rounds;
                d.present_rounds = [last, true];
                d.rounds_seen = d.rounds_seen.saturating_add(1).min(2);
                d.last_seen_unix = at;
                d.cpu_pct = sample.cpu_pct;
                d.mem_pct = sample.mem_pct;
                d.temp_c = sample.temp_c;
            } else if g.devices.len() < HEALTH_MAX_DEVICES {
                g.devices.insert(
                    key,
                    DeviceEntry {
                        source: source.clone(),
                        device_id: sample.device_id.clone(),
                        last_seen_unix: at,
                        present_rounds: [false, true],
                        rounds_seen: 1,
                        cpu_pct: sample.cpu_pct,
                        mem_pct: sample.mem_pct,
                        temp_c: sample.temp_c,
                        ports: BTreeMap::new(),
                    },
                );
            }
        }
        let epoch = g.epoch_unix;
        let mut total_ports = g.total_ports;
        for ps in ports {
            let key = DeviceSlotKey {
                source_key: source_key.clone(),
                device_id: ps.device_id.clone(),
            };
            let Some(dev) = g.devices.get_mut(&key) else {
                continue;
            };
            let pk = PortKey::parse(&ps.port_id);
            let new_oper = OperState::from_word(ps.oper);
            let new_duplex = DuplexState::from_opt(ps.full_duplex);
            let new_speed = ps
                .speed_mbps
                .and_then(|s| u32::try_from(s).ok())
                .unwrap_or(0);
            if let Some(pe) = dev.ports.get_mut(&pk) {
                let prev_seen = epoch.saturating_add(u64::from(pe.last_seen_unix));
                let delta = at.saturating_sub(prev_seen);
                if let Some(ring) = pe.changes.as_mut() {
                    ring.advance(delta);
                    if ring.len == 0 {
                        pe.changes = None;
                    }
                }
                if pe.oper != OperState::Unknown
                    && new_oper != OperState::Unknown
                    && pe.oper != new_oper
                {
                    let ring = pe
                        .changes
                        .get_or_insert_with(|| Box::new(Ring16U16::default()));
                    ring.push_now();
                }
                if new_oper != OperState::Unknown {
                    pe.oper = new_oper;
                }
                if new_speed > 0 {
                    pe.speed_mbps = new_speed;
                }
                if new_duplex != DuplexState::Unknown {
                    pe.duplex = new_duplex;
                }
                if at >= prev_seen {
                    pe.last_seen_unix = rel_at;
                }
            } else if dev.ports.len() < HEALTH_MAX_PORTS_PER_DEVICE
                && total_ports < HEALTH_MAX_PORTS
            {
                dev.ports.insert(
                    pk,
                    PortEntry {
                        counters: None,
                        changes: None,
                        speed_mbps: new_speed,
                        last_seen_unix: rel_at,
                        oper: new_oper,
                        duplex: new_duplex,
                    },
                );
                total_ports = total_ports.saturating_add(1);
            }
        }
        g.total_ports = total_ports;
    }

    /// Records a failed poll for `source`, shifting `[last, false]` for all its devices.
    ///
    /// If `default_device_id` is supplied and `source` has no entries yet (under the cap), creates
    /// one with `[false, false]` and `rounds_seen = 1`.
    pub(crate) fn record_source_poll_failed(
        &self,
        source: &SourceId,
        default_device_id: Option<&str>,
        at: u64,
    ) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.ensure_epoch(at);
        let source_key = source.key();
        let mut found = false;
        for (k, d) in &mut g.devices {
            if k.source_key == source_key {
                let [_, last] = d.present_rounds;
                d.present_rounds = [last, false];
                d.rounds_seen = d.rounds_seen.saturating_add(1).min(2);
                found = true;
            }
        }
        if !found
            && let Some(dev_id) = default_device_id
            && g.devices.len() < HEALTH_MAX_DEVICES
        {
            let key = DeviceSlotKey {
                source_key,
                device_id: dev_id.to_owned(),
            };
            g.devices.insert(
                key,
                DeviceEntry {
                    source: source.clone(),
                    device_id: dev_id.to_owned(),
                    last_seen_unix: 0,
                    present_rounds: [false, false],
                    rounds_seen: 1,
                    cpu_pct: None,
                    mem_pct: None,
                    temp_c: None,
                    ports: BTreeMap::new(),
                },
            );
        }
    }

    /// Records Wi-Fi client radio health samples without storing AP MAC, AP name, SSID, or place.
    pub(crate) fn record_wifi_samples(&self, samples: &[HealthWifiSample], at: u64) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.ensure_epoch(at);
        let rel_at = g.to_rel(at);
        let epoch = g.epoch_unix;
        for s in samples {
            let new_tag = s.ap_mac.map(|m| g.tag_ap(m));
            let sig = s.signal_dbm.unwrap_or(NO_SIGNAL);
            let ch = s.channel.unwrap_or(NO_CHANNEL);
            if let Some(we) = g.wifi.get_mut(&s.mac) {
                let prev_seen = epoch.saturating_add(u64::from(we.last_seen_unix));
                let delta = at.saturating_sub(prev_seen);
                if let Some(ring) = we.roams.as_mut() {
                    ring.advance(delta);
                    if ring.len == 0 {
                        we.roams = None;
                    }
                }
                if let (Some(old), Some(new)) = (we.last_ap_tag, new_tag)
                    && old != new
                {
                    let ring = we
                        .roams
                        .get_or_insert_with(|| Box::new(Ring16U24::default()));
                    ring.push_now();
                }
                if new_tag.is_some() {
                    we.last_ap_tag = new_tag;
                }
                if sig != NO_SIGNAL {
                    we.signal_dbm = sig;
                }
                if ch != NO_CHANNEL {
                    we.channel = ch;
                }
                if at >= prev_seen {
                    we.last_seen_unix = rel_at;
                }
            } else {
                g.wifi.insert(
                    s.mac,
                    WifiEntry {
                        last_ap_tag: new_tag,
                        roams: None,
                        last_seen_unix: rel_at,
                        signal_dbm: sig,
                        channel: ch,
                    },
                );
            }
        }
        // Deterministically cap at HEALTH_MAX_WIFI_CLIENTS: oldest `last_seen`, then highest MAC.
        if g.wifi.len() > HEALTH_MAX_WIFI_CLIENTS {
            let excess = g.wifi.len().saturating_sub(HEALTH_MAX_WIFI_CLIENTS);
            let mut order: Vec<(u32, std::cmp::Reverse<[u8; 6]>, [u8; 6])> = g
                .wifi
                .iter()
                .map(|(mac, we)| (we.last_seen_unix, std::cmp::Reverse(*mac), *mac))
                .collect();
            order.sort_unstable();
            for (_, _, mac) in order.into_iter().take(excess) {
                g.wifi.remove(&mac);
            }
        }
    }

    /// Removes all devices and ports belonging to `source`.
    pub(crate) fn remove_source(&self, source: &SourceId) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let source_key = source.key();
        let mut removed_ports = 0usize;
        g.devices.retain(|k, d| {
            if k.source_key == source_key {
                removed_ports = removed_ports.saturating_add(d.ports.len());
                false
            } else {
                true
            }
        });
        g.total_ports = g.total_ports.saturating_sub(removed_ports);
    }

    /// Clears every entry and re-randomizes the ephemeral AP-tagging key.
    pub(crate) fn clear(&self) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.clear();
    }

    /// Conservative estimate of heap and struct bytes occupied by the store.
    #[cfg(test)]
    pub(crate) fn estimated_bytes(&self) -> usize {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.estimated_bytes()
    }

    /// Builds `GET /api/v1/observations/live` from the store (empty at privacy level >= 2).
    pub(crate) fn snapshot_live(
        &self,
        producer: String,
        epoch: String,
        level: u8,
        now: u64,
    ) -> ObservationLive {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let (devices, ports, wifi) = g.build_lists(level, now);
        ObservationLive {
            producer,
            epoch,
            privacy_level: level,
            at_unix: now,
            devices,
            ports,
            wifi,
        }
    }

    /// Builds `GET /api/v1/discovery/health` from the store (empty when disabled or level >= 2).
    pub(crate) fn snapshot_discovery(
        &self,
        enabled: bool,
        node: Option<String>,
        level: u8,
        now: u64,
    ) -> DiscoveryHealthResponse {
        if !enabled || level >= 2 {
            return DiscoveryHealthResponse {
                enabled,
                privacy_level: level,
                node,
                at_unix: now,
                ..DiscoveryHealthResponse::default()
            };
        }
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let est = u64::try_from(g.estimated_bytes()).unwrap_or(u64::MAX);
        let (devices, ports, wifi) = g.build_lists(level, now);
        let offline_devices = devices.iter().filter(|d| d.offline).count();
        let flapping_ports = ports.iter().filter(|p| p.flapping).count();
        let weak_signal_count = wifi
            .iter()
            .filter(|w| w.signal_dbm.is_some_and(|s| s <= WEAK_SIGNAL_THRESHOLD_DBM))
            .count();
        let roaming_wifi_count = wifi.iter().filter(|w| w.roams_24h > 0).count();
        DiscoveryHealthResponse {
            enabled,
            privacy_level: level,
            node,
            at_unix: now,
            estimated_bytes: est,
            device_count: u32::try_from(devices.len()).unwrap_or(u32::MAX),
            offline_devices: u32::try_from(offline_devices).unwrap_or(u32::MAX),
            port_count: u32::try_from(ports.len()).unwrap_or(u32::MAX),
            flapping_ports: u32::try_from(flapping_ports).unwrap_or(u32::MAX),
            wifi_count: u32::try_from(wifi.len()).unwrap_or(u32::MAX),
            weak_signal_count: u32::try_from(weak_signal_count).unwrap_or(u32::MAX),
            roaming_wifi_count: u32::try_from(roaming_wifi_count).unwrap_or(u32::MAX),
            devices,
            ports,
            wifi,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(i: u32) -> [u8; 6] {
        let b = i.to_be_bytes();
        [
            0x02,
            0x00,
            b.first().copied().unwrap_or(0),
            b.get(1).copied().unwrap_or(0),
            b.get(2).copied().unwrap_or(0),
            b.get(3).copied().unwrap_or(0),
        ]
    }

    #[test]
    fn dsc_918_t38_11_two_round_presence_and_recovery() {
        let store = HealthStore::default();
        let src = SourceId::named("snmp", "sw-core");
        let dev = [HealthDeviceSample {
            device_id: "device".to_owned(),
            cpu_pct: Some(25.0),
            mem_pct: Some(50.0),
            temp_c: Some(42.0),
        }];
        // Round 1: present -> [false, true], rounds_seen 1, not offline.
        store.record_source_poll(&src, &dev, &[], 1_000);
        let s = store.snapshot_discovery(true, None, 0, 1_000);
        assert_eq!(s.devices.len(), 1);
        assert_eq!(
            s.devices.first().map(|d| d.present_rounds),
            Some([false, true])
        );
        assert_eq!(s.devices.first().map(|d| d.offline), Some(false));

        // Round 2: missed -> [true, false], rounds_seen 2, still not offline.
        store.record_source_poll_failed(&src, Some("device"), 1_300);
        let s = store.snapshot_discovery(true, None, 0, 1_300);
        assert_eq!(
            s.devices.first().map(|d| d.present_rounds),
            Some([true, false])
        );
        assert_eq!(s.devices.first().map(|d| d.offline), Some(false));

        // Round 3: missed again -> [false, false], offline = true.
        store.record_source_poll_failed(&src, Some("device"), 1_600);
        let s = store.snapshot_discovery(true, None, 0, 1_600);
        assert_eq!(
            s.devices.first().map(|d| d.present_rounds),
            Some([false, false])
        );
        assert_eq!(s.devices.first().map(|d| d.offline), Some(true));
        assert_eq!(s.offline_devices, 1);

        // Round 4: recovered -> [false, true], offline = false.
        store.record_source_poll(&src, &dev, &[], 1_900);
        let s = store.snapshot_discovery(true, None, 0, 1_900);
        assert_eq!(
            s.devices.first().map(|d| d.present_rounds),
            Some([false, true])
        );
        assert_eq!(s.devices.first().map(|d| d.offline), Some(false));
        assert_eq!(s.offline_devices, 0);
    }

    #[test]
    fn dsc_918_t38_11_port_state_changes_1h_window_and_flapping() {
        let store = HealthStore::default();
        let src = SourceId::named("snmp", "sw-edge");
        let dev = [HealthDeviceSample {
            device_id: "device".to_owned(),
            ..HealthDeviceSample::default()
        }];
        let states = ["up", "down", "up", "down"];
        for (i, st) in states.iter().enumerate() {
            let t = 10_000u64.saturating_add((i as u64).saturating_mul(60));
            let ports = [HealthPortSample {
                device_id: "device".to_owned(),
                port_id: "if1".to_owned(),
                oper: Some(st),
                speed_mbps: Some(1_000),
                full_duplex: Some(true),
            }];
            store.record_source_poll(&src, &dev, &ports, t);
        }
        let s = store.snapshot_discovery(true, None, 0, 10_200);
        assert_eq!(s.ports.first().map(|p| p.state_changes_1h), Some(3));
        assert_eq!(s.ports.first().map(|p| p.flapping), Some(true));
        assert_eq!(s.flapping_ports, 1);

        // After 1 hour past the first transition (10_060 + 3_601 = 13_661), only 2 remain.
        let s = store.snapshot_discovery(true, None, 0, 13_661);
        assert_eq!(s.ports.first().map(|p| p.state_changes_1h), Some(2));
        assert_eq!(s.ports.first().map(|p| p.flapping), Some(false));

        // After 1 hour past the last transition (10_180 + 3_601 = 13_781), 0 remain.
        let s = store.snapshot_discovery(true, None, 0, 13_781);
        assert_eq!(s.ports.first().map(|p| p.state_changes_1h), Some(0));
    }

    #[test]
    fn dsc_918_t38_11_wifi_signal_channel_roams_24h_and_no_place_stored() {
        let store = HealthStore::default();
        let client = mac(1);
        let ap_a = mac(0xaa_01);
        let ap_b = mac(0xaa_02);
        store.record_wifi_samples(
            &[HealthWifiSample {
                mac: client,
                ap_mac: Some(ap_a),
                signal_dbm: Some(-60),
                channel: Some(36),
            }],
            100_000,
        );
        store.record_wifi_samples(
            &[HealthWifiSample {
                mac: client,
                ap_mac: Some(ap_b),
                signal_dbm: Some(-78),
                channel: Some(149),
            }],
            100_300,
        );
        let s = store.snapshot_discovery(true, None, 0, 100_300);
        assert_eq!(s.wifi_count, 1);
        assert_eq!(s.weak_signal_count, 1);
        assert_eq!(s.roaming_wifi_count, 1);
        let row = s.wifi.first();
        assert_eq!(row.and_then(|w| w.signal_dbm), Some(-78));
        assert_eq!(row.and_then(|w| w.channel), Some(149));
        assert_eq!(row.map(|w| w.roams_24h), Some(1));
        let json = serde_json::to_string(&s).unwrap_or_default();
        assert!(!json.contains(&fmt_mac(ap_a)));
        assert!(!json.contains(&fmt_mac(ap_b)));
        assert!(!json.contains("ap_mac"));
        assert!(!json.contains("ssid"));

        // Ages out past 24 hours.
        let s = store.snapshot_discovery(true, None, 0, 100_300 + WIFI_ROAM_WINDOW_SECS + 1);
        assert_eq!(s.wifi.first().map(|w| w.roams_24h), Some(0));
        assert_eq!(s.roaming_wifi_count, 0);

        // Clearing empties entries and re-randomizes the AP tag key.
        let key_before = store
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ap_tag_key;
        store.clear();
        let key_after = store
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ap_tag_key;
        assert_ne!(key_before, key_after);
        assert_eq!(
            store.snapshot_discovery(true, None, 0, 100_300).wifi_count,
            0
        );
    }

    #[test]
    fn dsc_918_t38_11_caps_and_under_1_mib() {
        let store = HealthStore::default();
        let mut ports = Vec::with_capacity(HEALTH_MAX_PORTS_PER_DEVICE.saturating_add(4));
        for d_idx in 0..(HEALTH_MAX_DEVICES.saturating_add(10)) {
            let src = SourceId::named("snmp", &format!("sw-{d_idx:03}"));
            let dev = [HealthDeviceSample {
                device_id: "device".to_owned(),
                cpu_pct: Some(10.0),
                mem_pct: Some(20.0),
                temp_c: Some(40.0),
            }];
            ports.clear();
            for p_idx in 0..(HEALTH_MAX_PORTS_PER_DEVICE.saturating_add(4)) {
                ports.push(HealthPortSample {
                    device_id: "device".to_owned(),
                    port_id: format!("if{p_idx}"),
                    oper: Some("up"),
                    speed_mbps: Some(1_000),
                    full_duplex: Some(true),
                });
            }
            store.record_source_poll(&src, &dev, &ports, 200_000);
            // Flip every port 16 times so every port allocates its full Ring16U16.
            if d_idx < 32 {
                for step in 1..=16u64 {
                    ports.clear();
                    let oper = if step % 2 == 1 { "down" } else { "up" };
                    for p_idx in 0..HEALTH_MAX_PORTS_PER_DEVICE {
                        ports.push(HealthPortSample {
                            device_id: "device".to_owned(),
                            port_id: format!("if{p_idx}"),
                            oper: Some(oper),
                            speed_mbps: Some(1_000),
                            full_duplex: Some(true),
                        });
                    }
                    store.record_source_poll(&src, &dev, &ports, 200_000u64.saturating_add(step));
                }
            }
        }
        // Populate >4,096 Wi-Fi clients with 16 roams each.
        let total_wifi = HEALTH_MAX_WIFI_CLIENTS.saturating_add(50);
        let batch: Vec<HealthWifiSample> = (0..total_wifi)
            .map(|i| HealthWifiSample {
                mac: mac(u32::try_from(i).unwrap_or(0)),
                ap_mac: Some(mac(0xaa_0001)),
                signal_dbm: Some(-65),
                channel: Some(36),
            })
            .collect();
        store.record_wifi_samples(&batch, 200_000);
        for step in 1..=16u64 {
            let ap = if step % 2 == 1 {
                mac(0xaa_0002)
            } else {
                mac(0xaa_0001)
            };
            let flips: Vec<HealthWifiSample> = (0..total_wifi)
                .map(|i| HealthWifiSample {
                    mac: mac(u32::try_from(i).unwrap_or(0)),
                    ap_mac: Some(ap),
                    signal_dbm: Some(-65),
                    channel: Some(36),
                })
                .collect();
            store.record_wifi_samples(&flips, 200_000u64.saturating_add(step));
        }

        let snap = store.snapshot_discovery(true, None, 0, 200_020);
        assert_eq!(snap.device_count as usize, HEALTH_MAX_DEVICES);
        assert_eq!(snap.port_count as usize, HEALTH_MAX_PORTS);
        assert_eq!(snap.wifi_count as usize, HEALTH_MAX_WIFI_CLIENTS);
        let bytes = store.estimated_bytes();
        assert!(
            bytes < (1 << 20),
            "HealthStore estimated_bytes at full caps = {bytes} (>= 1 MiB)"
        );
    }
}
