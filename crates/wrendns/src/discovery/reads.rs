//! REQ: DSC-009 (T25.10, ADR-912) — the extra read-only reads the inventory makes from the routers
//! it already knows: UniFi's `client_fields` (more fields of the clients the poll reads),
//! `stat/alluser` (history), `stat/device` (infrastructure, switch-port MAC tables, LLDP), and
//! Home Assistant's registry devices that have a MAC and no entity.
//!
//! Where they run. The router poll (`routers.rs`) only stores the session it used and a copy of
//! the raw answers it already holds ([`crate::routers::Shared`]). Every extra request, and every
//! parse, runs here, on the `wrendns-inventory` thread's own current-thread runtime, never on the
//! main runtime that serves queries. Results go into the inventory only (ADR-910): never into
//! the lease view, the DNS names or policy.
//!
//! Each read is optional and capped: 4 MiB and 8,192 rows (Home Assistant: 1 MiB). A read that the
//! console refuses or that fails is reported once per change, never on every poll.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use arc_swap::ArcSwap;
use serde_json::Value;
use tokio::sync::mpsc;
use wrendns_api::model::DiscoveryRead;
use wrendns_config::{DiscoveryConfig, RouterConfig};

use super::inventory::{Inventory, NameKind, Observation, Source, is_randomized};
use super::snmp_tables::Mac;
use super::sources::{ha_observations, parse_mac};
use super::topology::{
    DeviceFact, NeighbourFact, PortFact, PortMacFact, TopologyDrops, TopologyFacts, cap_facts,
    norm_remote_port, norm_topo_name, wifi_band,
};
use crate::routers::{
    Shared, SharedHa, SharedUnifi, call_capped, first_name, first_str, http_client, mac_key,
};

/// Most bytes a UniFi read may answer with (ADR-912).
pub(crate) const MAX_ANSWER: u64 = 4 << 20;
/// Most bytes Home Assistant's registry template may answer with (ADR-912).
pub(crate) const HA_MAX_ANSWER: u64 = 1 << 20;
/// Most rows one read uses (ADR-912).
pub(crate) const MAX_ROWS: usize = 8_192;
/// A port whose MAC table holds more MACs than this is a trunk, not a place (ADR-912).
pub(crate) const MAX_PORT_MACS: usize = 8;
/// The least time between two extra reads of one router, whatever its poll interval.
pub(crate) const MIN_GAP_SECS: u64 = 120;
/// Home Assistant's claims age out after this many seconds without a new poll, at the least.
pub(crate) const HA_MIN_AGE_SECS: u64 = 1_800;

/// The names of the reads, as the status and the log give them.
pub(crate) const READ_CLIENT_FIELDS: &str = "client_fields";
pub(crate) const READ_ALL_USERS: &str = "all_users";
pub(crate) const READ_DEVICES: &str = "devices";
pub(crate) const READ_HA_ALL: &str = "home_assistant_all_devices";

/// REQ: DSC-009 (ADR-912) — a fixed, read-only template: the registry devices that have a MAC
/// connection and no entity, found through the areas and the labels they sit in (Home Assistant's
/// templates cannot list the registry itself). Rendered by Home Assistant; it changes nothing. A
/// device with entities is the other template's (`routers::HA_TEMPLATE`).
pub(crate) const HA_ENTITYLESS_TEMPLATE: &str = r"{%- set ns = namespace(devices=[], seen=[]) -%}
{%- set groups = namespace(ids=[]) -%}
{%- for a in areas() -%}{%- set groups.ids = groups.ids + area_devices(a) -%}{%- endfor -%}
{%- for l in labels() -%}{%- set groups.ids = groups.ids + label_devices(l) -%}{%- endfor -%}
{%- for d in groups.ids -%}
{%- if d not in ns.seen and (device_entities(d) | length) == 0 -%}
{%- set ns.seen = ns.seen + [d] -%}
{%- set m = namespace(macs=[]) -%}
{%- for c in device_attr(d, 'connections') or [] -%}
{%- if c[0] == 'mac' -%}{%- set m.macs = m.macs + [c[1] | string] -%}{%- endif -%}
{%- endfor -%}
{%- if m.macs -%}
{%- set ns.devices = ns.devices + [{'id': d, 'name_by_user': device_attr(d, 'name_by_user') or '', 'name': device_attr(d, 'name') or '', 'macs': m.macs, 'area': area_name(d) or ''}] -%}
{%- endif -%}
{%- endif -%}
{%- endfor -%}
{{ {'devices': ns.devices} | tojson }}";

/// What the thread reads, from `[discovery]`.
// The four flags are the four settings, not a state machine.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReadsConfig {
    pub(crate) client_fields: bool,
    pub(crate) all_users: bool,
    pub(crate) devices: bool,
    pub(crate) within_hours: u32,
    pub(crate) ha_all_devices: bool,
}

impl ReadsConfig {
    /// The reads `[discovery]` asks for.
    pub(crate) fn of(d: &DiscoveryConfig) -> Self {
        Self {
            client_fields: d.unifi_reads.client_fields,
            all_users: d.unifi_reads.all_users,
            devices: d.unifi_reads.devices,
            within_hours: d.unifi_all_users_within_hours,
            ha_all_devices: d.home_assistant_all_devices,
        }
    }

    /// Whether any UniFi read beyond the poll is on.
    pub(crate) fn any_unifi(self) -> bool {
        self.client_fields || self.all_users || self.devices
    }
}

/// What the thread is given to run the reads.
#[derive(Clone)]
pub(crate) struct ReadsInput {
    /// The sessions and raw answers the router poll shares.
    pub(crate) share: Arc<ArcSwap<Shared>>,
    pub(crate) cfg: ReadsConfig,
    /// Where each read's last result is published, for the API and the UI.
    pub(crate) status: Arc<ArcSwap<Vec<DiscoveryRead>>>,
    /// The resolver the reads connect through. `None`: the system's. Tests set their own.
    pub(crate) resolver: Option<Arc<dyn wrendns_filter::fetch::Resolve>>,
    /// REQ: DSC-902 (T31.2) — the CMDB sink: each read is pushed there as its own feed.
    pub(crate) cmdb: Option<Arc<crate::cmdb::inbox::SinkSlot>>,
    /// REQ: DSC-918 (ADR-1131 point 2, T38.10) — true while discovery and `[cmdb_feed] enabled` are on.
    pub(crate) topology_feed: Option<Arc<AtomicBool>>,
    /// Current Wi-Fi client MACs from the inventory (for `wifi_mac_count` on ports over 8).
    pub(crate) wifi_macs: Option<Arc<ArcSwap<HashSet<Mac>>>>,
    /// UniFi infrastructure MACs published for SNMP uplink/infra detection.
    pub(crate) unifi_infra_macs: Option<Arc<ArcSwap<HashSet<Mac>>>>,
    /// REQ: DSC-918, DSC-004 (T38.11) — bounded, in-memory network health store.
    pub(crate) health: Option<Arc<super::health_store::HealthStore>>,
}

// -- parsing (pure) --------------------------------------------------------------------------

/// A JSON number, or a string holding one.
// The float arm is guarded (finite and not negative), and a whole-number float is all a console sends.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn num(v: &Value, key: &str) -> Option<u64> {
    let x = v.get(key)?;
    x.as_u64()
        .or_else(|| x.as_str().and_then(|s| s.trim().parse().ok()))
        // Some consoles send whole numbers as floats.
        .or_else(|| {
            x.as_f64()
                .filter(|f| *f >= 0.0 && f.is_finite())
                .map(|f| f as u64)
        })
}

/// A signed integer field (such as Wi-Fi RSSI in dBm), accepting int, finite float, or numeric string.
#[allow(clippy::cast_possible_truncation)]
fn signed_i16(v: &Value, key: &str) -> Option<i16> {
    let x = v.get(key)?;
    x.as_i64()
        .and_then(|n| i16::try_from(n).ok())
        .or_else(|| x.as_str().and_then(|s| s.trim().parse().ok()))
        .or_else(|| {
            x.as_f64()
                .filter(|f| f.is_finite() && *f >= f64::from(i16::MIN) && *f <= f64::from(i16::MAX))
                .map(|f| f as i16)
        })
}

/// A finite floating-point metric field (such as CPU, memory, or temperature).
#[allow(clippy::cast_possible_truncation)]
fn opt_f32(v: &Value, key: &str) -> Option<f32> {
    let x = v.get(key)?;
    x.as_f64()
        .or_else(|| x.as_str().and_then(|s| s.trim().parse().ok()))
        .filter(|f| f.is_finite())
        .map(|f| f as f32)
}

/// REQ: DSC-004 (T45.1) — highest volume utilisation percentage from UniFi `storage[]`, falling
/// back to `system-stats.storage`, rounded to 0.1%.
#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
fn unifi_storage_pct(d: &Value) -> Option<f32> {
    if let Some(arr) = d.get("storage").and_then(Value::as_array) {
        let mut best: Option<f64> = None;
        for entry in arr {
            let Some(size) = num(entry, "size").filter(|s| *s > 0) else {
                continue;
            };
            let Some(used) = num(entry, "used") else {
                continue;
            };
            let pct = (used.min(size) as f64 / size as f64) * 100.0;
            if pct.is_finite() {
                best = Some(best.map_or(pct, |cur| cur.max(pct)));
            }
        }
        if let Some(pct) = best {
            return Some(((pct * 10.0).round() / 10.0) as f32);
        }
    }
    d.get("system-stats")
        .and_then(|s| opt_f32(s, "storage"))
        .filter(|v| (0.0..=100.0).contains(v))
}

/// REQ: DSC-004 (T45.1) — device temperature from `general_temperature`, else the maximum valid
/// entry in `temperatures[]` (in -50.0..=200.0 °C).
fn unifi_temp_c(d: &Value) -> Option<f32> {
    if let Some(t) = opt_f32(d, "general_temperature").filter(|v| (-50.0..=200.0).contains(v)) {
        return Some(t);
    }
    let arr = d.get("temperatures").and_then(Value::as_array)?;
    let mut best: Option<f32> = None;
    for entry in arr {
        if let Some(v) = opt_f32(entry, "value").filter(|t| (-50.0..=200.0).contains(t)) {
            best = Some(best.map_or(v, |cur| cur.max(v)));
        }
    }
    best
}

/// REQ: DSC-004 (T45.1) — `PoE` draw in centiwatts from `port_table[].poe_power`, skipping disabled
/// ports and unpowered `"0.00"` rows where neither `poe_enable` nor `poe_good` is true.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn unifi_poe_cw(p: &Value) -> Option<u16> {
    let poe_enable = p.get("poe_enable").and_then(Value::as_bool);
    if poe_enable == Some(false) {
        return None;
    }
    let watts = opt_f32(p, "poe_power").filter(|w| (0.0..=655.34).contains(w))?;
    let poe_good = p.get("poe_good").and_then(Value::as_bool);
    if watts == 0.0 && poe_enable != Some(true) && poe_good != Some(true) {
        return None;
    }
    Some(((watts * 100.0).round() as u16).min(u16::MAX.saturating_sub(1)))
}

/// The row objects of a UniFi answer: `data`, or a bare array.
fn rows(v: &Value) -> &[Value] {
    v.get("data")
        .and_then(Value::as_array)
        .or_else(|| v.as_array())
        .map_or(&[], Vec::as_slice)
}

fn mac_of(row: &Value, key: &str) -> Option<[u8; 6]> {
    parse_mac(row.get(key)?.as_str()?).filter(|m| *m != [0; 6])
}

fn v4_of(row: &Value, keys: &[&str]) -> Option<Ipv4Addr> {
    keys.iter()
        .filter_map(|k| row.get(*k).and_then(Value::as_str))
        .find_map(|s| s.trim().parse::<Ipv4Addr>().ok())
        .filter(|a| !a.is_unspecified())
}

fn mac_text(m: [u8; 6]) -> String {
    m.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// What one read produced.
#[derive(Debug, Default)]
pub(crate) struct Parsed {
    pub(crate) observations: Vec<Observation>,
    /// Rows used.
    pub(crate) rows: usize,
    /// More rows were offered than the cap.
    pub(crate) truncated: bool,
    /// UniFi's own devices by MAC, for the names of access points and switches.
    pub(crate) device_names: HashMap<String, String>,
    /// Infrastructure MACs (device MAC, `ethernet_table` MACs, BSSIDs) seen in `stat/device`.
    pub(crate) infra_macs: HashSet<Mac>,
    /// REQ: DSC-918 (ADR-1131 point 2, T38.10) — bounded topology facts when collected.
    pub(crate) topology: Option<TopologyFacts>,
    /// REQ: DSC-918, DSC-004 (T38.11) — device health samples (always collected).
    pub(crate) health_devices: Vec<super::health_store::HealthDeviceSample>,
    /// REQ: DSC-918, DSC-004 (T38.11) — port health samples (always collected).
    pub(crate) health_ports: Vec<super::health_store::HealthPortSample>,
}

/// REQ: DSC-009 (`client_fields`) — more of what `stat/sta` says about each connected client: wired
/// or wireless, the switch port or the access point, the VLAN and the network name, and when the
/// router first saw it (`rest/user` knows it too). No address: the router poll already supplies
/// those, and this only adds fields to the entries it made. `device_names` maps a switch's or an
/// access point's MAC to its name (from the `devices` read); without it the MAC stands.
#[cfg(test)]
pub(crate) fn client_fields(
    sta: &Value,
    users: Option<&Value>,
    device_names: &HashMap<String, String>,
    now: u64,
) -> Parsed {
    client_fields_with_topology(sta, users, device_names, now, false)
}

/// REQ: DSC-009, DSC-918 (T38.10, ADR-1131 point 2) — `client_fields`, optionally adding transient
/// Wi-Fi association attributes (`ap_mac`, `ssid`, `band`) for the observation feed when
/// `collect_topology` is true. Signal and channel stay out of the feed (live route only).
pub(crate) fn client_fields_with_topology(
    sta: &Value,
    users: Option<&Value>,
    device_names: &HashMap<String, String>,
    now: u64,
    collect_topology: bool,
) -> Parsed {
    let first_seen: HashMap<[u8; 6], u64> = users
        .map(|u| {
            rows(u)
                .iter()
                .take(MAX_ROWS)
                .filter_map(|r| Some((mac_of(r, "mac")?, num(r, "first_seen").filter(|t| *t > 0)?)))
                .collect()
        })
        .unwrap_or_default();
    let named = |mac_str: &str| -> String {
        device_names
            .get(&mac_key(mac_str))
            .cloned()
            .unwrap_or_else(|| mac_key(mac_str))
    };
    let all = rows(sta);
    let mut out = Parsed {
        truncated: all.len() > MAX_ROWS,
        ..Parsed::default()
    };
    for r in all.iter().take(MAX_ROWS) {
        let Some(mac) = mac_of(r, "mac") else {
            continue;
        };
        let mut o = Observation::new(Source::Router, now);
        o.mac = Some(mac);
        let wired = r.get("is_wired").and_then(Value::as_bool);
        if wired == Some(true) {
            let sw = r.get("sw_mac").and_then(Value::as_str);
            if let (Some(sw), Some(port)) = (sw, num(r, "sw_port").filter(|p| *p > 0)) {
                o.port = Some(format!("{} port {port}", named(sw)));
            }
        } else if let Some(ap) = r.get("ap_mac").and_then(Value::as_str) {
            o.ap = Some(named(ap));
            if collect_topology {
                let h = o.hint_mut();
                if let Some(ap_m) = parse_mac(ap).filter(|m| Mac(*m).is_unicast()) {
                    h.ap_mac = Some(mac_text(ap_m));
                }
                h.ssid = first_str(r, &["essid", "ssid"]);
                h.band = first_str(r, &["radio"]).and_then(|s| wifi_band(&s).map(str::to_owned));
            }
        }
        o.vlan = num(r, "vlan")
            .filter(|v| *v > 0)
            .and_then(|v| u16::try_from(v).ok());
        o.network = first_str(r, &["network"]);
        o.first_seen = num(r, "first_seen")
            .filter(|t| *t > 0)
            .or_else(|| first_seen.get(&mac).copied());
        out.observations.push(o);
        out.rows = out.rows.saturating_add(1);
    }
    out
}

/// Wireless client MACs currently reported by UniFi `stat/sta` (for `wifi_mac_count`).
fn wifi_macs_from_sta(sta: &Value) -> HashSet<Mac> {
    rows(sta)
        .iter()
        .take(MAX_ROWS)
        .filter(|r| r.get("is_wired").and_then(Value::as_bool) != Some(true))
        .filter_map(|r| mac_of(r, "mac").map(Mac))
        .collect()
}

/// REQ: DSC-918, DSC-004 (T38.11) — extracts Wi-Fi client radio health samples from UniFi
/// `stat/sta`. `ap_mac` is passed only so [`super::health_store::HealthStore`] can compute an
/// ephemeral keyed tag for roam counts; it is never stored.
pub(crate) fn wifi_health_from_sta(sta: &Value) -> Vec<super::health_store::HealthWifiSample> {
    rows(sta)
        .iter()
        .take(MAX_ROWS)
        .filter(|r| r.get("is_wired").and_then(Value::as_bool) != Some(true))
        .filter_map(|r| {
            let mac = mac_of(r, "mac")?;
            let ap_mac = r
                .get("ap_mac")
                .and_then(Value::as_str)
                .and_then(parse_mac)
                .filter(|m| Mac(*m).is_unicast());
            let signal_dbm = signed_i16(r, "signal").filter(|s| *s != i16::MIN);
            let channel = num(r, "channel")
                .filter(|c| *c > 0)
                .and_then(|c| u16::try_from(c).ok());
            Some(super::health_store::HealthWifiSample {
                mac,
                ap_mac,
                signal_dbm,
                channel,
            })
        })
        .collect()
}

/// REQ: DSC-009 (`all_users`) — clients UniFi has seen within the window, as history: class 5, the
/// address `last_ip`, the name UniFi has, and `last_seen` as the time. It is never a current
/// address, so it neither answers for a device now nor takes an address from one.
pub(crate) fn all_users(v: &Value, router: &str, now: u64, within_hours: u32) -> Parsed {
    let window = u64::from(within_hours).saturating_mul(3_600);
    let oldest = now.saturating_sub(window);
    let all = rows(v);
    let mut out = Parsed {
        truncated: all.len() > MAX_ROWS,
        ..Parsed::default()
    };
    for r in all.iter().take(MAX_ROWS) {
        let Some(mac) = mac_of(r, "mac") else {
            continue;
        };
        // No date: treated as the oldest the window allows, so the row ages out on its own.
        let seen = num(r, "last_seen").unwrap_or(oldest).min(now);
        if seen < oldest {
            continue;
        }
        let mut o = Observation::new(Source::History, seen);
        o.mac = Some(mac);
        o.ip = v4_of(r, &["last_ip", "ip"]).map(IpAddr::V4);
        o.name = first_name(r, &["name", "hostname"]).map(|n| (NameKind::History, n));
        o.name_origin = Some(router.to_owned());
        o.first_seen = num(r, "first_seen").filter(|t| *t > 0);
        out.observations.push(o);
        out.rows = out.rows.saturating_add(1);
    }
    out
}

/// One place a MAC was learned on: the port's table size says how close to the edge it is.
struct Place {
    port: String,
    /// REQ: DSC-903 (T31.2) — the switch's device key and the port as UniFi spells it.
    owner: String,
    raw: String,
    vlan: Option<u16>,
    port_macs: usize,
    seen: u64,
}

/// Parses a UniFi `stat/device` device's own MACs (`mac`, `ethernet_table[].mac`) and BSSIDs
/// (`vap_table[].bssid`).
fn unifi_own_macs(d: &Value, dev_mac: [u8; 6]) -> (Vec<[u8; 6]>, Vec<[u8; 6]>) {
    let mut own = vec![dev_mac];
    if let Some(eths) = d.get("ethernet_table").and_then(Value::as_array) {
        for e in eths {
            if let Some(m) = mac_of(e, "mac").filter(|m| Mac(*m).is_unicast()) {
                own.push(m);
            }
        }
    }
    let mut bssids = Vec::new();
    if let Some(vaps) = d.get("vap_table").and_then(Value::as_array) {
        for v in vaps {
            if let Some(m) = mac_of(v, "bssid").filter(|m| Mac(*m).is_unicast()) {
                bssids.push(m);
                own.push(m);
            }
        }
    }
    bssids.sort_unstable();
    bssids.dedup();
    own.sort_unstable();
    own.dedup();
    (own, bssids)
}

/// REQ: DSC-009 (`devices`) — `stat/device`: UniFi's own devices as infrastructure (class 1, with
/// their LLDP neighbours), and where each client plugs in, from the switch ports' MAC tables.
/// A port that is an uplink, or whose table holds more than [`MAX_PORT_MACS`] MACs, gives no
/// location; static entries are not evidence; a MAC learned on two ports takes the one with the
/// smaller table.
#[cfg(test)]
pub(crate) fn devices(v: &Value, router: &str, now: u64) -> Parsed {
    devices_with_topology(v, router, now, false, &HashSet::new(), &HashSet::new())
}

/// REQ: DSC-009, DSC-918 (T38.10, ADR-1131 points 2-3) — `devices`, optionally collecting bounded
/// topology facts while discovery and `[cmdb_feed] enabled` are both on.
#[allow(clippy::too_many_lines)] // one pass over the devices, then their ports
pub(crate) fn devices_with_topology(
    v: &Value,
    router: &str,
    now: u64,
    collect_topology: bool,
    extra_infra_macs: &HashSet<Mac>,
    wifi_macs: &HashSet<Mac>,
) -> Parsed {
    type OwnMacs = (Vec<[u8; 6]>, Vec<[u8; 6]>);
    let all = rows(v);
    let mut out = Parsed {
        truncated: all.len() > MAX_ROWS,
        ..Parsed::default()
    };
    let all: Vec<&Value> = all.iter().take(MAX_ROWS).collect();
    let mut all_infra_macs: HashSet<Mac> = extra_infra_macs.clone();
    let mut known_infra_names: HashSet<String> = HashSet::new();
    let mut own_by_dev: Vec<OwnMacs> = Vec::with_capacity(all.len());
    // The names and own MACs first: a switch's and an access point's name spells a place, and
    // infrastructure MACs never receive a client `parent` link (A1 AC 7).
    for d in &all {
        if let Some(mac_str) = d.get("mac").and_then(Value::as_str) {
            let name =
                first_name(d, &["name", "hostname", "model"]).unwrap_or_else(|| mac_key(mac_str));
            out.device_names.insert(mac_key(mac_str), name);
        }
        if let Some(n) = first_str(d, &["name", "hostname"]).and_then(|s| norm_topo_name(&s)) {
            known_infra_names.insert(n);
        }
        if let Some(dev_mac) = mac_of(d, "mac") {
            let (own, bssids) = unifi_own_macs(d, dev_mac);
            for m in &own {
                out.infra_macs.insert(Mac(*m));
                all_infra_macs.insert(Mac(*m));
            }
            own_by_dev.push((own, bssids));
        } else {
            own_by_dev.push((Vec::new(), Vec::new()));
        }
    }
    let mut places: HashMap<[u8; 6], Place> = HashMap::new();
    let mut topo_devices: Vec<DeviceFact> = Vec::new();
    let mut topo_ports: Vec<PortFact> = Vec::new();
    for (idx_d, d) in all.iter().enumerate() {
        out.rows = out.rows.saturating_add(1);
        let Some(dev_mac) = mac_of(d, "mac") else {
            continue;
        };
        let (dev_own_macs, dev_bssids) = own_by_dev
            .get(idx_d)
            .cloned()
            .unwrap_or_else(|| (vec![dev_mac], Vec::new()));
        let dev_own_set: HashSet<[u8; 6]> = dev_own_macs.iter().copied().collect();
        let dev_name = out
            .device_names
            .get(&mac_text(dev_mac))
            .cloned()
            .unwrap_or_else(|| mac_text(dev_mac));
        let dev_ip = v4_of(d, &["ip"]).map(IpAddr::V4);
        // The device itself: infrastructure at its address.
        let mut o = Observation::new(Source::Router, now);
        o.mac = Some(dev_mac);
        o.ip = dev_ip;
        o.name = Some((NameKind::RouterAlias, dev_name.clone()));
        o.name_origin = Some(router.to_owned());
        o.router_lldp = Some(lldp_list(d));
        // REQ: DSC-903, DSC-902 (T31.2) — UniFi's own device: its serial, its stable id (never a
        // client's `_id`: UniFi keys a client by MAC), model, type and firmware.
        let key = unifi_device_key(d, dev_mac);
        let model = first_str(d, &["model"]);
        let role = first_str(d, &["type"]);
        {
            let h = o.hint_mut();
            h.device_key = Some(key.clone());
            h.serial = first_str(d, &["serial"]);
            h.model.clone_from(&model);
            h.role.clone_from(&role);
            h.firmware = first_str(d, &["version"]);
        }
        out.observations.push(o);
        // REQ: DSC-918, DSC-004 (T38.11, T45.1) — health samples are always collected while discovery
        // is on, regardless of `[cmdb_feed] enabled` (`collect_topology`).
        let stats = d.get("system-stats");
        out.health_devices
            .push(super::health_store::HealthDeviceSample {
                device_id: key.clone(),
                cpu_pct: stats.and_then(|s| opt_f32(s, "cpu")),
                mem_pct: stats.and_then(|s| opt_f32(s, "mem")),
                storage_pct: unifi_storage_pct(d),
                temp_c: unifi_temp_c(d),
            });
        if collect_topology {
            let sys_name = first_str(d, &["name", "hostname"]).and_then(|s| norm_topo_name(&s));
            topo_devices.push(DeviceFact {
                device_key: key.clone(),
                primary_mac: Some(dev_mac),
                macs: dev_own_macs,
                bssids: dev_bssids,
                addresses: dev_ip.into_iter().collect(),
                sys_name,
                model,
                role,
            });
        }
        let uplink_port = d
            .get("uplink")
            .and_then(|u| num(u, "port_idx"))
            .filter(|p| *p > 0);
        let mut wan_ports: HashSet<u64> = HashSet::new();
        for wkey in ["wan1", "wan2"] {
            if let Some(pidx) = d
                .get(wkey)
                .and_then(|w| num(w, "port_idx"))
                .filter(|p| *p > 0)
            {
                wan_ports.insert(pidx);
            }
        }
        let mut lldp_by_port: BTreeMap<u64, Vec<NeighbourFact>> = BTreeMap::new();
        if collect_topology && let Some(table) = d.get("lldp_table").and_then(Value::as_array) {
            for n in table {
                let Some(lp) = num(n, "local_port_idx").filter(|p| *p > 0) else {
                    continue;
                };
                let (mut mac, mut address, mut chassis_name) = (None, None, None);
                if let Some(cid) = first_str(n, &["chassis_id"]) {
                    if let Some(m) = parse_mac(&cid).filter(|m| Mac(*m).is_unicast()) {
                        mac = Some(m);
                    } else if let Ok(ip) = cid.trim().parse::<IpAddr>() {
                        address = Some(ip.to_canonical());
                    } else {
                        chassis_name = norm_topo_name(&cid);
                    }
                }
                // REQ: DSC-918 (design section 2.3 item 3, section 4.2) — `chassis_descr` is never
                // used as a name and is not sent.
                let sys_name =
                    first_str(n, &["chassis_name", "system_name"]).and_then(|s| norm_topo_name(&s));
                let remote_port = first_str(n, &["port_id"]).and_then(|s| norm_remote_port(&s));
                let alias = first_str(n, &["port_descr"]);
                lldp_by_port.entry(lp).or_default().push(NeighbourFact {
                    mac,
                    address,
                    chassis_name,
                    sys_name,
                    remote_port,
                    remote_port_subtype: None,
                    alias,
                });
            }
        }
        let Some(ports) = d.get("port_table").and_then(Value::as_array) else {
            continue;
        };
        let mut seen_port_idxs: HashSet<u64> = HashSet::new();
        for p in ports {
            let Some(idx) = num(p, "port_idx").filter(|i| *i > 0) else {
                continue;
            };
            seen_port_idxs.insert(idx);
            let oper = p
                .get("up")
                .and_then(Value::as_bool)
                .map(|u| if u { "up" } else { "down" });
            let speed_mbps = num(p, "speed").filter(|s| *s > 0);
            let full_duplex = p.get("full_duplex").and_then(Value::as_bool);
            out.health_ports
                .push(super::health_store::HealthPortSample {
                    device_id: key.clone(),
                    port_id: format!("port{idx}"),
                    oper,
                    speed_mbps,
                    full_duplex,
                    rx_octets: num(p, "rx_bytes"),
                    tx_octets: num(p, "tx_bytes"),
                    rx_errors: num(p, "rx_errors"),
                    tx_errors: num(p, "tx_errors"),
                    poe_cw: unifi_poe_cw(p),
                });
            let is_unifi_uplink = p.get("is_uplink").and_then(Value::as_bool) == Some(true)
                || uplink_port == Some(idx);
            let table = p
                .get("mac_table")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice);
            if collect_topology {
                let mut mac_map: BTreeMap<[u8; 6], BTreeSet<u16>> = BTreeMap::new();
                for row in table {
                    if row.get("static").and_then(Value::as_bool) == Some(true) {
                        continue;
                    }
                    let Some(mac) = mac_of(row, "mac").filter(|m| Mac(*m).is_unicast()) else {
                        continue;
                    };
                    if dev_own_set.contains(&mac) {
                        continue;
                    }
                    let vlans = mac_map.entry(mac).or_default();
                    if let Some(vlan) = num(row, "vlan")
                        .filter(|v| *v > 0)
                        .and_then(|v| u16::try_from(v).ok())
                    {
                        vlans.insert(vlan);
                    }
                }
                let neighbours = lldp_by_port.remove(&idx).unwrap_or_default();
                let has_infra_lldp = neighbours.iter().any(|nf| {
                    nf.mac.is_some_and(|m| all_infra_macs.contains(&Mac(m)))
                        || nf
                            .sys_name
                            .as_deref()
                            .is_some_and(|n| known_infra_names.contains(n))
                        || nf
                            .chassis_name
                            .as_deref()
                            .is_some_and(|n| known_infra_names.contains(n))
                });
                let mac_count = u32::try_from(mac_map.len()).unwrap_or(u32::MAX);
                let wifi_mac_count = u32::try_from(
                    mac_map
                        .keys()
                        .filter(|m| wifi_macs.contains(&Mac(**m)))
                        .count(),
                )
                .unwrap_or(u32::MAX);
                let uplink_reason = if is_unifi_uplink {
                    Some("unifi_uplink")
                } else if has_infra_lldp {
                    Some("lldp_infra")
                } else if mac_map.len() > MAX_PORT_MACS {
                    Some("mac_count")
                } else {
                    None
                };
                let port_macs: Vec<PortMacFact> = mac_map
                    .into_iter()
                    .map(|(m, vlans)| PortMacFact {
                        mac: m,
                        vlans: vlans.into_iter().collect(),
                        randomised: is_randomized(m),
                        is_infra: all_infra_macs.contains(&Mac(m)),
                    })
                    .collect();
                let wan = p.get("is_wan").and_then(Value::as_bool) == Some(true)
                    || p.get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|s| s.eq_ignore_ascii_case("wan"))
                    || wan_ports.contains(&idx);
                let port_idx = u32::try_from(idx).unwrap_or(u32::MAX);
                topo_ports.push(PortFact {
                    device_key: key.clone(),
                    port_id: format!("port{idx}"),
                    port_index: port_idx,
                    if_index: u32::try_from(idx).ok(),
                    if_name: first_str(p, &["ifname"]).and_then(|s| norm_topo_name(&s)),
                    // REQ: DSC-918 (ADR-1131 point 3) — UniFi port name travels only in `alias`.
                    alias: first_str(p, &["name"]),
                    mac: mac_of(p, "mac").filter(|m| Mac(*m).is_unicast()),
                    oper,
                    speed_mbps,
                    wan,
                    uplink: uplink_reason.is_some(),
                    uplink_reason,
                    mac_count,
                    wifi_mac_count,
                    port_macs,
                    neighbours,
                });
            }
            if is_unifi_uplink || table.len() > MAX_PORT_MACS {
                continue;
            }
            for row in table {
                out.rows = out.rows.saturating_add(1);
                if out.rows > MAX_ROWS {
                    out.truncated = true;
                    break;
                }
                if row.get("static").and_then(Value::as_bool) == Some(true) {
                    continue;
                }
                let Some(mac) = mac_of(row, "mac") else {
                    continue;
                };
                if all_infra_macs.contains(&Mac(mac)) {
                    continue;
                }
                let seen = now.saturating_sub(num(row, "age").unwrap_or(0));
                let place = Place {
                    port: format!("{dev_name} port {idx}"),
                    owner: key.clone(),
                    raw: format!("port{idx}"),
                    vlan: num(row, "vlan")
                        .filter(|v| *v > 0)
                        .and_then(|v| u16::try_from(v).ok()),
                    port_macs: table.len(),
                    seen,
                };
                match places.get(&mac) {
                    Some(old) if old.port_macs <= place.port_macs => {}
                    _ => {
                        places.insert(mac, place);
                    }
                }
            }
        }
        // Any LLDP neighbours on a port absent from `port_table` still produce a port fact.
        if collect_topology {
            for (lp, neighbours) in lldp_by_port {
                if seen_port_idxs.contains(&lp) {
                    continue;
                }
                let has_infra_lldp = neighbours.iter().any(|nf| {
                    nf.mac.is_some_and(|m| all_infra_macs.contains(&Mac(m)))
                        || nf
                            .sys_name
                            .as_deref()
                            .is_some_and(|n| known_infra_names.contains(n))
                        || nf
                            .chassis_name
                            .as_deref()
                            .is_some_and(|n| known_infra_names.contains(n))
                });
                let port_idx = u32::try_from(lp).unwrap_or(u32::MAX);
                topo_ports.push(PortFact {
                    device_key: key.clone(),
                    port_id: format!("port{lp}"),
                    port_index: port_idx,
                    if_index: u32::try_from(lp).ok(),
                    uplink: has_infra_lldp,
                    uplink_reason: has_infra_lldp.then_some("lldp_infra"),
                    neighbours,
                    ..PortFact::default()
                });
            }
        }
    }
    // A stable order, so the same answer gives the same observations.
    let mut ordered: Vec<([u8; 6], Place)> = places.into_iter().collect();
    ordered.sort_by_key(|(m, _)| *m);
    for (mac, place) in ordered {
        let mut o = Observation::new(Source::Router, place.seen);
        o.mac = Some(mac);
        o.port = Some(place.port);
        o.hint_mut().port_ref = Some((place.owner, place.raw));
        o.vlan = place.vlan;
        out.observations.push(o);
    }
    if collect_topology {
        let mut facts = TopologyFacts {
            devices: topo_devices,
            ports: topo_ports,
            drops: TopologyDrops::default(),
        };
        cap_facts(&mut facts);
        out.topology = Some(facts);
    }
    out
}

/// REQ: DSC-903 (T31.2) — a UniFi infrastructure device's key: its `_id` in `stat/device`, else its
/// MAC (the CMDB scopes it with the router). A client's `_id` is never used (UniFi keys a client by
/// MAC).
fn unifi_device_key(d: &Value, mac: [u8; 6]) -> String {
    first_str(d, &["_id"]).unwrap_or_else(|| mac_text(mac))
}

/// A device's LLDP neighbours as short labels: who it is, and the remote port.
/// REQ: DSC-918 (design section 2.3 item 3, section 4.2) — `chassis_descr` is never used as a name.
fn lldp_list(d: &Value) -> Vec<String> {
    let Some(table) = d.get("lldp_table").and_then(Value::as_array) else {
        return Vec::new();
    };
    table
        .iter()
        .filter_map(|n| {
            let remote = first_str(n, &["chassis_name", "system_name"])
                .or_else(|| first_str(n, &["chassis_id"]))?;
            let remote_port = first_str(n, &["port_id", "port_descr"]);
            let local = num(n, "local_port_idx").filter(|p| *p > 0);
            let mut label = remote;
            if let Some(rp) = remote_port {
                label = format!("{label} {rp}");
            }
            if let Some(lp) = local {
                label = format!("{label} on port {lp}");
            }
            Some(label)
        })
        .collect()
}

/// REQ: DSC-009 (Home Assistant) — the registry devices that have no entity, as observations at
/// `now`: names only (a name a person gave is `HaUser`), no address.
pub(crate) fn ha_entityless(v: &Value, now: u64) -> Parsed {
    let (devices, _) = crate::routers::ha_devices(v);
    let capped: Vec<_> = devices.into_iter().take(MAX_ROWS).collect();
    let observations = ha_observations(&capped, &HashMap::new(), now);
    Parsed {
        rows: observations.len(),
        observations,
        ..Parsed::default()
    }
}

// -- running ---------------------------------------------------------------------------------

/// How one read ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ended {
    Ok {
        rows: usize,
        truncated: bool,
    },
    /// The console answered 401 or 403: the key or the user can't read this.
    Refused(String),
    /// Anything else: unreachable, timed out, too big, not JSON.
    Failed(String),
}

/// One read's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReadResult {
    pub(crate) read: &'static str,
    pub(crate) ended: Ended,
}

/// What a finished set of reads for one router hands back to the thread.
struct Outcome {
    router: String,
    /// The poll time the reads were made for.
    at: u64,
    observations: Vec<Observation>,
    results: Vec<ReadResult>,
    /// REQ: DSC-902 (T31.2) — the same observations by read (devices, history, fields), for
    /// the CMDB: each read is its own source instance.
    feeds: Vec<(&'static str, Vec<Observation>)>,
    /// REQ: DSC-918 (ADR-1131 point 2, T38.10) — bounded topology facts from UniFi `stat/device`.
    topology: Option<TopologyFacts>,
    /// Infrastructure MACs learned from UniFi `stat/device`.
    infra_macs: HashSet<Mac>,
    /// REQ: DSC-918, DSC-004 (T38.11) — device health samples from UniFi `stat/device`.
    health_devices: Vec<super::health_store::HealthDeviceSample>,
    /// REQ: DSC-918, DSC-004 (T38.11) — port health samples from UniFi `stat/device`.
    health_ports: Vec<super::health_store::HealthPortSample>,
}

/// REQ: DSC-009 — a refused or failed read is reported once per change. [`Reported::changed`] says
/// whether `ended` differs from what was last reported for this (router, read).
#[derive(Debug, Default)]
pub(crate) struct Reported(HashMap<(String, &'static str), Ended>);

impl Reported {
    /// Records `ended` and returns true when it differs from the last one, so the caller logs it
    /// then, and only then. A first success is a change too (it is logged at info level).
    pub(crate) fn changed(&mut self, router: &str, read: &'static str, ended: &Ended) -> bool {
        // Row counts move on every poll: a success is compared as a success.
        let key = (router.to_owned(), read);
        let same = match (self.0.get(&key), ended) {
            (Some(Ended::Ok { .. }), Ended::Ok { .. }) => true,
            (Some(old), new) => old == new,
            (None, _) => false,
        };
        self.0.insert(key, ended.clone());
        !same
    }

    /// Forgets a router that is no longer read.
    pub(crate) fn forget(&mut self, keep: &HashSet<String>) {
        self.0.retain(|(r, _), _| keep.contains(r));
    }
}

#[derive(Debug, Default)]
struct RouterState {
    /// The poll time the last started reads were for.
    consumed_at: u64,
    last_start: u64,
    in_flight: bool,
}

/// The reads' runner on the inventory thread.
pub(crate) struct Reader {
    input: ReadsInput,
    resolver: Arc<dyn wrendns_filter::fetch::Resolve>,
    tx: mpsc::UnboundedSender<Outcome>,
    rx: mpsc::UnboundedReceiver<Outcome>,
    state: HashMap<String, RouterState>,
    /// Home Assistant's polls already merged into the inventory (router → poll time).
    ha_applied: HashMap<String, u64>,
    /// REQ: DSC-918, DSC-004 (T38.11) — UniFi `stat/sta` polls already recorded into health store.
    unifi_wifi_applied: HashMap<String, u64>,
    /// UniFi infrastructure MACs per router, published as a union for SNMP uplink/infra detection.
    unifi_infra_by_router: HashMap<String, HashSet<Mac>>,
    reported: Reported,
    statuses: BTreeMap<(String, &'static str), DiscoveryRead>,
}

impl Reader {
    pub(crate) fn new(input: ReadsInput) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self {
            resolver: input
                .resolver
                .clone()
                .unwrap_or_else(|| crate::node_resolver::shared()),
            input,
            tx,
            rx,
            state: HashMap::new(),
            ha_applied: HashMap::new(),
            unifi_wifi_applied: HashMap::new(),
            unifi_infra_by_router: HashMap::new(),
            reported: Reported::default(),
            statuses: BTreeMap::new(),
        }
    }

    fn publish_unifi_infra(&self) {
        let Some(slot) = &self.input.unifi_infra_macs else {
            return;
        };
        let union: HashSet<Mac> = self
            .unifi_infra_by_router
            .values()
            .flat_map(|s| s.iter().copied())
            .collect();
        slot.store(Arc::new(union));
    }

    /// One step of the thread's loop: merges what finished reads brought, merges Home Assistant's
    /// polls, and starts the reads that are due (each on its own task of this thread's runtime, so
    /// a slow console never holds the loop). Returns whether the inventory took anything in.
    pub(crate) fn step(&mut self, inv: &mut Inventory, now: u64) -> bool {
        let mut changed = false;
        let mut merged = false;
        while let Ok(out) = self.rx.try_recv() {
            merged |= !out.observations.is_empty();
            inv.apply(&out.observations, now);
            self.push_to_cmdb(&out, now);
            if !out.router.starts_with("ha:")
                && let Some(dev_res) = out.results.iter().find(|r| r.read == READ_DEVICES)
            {
                match &dev_res.ended {
                    Ended::Ok { .. } => {
                        self.unifi_infra_by_router
                            .insert(out.router.clone(), out.infra_macs.clone());
                        self.publish_unifi_infra();
                        if let Some(health) = &self.input.health {
                            let src = crate::cmdb::model::SourceId::named("unifi", &out.router);
                            health.record_source_poll(
                                &src,
                                &out.health_devices,
                                &out.health_ports,
                                now,
                            );
                        }
                    }
                    Ended::Failed(_) | Ended::Refused(_) => {
                        if let Some(health) = &self.input.health {
                            let src = crate::cmdb::model::SourceId::named("unifi", &out.router);
                            health.record_source_poll_failed(&src, None, now);
                        }
                    }
                }
            }
            if let Some(s) = self.state.get_mut(&out.router) {
                s.in_flight = false;
                s.consumed_at = s.consumed_at.max(out.at);
            }
            for r in &out.results {
                self.record(&out.router, r, now);
            }
            changed = true;
        }
        let shared = self.input.share.load_full();
        let cfg = self.input.cfg;
        let mut live: HashSet<String> = HashSet::new();
        for su in &shared.unifi {
            live.insert(su.name.clone());
            // REQ: DSC-918, DSC-004 (T38.11) — fill Wi-Fi radio health once per new `su.at` even
            // when `unifi_reads.client_fields` is false or the feed is off.
            if let (Some(health), Some(raw)) = (&self.input.health, &su.raw)
                && self.unifi_wifi_applied.get(&su.name).copied() != Some(su.at)
            {
                self.unifi_wifi_applied.insert(su.name.clone(), su.at);
                let wifi = wifi_health_from_sta(&raw.sta);
                if !wifi.is_empty() {
                    let at = if su.at > 0 { su.at.min(now) } else { now };
                    health.record_wifi_samples(&wifi, at);
                }
            }
            if cfg.any_unifi() {
                self.start_unifi(su, now);
            }
        }
        for h in &shared.ha {
            live.insert(h.name.clone());
            live.insert(format!("ha:{}", h.name));
            merged |= self.merge_ha(h, inv, now);
            if cfg.ha_all_devices {
                self.start_ha(h, now);
            }
        }
        // Gone routers: their state, health store entries, and results go with them.
        if let Some(health) = &self.input.health {
            let gone: HashSet<String> = self
                .state
                .keys()
                .chain(self.unifi_wifi_applied.keys())
                .filter(|n| !n.starts_with("ha:") && !live.contains(*n))
                .cloned()
                .collect();
            for name in gone {
                health.remove_source(&crate::cmdb::model::SourceId::named("unifi", &name));
            }
        }
        let before = self.statuses.len();
        let before_infra = self.unifi_infra_by_router.len();
        self.state.retain(|n, _| live.contains(n));
        self.ha_applied.retain(|n, _| live.contains(n));
        self.unifi_wifi_applied.retain(|n, _| live.contains(n));
        self.unifi_infra_by_router.retain(|n, _| live.contains(n));
        if self.unifi_infra_by_router.len() != before_infra {
            self.publish_unifi_infra();
        }
        self.statuses.retain(|(n, _), _| live.contains(n));
        self.reported.forget(&live);
        changed |= self.statuses.len() != before;
        if changed {
            self.publish();
        }
        merged
    }

    /// Ages out what no read keeps fresh: Home Assistant's claims (a few polls), and UniFi's
    /// history (its window; at once when `all_users` is off, as nothing refreshes it then).
    pub(crate) fn age(&self, inv: &mut Inventory, now: u64) {
        let cfg = self.input.cfg;
        let shared = self.input.share.load();
        let ha_max_age = shared
            .ha
            .iter()
            .map(|h| u64::from(h.config.interval_secs).saturating_mul(3))
            .fold(HA_MIN_AGE_SECS, u64::max);
        inv.expire_source(Source::HomeAssistant, now, ha_max_age);
        let history_age = if cfg.all_users {
            u64::from(cfg.within_hours).saturating_mul(3_600)
        } else {
            0
        };
        inv.expire_source(Source::History, now, history_age);
    }

    /// Home Assistant's own poll (devices with entities, and the trackers' addresses) as
    /// observations, once per poll. This is the feed `sources::ha_observations` waited for.
    fn merge_ha(&mut self, h: &SharedHa, inv: &mut Inventory, now: u64) -> bool {
        if self.ha_applied.get(&h.name).copied() == Some(h.at) {
            return false;
        }
        self.ha_applied.insert(h.name.clone(), h.at);
        let (devices, trackers) = &*h.raw;
        // The poll's own time: an address that Home Assistant stops reporting ages out from it.
        let seen = if h.at == 0 { now } else { h.at.min(now) };
        let obs = ha_observations(devices, trackers, seen);
        inv.apply(&obs, now);
        // REQ: DSC-902 (T31.2) — the Home Assistant poll as the CMDB home_assistant:<router> source.
        if let Some(s) = self.input.cmdb.as_ref().filter(|s| s.listening()) {
            s.push(crate::cmdb::adapters::batch_from_observations(
                &obs,
                crate::cmdb::model::SourceId::named("home_assistant", &h.name),
                i64::try_from(seen).unwrap_or(i64::MAX),
            ));
        }
        !obs.is_empty()
    }

    /// REQ: DSC-902 (T31.2) — each read of a finished set is one feed of the CMDB, a source instance
    /// of its own (`unifi:<router>#devices`, `#history`, `#fields`; `home_assistant:<router>#devices`),
    /// so a complete batch of one never marks the records of another missed.
    fn push_to_cmdb(&self, out: &Outcome, now: u64) {
        let Some(s) = self.input.cmdb.as_ref().filter(|s| s.listening()) else {
            return;
        };
        let at = i64::try_from(now).unwrap_or(i64::MAX);
        for (feed, obs) in &out.feeds {
            // REQ: DSC-906, DSC-918 (T31.9b sixth review) - the router's name and the feed as parts,
            // so the privacy rule never parses them out of the composed key.
            let is_ha = out.router.starts_with("ha:");
            let origin = match out.router.strip_prefix("ha:") {
                Some(name) => crate::cmdb::model::SourceId::named("home_assistant", name),
                None => crate::cmdb::model::SourceId::named("unifi", &out.router),
            }
            .with_feed(feed);
            if !is_ha && *feed == "devices" {
                s.push(
                    crate::cmdb::adapters::batch_from_observations_with_topology(
                        obs,
                        out.topology.as_ref(),
                        origin,
                        at,
                    ),
                );
            } else {
                s.push(crate::cmdb::adapters::batch_from_observations(
                    obs, origin, at,
                ));
            }
        }
    }

    fn start_unifi(&mut self, su: &SharedUnifi, now: u64) {
        let st = self.state.entry(su.name.clone()).or_default();
        if st.in_flight
            || su.at <= st.consumed_at
            || now < st.last_start.saturating_add(MIN_GAP_SECS)
        {
            return;
        }
        st.in_flight = true;
        st.last_start = now;
        let (su, cfg, tx, resolver, topology_feed, wifi_macs, unifi_infra_macs) = (
            su.clone(),
            self.input.cfg,
            self.tx.clone(),
            Arc::clone(&self.resolver),
            self.input.topology_feed.clone(),
            self.input.wifi_macs.clone(),
            self.input.unifi_infra_macs.clone(),
        );
        tokio::spawn(async move {
            let out = read_unifi_extras(
                &su,
                cfg,
                now,
                &resolver,
                topology_feed.as_ref(),
                wifi_macs.as_ref(),
                unifi_infra_macs.as_ref(),
            )
            .await;
            let _ = tx.send(out);
        });
    }

    fn start_ha(&mut self, h: &SharedHa, now: u64) {
        let key = format!("ha:{}", h.name);
        let st = self.state.entry(key).or_default();
        if st.in_flight
            || h.at <= st.consumed_at
            || now < st.last_start.saturating_add(MIN_GAP_SECS)
        {
            return;
        }
        st.in_flight = true;
        st.last_start = now;
        let (h, tx, resolver) = (h.clone(), self.tx.clone(), Arc::clone(&self.resolver));
        tokio::spawn(async move {
            let out = read_ha_entityless(&h, now, &resolver).await;
            let _ = tx.send(out);
        });
    }

    /// Records one result: the status, and a log line when it changed.
    fn record(&mut self, router: &str, r: &ReadResult, now: u64) {
        let name = router.strip_prefix("ha:").unwrap_or(router);
        if self.reported.changed(name, r.read, &r.ended) {
            match &r.ended {
                Ended::Ok { rows, truncated } => {
                    tracing::info!(router = %name, read = r.read, rows, truncated, "inventory: extra read works");
                }
                Ended::Refused(why) => {
                    tracing::warn!(router = %name, read = r.read, error = %why, "inventory: the console refused an extra read; it is reported once, and tried again at the next poll");
                }
                Ended::Failed(why) => {
                    tracing::warn!(router = %name, read = r.read, error = %why, "inventory: an extra read failed; it is reported once, and tried again at the next poll");
                }
            }
        }
        let (state, rows, error) = match &r.ended {
            Ended::Ok { rows, .. } => ("ok", *rows, None),
            Ended::Refused(why) => ("refused", 0, Some(why.clone())),
            Ended::Failed(why) => ("failed", 0, Some(why.clone())),
        };
        self.statuses.insert(
            (name.to_owned(), r.read),
            DiscoveryRead {
                router: name.to_owned(),
                read: r.read.to_owned(),
                state: state.to_owned(),
                rows: u32::try_from(rows).unwrap_or(u32::MAX),
                truncated: matches!(
                    r.ended,
                    Ended::Ok {
                        truncated: true,
                        ..
                    }
                ),
                error,
                at: Some(now),
            },
        );
    }

    fn publish(&self) {
        self.input
            .status
            .store(Arc::new(self.statuses.values().cloned().collect()));
    }
}

/// Reads a UniFi answer, mapping a 401/403 to a refusal and any other bad status to a failure.
async fn unifi_get(
    client: &wrendns_filter::fetch::Client,
    req: Result<http::Request<Vec<u8>>, String>,
    what: &str,
) -> Result<Value, Ended> {
    let (status, _, v) = call_capped(client, req.map_err(Ended::Failed)?, MAX_ANSWER)
        .await
        .map_err(Ended::Failed)?;
    if status == http::StatusCode::UNAUTHORIZED || status == http::StatusCode::FORBIDDEN {
        return Err(Ended::Refused(format!(
            "{what}: HTTP {status} (the key or user can't read it; UniFi gives this read to an administrator)"
        )));
    }
    if !status.is_success() {
        return Err(Ended::Failed(format!("{what}: HTTP {status}")));
    }
    Ok(v)
}

fn ended_of(p: &Parsed) -> Ended {
    Ended::Ok {
        rows: p.rows,
        truncated: p.truncated,
    }
}

/// The extra UniFi reads for one router, in order: devices (their names spell the places), history,
/// then the client fields from the poll's own answers.
#[allow(clippy::too_many_lines)]
async fn read_unifi_extras(
    su: &SharedUnifi,
    cfg: ReadsConfig,
    now: u64,
    resolver: &Arc<dyn wrendns_filter::fetch::Resolve>,
    topology_feed: Option<&Arc<AtomicBool>>,
    wifi_macs: Option<&Arc<ArcSwap<HashSet<Mac>>>>,
    unifi_infra_macs: Option<&Arc<ArcSwap<HashSet<Mac>>>>,
) -> Outcome {
    let mut out = Outcome {
        router: su.name.clone(),
        at: su.at,
        observations: Vec::new(),
        results: Vec::new(),
        feeds: Vec::new(),
        topology: None,
        infra_macs: HashSet::new(),
        health_devices: Vec::new(),
        health_ports: Vec::new(),
    };
    let client = match http_client(&su.config, resolver) {
        Ok(c) => c,
        Err(e) => {
            // Without a client none of the reads can run: every enabled one reports it.
            for (on, read) in [(cfg.devices, READ_DEVICES), (cfg.all_users, READ_ALL_USERS)] {
                if on {
                    out.results.push(ReadResult {
                        read,
                        ended: Ended::Failed(e.clone()),
                    });
                }
            }
            return out;
        }
    };
    let api = format!("{}/api/s/{}", su.session.root, su.session.site);
    let auth = &su.session.auth;
    let mut device_names: HashMap<String, String> = HashMap::new();
    let collect_topology = topology_feed.is_some_and(|f| f.load(Ordering::Relaxed));
    let mut wifi_set: HashSet<Mac> = if collect_topology {
        wifi_macs
            .map(|slot| (**slot.load()).clone())
            .unwrap_or_default()
    } else {
        HashSet::new()
    };
    if collect_topology && let Some(raw) = &su.raw {
        wifi_set.extend(wifi_macs_from_sta(&raw.sta));
    }
    let extra_infra: HashSet<Mac> = unifi_infra_macs
        .map(|slot| (**slot.load()).clone())
        .unwrap_or_default();
    if cfg.devices {
        let url = format!("{api}/stat/device");
        let ended = match unifi_get(&client, auth.get(&url), &url).await {
            Ok(v) => {
                let p = devices_with_topology(
                    &v,
                    &su.name,
                    now,
                    collect_topology,
                    &extra_infra,
                    &wifi_set,
                );
                let ended = ended_of(&p);
                device_names = p.device_names;
                out.infra_macs = p.infra_macs;
                out.topology = p.topology;
                out.health_devices = p.health_devices;
                out.health_ports = p.health_ports;
                out.feeds.push(("devices", p.observations.clone()));
                out.observations.extend(p.observations);
                ended
            }
            Err(e) => e,
        };
        out.results.push(ReadResult {
            read: READ_DEVICES,
            ended,
        });
    }
    if cfg.all_users {
        let url = format!("{api}/stat/alluser");
        let body = serde_json::json!({
            "type": "all",
            "conn": "all",
            "within": cfg.within_hours,
        });
        let ended = match unifi_get(&client, auth.query(&url, &body), &url).await {
            Ok(v) => {
                let p = all_users(&v, &su.name, now, cfg.within_hours);
                let ended = ended_of(&p);
                out.feeds.push(("history", p.observations.clone()));
                out.observations.extend(p.observations);
                ended
            }
            Err(e) => e,
        };
        out.results.push(ReadResult {
            read: READ_ALL_USERS,
            ended,
        });
    }
    if cfg.client_fields
        && let Some(raw) = &su.raw
    {
        let p = client_fields_with_topology(
            &raw.sta,
            raw.users.as_deref(),
            &device_names,
            now,
            collect_topology,
        );
        out.results.push(ReadResult {
            read: READ_CLIENT_FIELDS,
            ended: ended_of(&p),
        });
        out.feeds.push(("fields", p.observations.clone()));
        out.observations.extend(p.observations);
    }
    out
}

/// Home Assistant's registry devices without entities (the second fixed template, ADR-912).
async fn read_ha_entityless(
    h: &SharedHa,
    now: u64,
    resolver: &Arc<dyn wrendns_filter::fetch::Resolve>,
) -> Outcome {
    let router = format!("ha:{}", h.name);
    let mut out = Outcome {
        router,
        at: h.at,
        observations: Vec::new(),
        results: Vec::new(),
        feeds: Vec::new(),
        topology: None,
        infra_macs: HashSet::new(),
        health_devices: Vec::new(),
        health_ports: Vec::new(),
    };
    let ended = match ha_get(&h.config, &h.token, resolver).await {
        Ok(v) => {
            let p = ha_entityless(&v, now);
            let ended = ended_of(&p);
            out.feeds.push(("devices", p.observations.clone()));
            out.observations = p.observations;
            ended
        }
        Err(e) => e,
    };
    out.results.push(ReadResult {
        read: READ_HA_ALL,
        ended,
    });
    out
}

async fn ha_get(
    cfg: &RouterConfig,
    token: &str,
    resolver: &Arc<dyn wrendns_filter::fetch::Resolve>,
) -> Result<Value, Ended> {
    let client = http_client(cfg, resolver).map_err(Ended::Failed)?;
    let url = format!("{}/api/template", cfg.url.trim_end_matches('/'));
    let body = serde_json::json!({ "template": HA_ENTITYLESS_TEMPLATE }).to_string();
    let req = http::Request::post(url.as_str())
        .header(
            "authorization",
            crate::routers::bearer_header(token).map_err(|e| Ended::Failed(e.to_string()))?,
        )
        .header("content-type", "application/json")
        .header("accept", "text/plain, application/json")
        .body(body.into_bytes())
        .map_err(|e| Ended::Failed(e.to_string()))?;
    let (status, _, v) = call_capped(&client, req, HA_MAX_ANSWER)
        .await
        .map_err(Ended::Failed)?;
    if status == http::StatusCode::UNAUTHORIZED || status == http::StatusCode::FORBIDDEN {
        return Err(Ended::Refused(format!(
            "{url}: HTTP {status} (rendering templates needs an administrator's token)"
        )));
    }
    if !status.is_success() {
        return Err(Ended::Failed(format!("{url}: HTTP {status}")));
    }
    if v.get("devices").is_none() {
        return Err(Ended::Failed(format!(
            "{url}: the answer isn't the expected JSON"
        )));
    }
    Ok(v)
}

#[cfg(test)]
#[path = "reads_tests.rs"]
mod tests;
