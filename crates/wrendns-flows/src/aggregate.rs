// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-001, ADR-102 (T48.1, ADR-1169) — bounded per-minute conversation and device aggregator
//! implementing the privacy levels of `docs/design/network-topology.md` §4.3.

use std::collections::HashMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::model::{FlowRecord, PrivacyLevel};

/// Default cap on in-memory conversations per flush window (`docs/design/network-topology.md` §5).
pub const DEFAULT_MAX_CONVERSATIONS: usize = 65_536;
/// Default cap on busiest destinations persisted per minute (`docs/design/network-topology.md` §5).
pub const DEFAULT_TOP_DEST_PER_MINUTE: usize = 300;
/// Cap on distinct device keys per flush window so a spoofed flood cannot grow RSS unboundedly.
pub const DEFAULT_MAX_DEVICES: usize = 16_384;

/// Compact per-device key used inside in-memory aggregation maps (no heap allocation per flow).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceKey {
    /// Raw local IP address (privacy level 0 only).
    Ip(IpAddr),
    /// Keyed BLAKE3 hash of the local IP (privacy level 1).
    Hashed([u8; 16]),
}

impl DeviceKey {
    /// Format as the SQLite text key (called only during flush, never per flow).
    pub fn to_sql_key(self) -> String {
        match self {
            Self::Ip(ip) => ip.to_string(),
            Self::Hashed(bytes) => {
                let mut out = String::with_capacity(2 + bytes.len() * 2);
                out.push_str("h:");
                for b in bytes {
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    out.push(char::from(HEX[usize::from(b >> 4)]));
                    out.push(char::from(HEX[usize::from(b & 0x0f)]));
                }
                out
            }
        }
    }
}

/// Compact per-minute conversation key (40 bytes on 64-bit targets).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConvKey {
    pub local: IpAddr,
    pub remote: IpAddr,
    pub minute: u32,
    pub proto: u8,
}

/// Compact byte/packet/flow counters (40 bytes on 64-bit targets).
/// `size_of::<ConvKey>() + size_of::<ConvAgg>() <= 96` (pinned by unit test).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConvAgg {
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub packets_in: u64,
    pub packets_out: u64,
    pub flows: u32,
    pub estimated: bool,
}

impl ConvAgg {
    fn add(&mut self, bytes_in: u64, bytes_out: u64, pkts_in: u64, pkts_out: u64, estimated: bool) {
        self.bytes_in = self.bytes_in.saturating_add(bytes_in);
        self.bytes_out = self.bytes_out.saturating_add(bytes_out);
        self.packets_in = self.packets_in.saturating_add(pkts_in);
        self.packets_out = self.packets_out.saturating_add(pkts_out);
        self.flows = self.flows.saturating_add(1);
        self.estimated |= estimated;
    }

    /// Total bytes in both directions.
    pub const fn total_bytes(self) -> u64 {
        self.bytes_in.saturating_add(self.bytes_out)
    }
}

/// Per-minute device total counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeviceMinuteKey {
    pub minute: u32,
    pub device: DeviceKey,
}

/// Counters drained by [`Aggregator::drain_flush_batch`] for one SQLite transaction.
#[derive(Debug, Default)]
pub struct FlushBatch {
    pub device_minute: Vec<(DeviceMinuteKey, ConvAgg)>,
    pub device_dest_hour: Vec<(u32, IpAddr, IpAddr, u8, ConvAgg)>,
    pub network_hour: Vec<(u32, ConvAgg)>,
    pub overflow_flows: u64,
    pub device_overflow_flows: u64,
}

/// Snapshot of cumulative aggregator counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregateStats {
    pub flows_ingested: u64,
    pub sampled_flows: u64,
    pub overflow_flows: u64,
    pub device_overflow_flows: u64,
    pub active_conversations: usize,
    pub active_devices: usize,
    pub active_network_hours: usize,
    pub high_water_conversations: usize,
}

/// Returns `true` for RFC 1918, CGNAT (`100.64.0.0/10`), IPv4 link-local, IPv6 ULA (`fc00::/7`),
/// and IPv6 link-local (`fe80::/10`).
pub const fn is_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 10
                || (o[0] == 172 && (o[1] & 0xF0) == 16)
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
                || (o[0] == 169 && o[1] == 254)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            (s[0] & 0xFE00) == 0xFC00 || (s[0] & 0xFFC0) == 0xFE80
        }
    }
}

/// Privacy-aware bounded flow aggregator.
#[derive(Debug)]
pub struct Aggregator {
    privacy: PrivacyLevel,
    hash_key: [u8; 32],
    max_conversations: usize,
    max_devices: usize,
    device_minute: HashMap<DeviceMinuteKey, ConvAgg>,
    conversations: HashMap<ConvKey, ConvAgg>,
    network_hour: HashMap<u32, ConvAgg>,
    flows_ingested: u64,
    sampled_flows: u64,
    overflow_flows: u64,
    device_overflow_flows: u64,
    high_water_conversations: usize,
}

impl Aggregator {
    /// Build a new aggregator for `privacy`, hashing device addresses with `hash_key` at level 1.
    pub fn new(privacy: PrivacyLevel, hash_key: [u8; 32], max_conversations: usize) -> Self {
        Self {
            privacy,
            hash_key,
            max_conversations: max_conversations.max(1),
            max_devices: DEFAULT_MAX_DEVICES,
            device_minute: HashMap::new(),
            conversations: HashMap::new(),
            network_hour: HashMap::new(),
            flows_ingested: 0,
            sampled_flows: 0,
            overflow_flows: 0,
            device_overflow_flows: 0,
            high_water_conversations: 0,
        }
    }

    /// Configured privacy level.
    pub const fn privacy(&self) -> PrivacyLevel {
        self.privacy
    }

    /// Ingest one decoded [`FlowRecord`] according to `self.privacy`.
    pub fn ingest(&mut self, flow: &FlowRecord) {
        self.flows_ingested = self.flows_ingested.saturating_add(1);
        if flow.estimated {
            self.sampled_flows = self.sampled_flows.saturating_add(1);
        }

        let minute = u32::try_from(flow.timestamp_secs / 60).unwrap_or(u32::MAX);
        let hour = minute / 60;

        let (local_opt, remote, bytes_in, bytes_out, pkts_in, pkts_out) = classify_direction(flow);

        // Network-wide hourly totals apply at all allowed privacy levels (0, 1, 2).
        self.network_hour.entry(hour).or_default().add(
            bytes_in,
            bytes_out,
            pkts_in,
            pkts_out,
            flow.estimated,
        );

        // Level 2 drops the inside address on decode; keep network totals only.
        if self.privacy == PrivacyLevel::Level2 {
            return;
        }

        let Some(local_ip) = local_opt else {
            return;
        };

        let device_key = match self.privacy {
            PrivacyLevel::Level0 => DeviceKey::Ip(local_ip),
            PrivacyLevel::Level1 => DeviceKey::Hashed(self.hash_ip(local_ip)),
            PrivacyLevel::Level2 => return,
        };

        let dev_key = DeviceMinuteKey {
            minute,
            device: device_key,
        };
        if let Some(agg) = self.device_minute.get_mut(&dev_key) {
            agg.add(bytes_in, bytes_out, pkts_in, pkts_out, flow.estimated);
        } else if self.device_minute.len() < self.max_devices {
            let mut agg = ConvAgg::default();
            agg.add(bytes_in, bytes_out, pkts_in, pkts_out, flow.estimated);
            self.device_minute.insert(dev_key, agg);
        } else {
            self.device_overflow_flows = self.device_overflow_flows.saturating_add(1);
        }

        // Level 1 never records destination addresses.
        if self.privacy != PrivacyLevel::Level0 {
            return;
        }

        let conv_key = ConvKey {
            local: local_ip,
            remote,
            minute,
            proto: flow.proto,
        };
        if let Some(agg) = self.conversations.get_mut(&conv_key) {
            agg.add(bytes_in, bytes_out, pkts_in, pkts_out, flow.estimated);
        } else if self.conversations.len() < self.max_conversations {
            let mut agg = ConvAgg::default();
            agg.add(bytes_in, bytes_out, pkts_in, pkts_out, flow.estimated);
            self.conversations.insert(conv_key, agg);
            if self.conversations.len() > self.high_water_conversations {
                self.high_water_conversations = self.conversations.len();
            }
        } else {
            self.overflow_flows = self.overflow_flows.saturating_add(1);
        }
    }

    /// Drain pending in-memory aggregates into a [`FlushBatch`], keeping up to `top_dest_limit`
    /// busiest conversations per minute for `device_dest_hour` (`0` keeps all).
    pub fn drain_flush_batch(&mut self, top_dest_limit: usize) -> FlushBatch {
        let device_minute: Vec<(DeviceMinuteKey, ConvAgg)> = self.device_minute.drain().collect();
        let network_hour: Vec<(u32, ConvAgg)> = self.network_hour.drain().collect();

        let mut device_dest_hour = Vec::new();
        if self.privacy == PrivacyLevel::Level0 && !self.conversations.is_empty() {
            if top_dest_limit == 0 {
                device_dest_hour.reserve(self.conversations.len());
                for (k, v) in self.conversations.drain() {
                    device_dest_hour.push((k.minute / 60, k.local, k.remote, k.proto, v));
                }
            } else {
                let mut by_minute: HashMap<u32, Vec<(ConvKey, ConvAgg)>> = HashMap::new();
                for (k, v) in self.conversations.drain() {
                    by_minute.entry(k.minute).or_default().push((k, v));
                }
                for (minute, mut entries) in by_minute {
                    let hour = minute / 60;
                    if entries.len() > top_dest_limit {
                        entries.select_nth_unstable_by(top_dest_limit, |a, b| {
                            b.1.total_bytes().cmp(&a.1.total_bytes())
                        });
                        entries.truncate(top_dest_limit);
                    }
                    for (k, v) in entries {
                        device_dest_hour.push((hour, k.local, k.remote, k.proto, v));
                    }
                }
            }
        } else {
            self.conversations.clear();
        }

        FlushBatch {
            device_minute,
            device_dest_hour,
            network_hour,
            overflow_flows: self.overflow_flows,
            device_overflow_flows: self.device_overflow_flows,
        }
    }

    /// Current counter snapshot.
    pub fn stats(&self) -> AggregateStats {
        AggregateStats {
            flows_ingested: self.flows_ingested,
            sampled_flows: self.sampled_flows,
            overflow_flows: self.overflow_flows,
            device_overflow_flows: self.device_overflow_flows,
            active_conversations: self.conversations.len(),
            active_devices: self.device_minute.len(),
            active_network_hours: self.network_hour.len(),
            high_water_conversations: self.high_water_conversations,
        }
    }

    fn hash_ip(&self, ip: IpAddr) -> [u8; 16] {
        let hash = match ip {
            IpAddr::V4(v4) => blake3::keyed_hash(&self.hash_key, &v4.octets()),
            IpAddr::V6(v6) => blake3::keyed_hash(&self.hash_key, &v6.octets()),
        };
        let mut out = [0u8; 16];
        out.copy_from_slice(&hash.as_bytes()[..16]);
        out
    }
}

fn classify_direction(flow: &FlowRecord) -> (Option<IpAddr>, IpAddr, u64, u64, u64, u64) {
    let src_local = is_local_ip(flow.src_ip);
    let dst_local = is_local_ip(flow.dst_ip);
    match (src_local, dst_local) {
        (true, false) => (
            Some(flow.src_ip),
            flow.dst_ip,
            0,
            flow.bytes,
            0,
            flow.packets,
        ),
        (false, true) => (
            Some(flow.dst_ip),
            flow.src_ip,
            flow.bytes,
            0,
            flow.packets,
            0,
        ),
        (true, true) => {
            if flow.direction_egress == Some(false) {
                (
                    Some(flow.dst_ip),
                    flow.src_ip,
                    flow.bytes,
                    0,
                    flow.packets,
                    0,
                )
            } else {
                (
                    Some(flow.src_ip),
                    flow.dst_ip,
                    0,
                    flow.bytes,
                    0,
                    flow.packets,
                )
            }
        }
        (false, false) => {
            if flow.direction_egress == Some(true) {
                (None, flow.dst_ip, 0, flow.bytes, 0, flow.packets)
            } else {
                (None, flow.src_ip, flow.bytes, 0, flow.packets, 0)
            }
        }
    }
}
