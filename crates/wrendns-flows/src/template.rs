// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-001 (T48.1, ADR-1169) — bounded template cache, sampling table, and zero-allocation
//! field decoder shared by `NetFlow` v9 (RFC 3954) and IPFIX (RFC 7011).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::model::{FlowRecord, FlowVersion};

/// Maximum distinct exporters tracked in the template cache.
pub const MAX_EXPORTERS: usize = 64;
/// Maximum templates retained per exporter.
pub const MAX_TEMPLATES_PER_EXPORTER: usize = 256;
/// Maximum total templates retained across all exporters.
pub const MAX_TOTAL_TEMPLATES: usize = 2_048;
/// Maximum fields allowed in a single template or options template.
pub const MAX_FIELDS_PER_TEMPLATE: usize = 128;
/// Template expiration TTL in seconds.
pub const TEMPLATE_TTL_SECS: u64 = 1_800;
/// Maximum sampling interval accepted from options data records.
pub const MAX_SAMPLING_RATE: u32 = 1_000_000;
/// IPFIX field length sentinel for variable-length information elements (RFC 7011 §7).
pub const VARLEN_SENTINEL: u16 = 0xFFFF;
/// Maximum sampling entries kept across exporters and observation domains.
const MAX_SAMPLING_ENTRIES: usize = MAX_EXPORTERS * 4;

/// Cache key for a `NetFlow` v9 or IPFIX template.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TemplateKey {
    pub exporter: IpAddr,
    pub version: FlowVersion,
    pub domain_id: u32,
    pub template_id: u16,
}

/// One field specifier inside a template or options template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldSpec {
    /// Zero for standard IANA/NetFlow IEs; non-zero for IPFIX enterprise-specific IEs.
    pub enterprise_id: u32,
    pub field_type: u16,
    /// Fixed byte length, or [`VARLEN_SENTINEL`] (`0xFFFF`) for IPFIX variable-length IEs.
    pub length: u16,
}

/// Compiled template stored in [`TemplateCache`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    pub is_options: bool,
    pub scope_field_count: usize,
    pub fields: Vec<FieldSpec>,
    /// Total record byte length when every field has a fixed length; `None` if any field is variable-length.
    pub fixed_len: Option<usize>,
    pub last_seen_secs: u64,
}

impl Template {
    /// Build a template, precomputing `fixed_len`.
    pub fn new(
        is_options: bool,
        scope_field_count: usize,
        fields: Vec<FieldSpec>,
        last_seen_secs: u64,
    ) -> Self {
        let mut total = Some(0usize);
        for field in &fields {
            if field.length == VARLEN_SENTINEL {
                total = None;
                break;
            }
            if let Some(acc) = total {
                total = acc.checked_add(usize::from(field.length));
            }
        }
        Self {
            is_options,
            scope_field_count: scope_field_count.min(fields.len()),
            fields,
            fixed_len: total,
            last_seen_secs,
        }
    }
}

/// Bounded in-memory template cache preventing unbounded growth from untrusted exporters.
#[derive(Debug, Default)]
pub struct TemplateCache {
    templates: HashMap<TemplateKey, Template>,
}

impl TemplateCache {
    /// Create an empty template cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of templates currently stored.
    pub fn len(&self) -> usize {
        self.templates.len()
    }

    /// Returns `true` if no templates are cached.
    pub fn is_empty(&self) -> bool {
        self.templates.is_empty()
    }

    /// Lookup a non-expired template and refresh its `last_seen_secs`.
    pub fn get_mut(&mut self, key: &TemplateKey, now_secs: u64) -> Option<&Template> {
        let expired = self
            .templates
            .get(key)
            .is_some_and(|tpl| is_expired(tpl.last_seen_secs, now_secs));
        if expired {
            self.templates.remove(key);
            return None;
        }
        if let Some(tpl) = self.templates.get_mut(key) {
            tpl.last_seen_secs = now_secs;
            return Some(tpl);
        }
        None
    }

    /// Remove a template (used for IPFIX template withdrawal, RFC 7011 §8.1).
    pub fn remove(&mut self, key: &TemplateKey) -> bool {
        self.templates.remove(key).is_some()
    }

    /// Insert or replace a template while enforcing exporter, per-exporter, and global caps.
    /// Returns how many existing templates were evicted to make room.
    pub fn insert(&mut self, key: TemplateKey, template: Template, now_secs: u64) -> u64 {
        if let std::collections::hash_map::Entry::Occupied(mut entry) = self.templates.entry(key) {
            entry.insert(template);
            return 0;
        }

        let mut evicted = self.evict_expired(now_secs);

        // Enforce MAX_EXPORTERS by evicting the stalest exporter when a new exporter arrives.
        let exporter_known = self.templates.keys().any(|k| k.exporter == key.exporter);
        if !exporter_known && self.exporter_count() >= MAX_EXPORTERS {
            evicted = evicted.saturating_add(self.evict_stalest_exporter());
        }

        // Enforce MAX_TEMPLATES_PER_EXPORTER.
        while self.count_for_exporter(key.exporter) >= MAX_TEMPLATES_PER_EXPORTER {
            if self.evict_oldest_for(Some(key.exporter)) {
                evicted = evicted.saturating_add(1);
            } else {
                break;
            }
        }

        // Enforce MAX_TOTAL_TEMPLATES.
        while self.templates.len() >= MAX_TOTAL_TEMPLATES {
            if self.evict_oldest_for(None) {
                evicted = evicted.saturating_add(1);
            } else {
                break;
            }
        }

        self.templates.insert(key, template);
        evicted
    }

    fn evict_expired(&mut self, now_secs: u64) -> u64 {
        let before = self.templates.len();
        self.templates
            .retain(|_, tpl| !is_expired(tpl.last_seen_secs, now_secs));
        u64::try_from(before.saturating_sub(self.templates.len())).unwrap_or(u64::MAX)
    }

    fn exporter_count(&self) -> usize {
        let mut set = HashSet::new();
        for k in self.templates.keys() {
            set.insert(k.exporter);
        }
        set.len()
    }

    fn count_for_exporter(&self, exporter: IpAddr) -> usize {
        self.templates
            .keys()
            .filter(|k| k.exporter == exporter)
            .count()
    }

    fn evict_stalest_exporter(&mut self) -> u64 {
        let mut newest_by_exporter: HashMap<IpAddr, u64> = HashMap::new();
        for (k, v) in &self.templates {
            let entry = newest_by_exporter.entry(k.exporter).or_insert(0);
            if v.last_seen_secs > *entry {
                *entry = v.last_seen_secs;
            }
        }
        let Some((stalest, _)) = newest_by_exporter.into_iter().min_by_key(|(_, ts)| *ts) else {
            return 0;
        };
        let before = self.templates.len();
        self.templates.retain(|k, _| k.exporter != stalest);
        u64::try_from(before.saturating_sub(self.templates.len())).unwrap_or(u64::MAX)
    }

    fn evict_oldest_for(&mut self, exporter: Option<IpAddr>) -> bool {
        let oldest_key = self
            .templates
            .iter()
            .filter(|(k, _)| exporter.is_none_or(|exp| k.exporter == exp))
            .min_by_key(|(_, tpl)| tpl.last_seen_secs)
            .map(|(k, _)| *k);
        if let Some(k) = oldest_key {
            self.templates.remove(&k);
            true
        } else {
            false
        }
    }
}

fn is_expired(last_seen_secs: u64, now_secs: u64) -> bool {
    now_secs.saturating_sub(last_seen_secs) > TEMPLATE_TTL_SECS
}

/// Bounded per-`(exporter, version, domain_id)` sampling interval cache.
#[derive(Debug, Default)]
pub struct SamplingTable {
    rates: HashMap<(IpAddr, FlowVersion, u32), (u32, u64)>,
}

impl SamplingTable {
    /// Create an empty sampling table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the sampling rate for `(exporter, version, domain_id)`, defaulting to `1`.
    pub fn rate(&self, exporter: IpAddr, version: FlowVersion, domain_id: u32) -> u32 {
        self.rates
            .get(&(exporter, version, domain_id))
            .map_or(1, |(r, _)| *r)
    }

    /// Store a sampling rate clamped to `1..=MAX_SAMPLING_RATE`.
    pub fn set(
        &mut self,
        exporter: IpAddr,
        version: FlowVersion,
        domain_id: u32,
        rate: u32,
        now_secs: u64,
    ) {
        let clamped = rate.clamp(1, MAX_SAMPLING_RATE);
        let key = (exporter, version, domain_id);
        if !self.rates.contains_key(&key) && self.rates.len() >= MAX_SAMPLING_ENTRIES {
            let oldest = self
                .rates
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(k, _)| *k);
            if let Some(k) = oldest {
                self.rates.remove(&k);
            }
        }
        self.rates.insert(key, (clamped, now_secs));
    }
}

/// Outcome of decoding a single data or options-data record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodedRecord {
    /// Decoded flow record (already scaled by `sampling_rate`).
    Flow(FlowRecord),
    /// Sampling interval learned from an options-data or inline record.
    Sampling(u32),
    /// Record skipped (e.g., incomplete address pair).
    Skipped,
}

/// Decode one record from `data` using `template` with zero heap allocation.
/// Returns `Some((record, bytes_consumed))`, or `None` if `data` is truncated before the end of the record.
#[allow(clippy::too_many_lines)]
pub fn decode_record_fields(
    template: &Template,
    data: &[u8],
    exporter: IpAddr,
    version: FlowVersion,
    timestamp_secs: u64,
    sampling_rate: u32,
) -> Option<(DecodedRecord, usize)> {
    let mut offset = 0usize;
    let mut src_ip: Option<IpAddr> = None;
    let mut dst_ip: Option<IpAddr> = None;
    let mut src_port: u16 = 0;
    let mut dst_port: u16 = 0;
    let mut proto: u8 = 0;
    let mut in_bytes: u64 = 0;
    let mut out_bytes: u64 = 0;
    let mut in_packets: u64 = 0;
    let mut out_packets: u64 = 0;
    let mut direction_egress: Option<bool> = None;
    let mut primary_sampling: Option<u32> = None;
    let mut fallback_sampling: Option<u32> = None;

    for field in &template.fields {
        let value = if field.length == VARLEN_SENTINEL {
            let first = *data.get(offset)?;
            offset = offset.checked_add(1)?;
            let len = if first < 255 {
                usize::from(first)
            } else {
                let len_bytes = data.get(offset..offset.checked_add(2)?)?;
                offset = offset.checked_add(2)?;
                usize::from(u16::from_be_bytes([len_bytes[0], len_bytes[1]]))
            };
            let end = offset.checked_add(len)?;
            let slice = data.get(offset..end)?;
            offset = end;
            slice
        } else {
            let len = usize::from(field.length);
            let end = offset.checked_add(len)?;
            let slice = data.get(offset..end)?;
            offset = end;
            slice
        };

        // Enterprise-specific IEs are skipped safely by length.
        if field.enterprise_id != 0 {
            continue;
        }

        match field.field_type {
            // IN_BYTES / octetDeltaCount or octetTotalCount
            1 | 85 => {
                if let Some(v) = read_be_u64(value) {
                    in_bytes = in_bytes.saturating_add(v);
                }
            }
            // IN_PKTS / packetDeltaCount or packetTotalCount
            2 | 86 => {
                if let Some(v) = read_be_u64(value) {
                    in_packets = in_packets.saturating_add(v);
                }
            }
            // OUT_BYTES
            23 => {
                if let Some(v) = read_be_u64(value) {
                    out_bytes = out_bytes.saturating_add(v);
                }
            }
            // OUT_PKTS
            24 => {
                if let Some(v) = read_be_u64(value) {
                    out_packets = out_packets.saturating_add(v);
                }
            }
            // PROTOCOL
            4 => {
                if let Some(b) = value.first() {
                    proto = *b;
                }
            }
            // L4_SRC_PORT
            7 => {
                if let Some(v) = read_be_u64(value) {
                    src_port = u16::try_from(v).unwrap_or(u16::MAX);
                }
            }
            // IPV4_SRC_ADDR
            8 if value.len() == 4 => {
                src_ip = Some(IpAddr::V4(Ipv4Addr::new(
                    value[0], value[1], value[2], value[3],
                )));
            }
            // L4_DST_PORT
            11 => {
                if let Some(v) = read_be_u64(value) {
                    dst_port = u16::try_from(v).unwrap_or(u16::MAX);
                }
            }
            // IPV4_DST_ADDR
            12 if value.len() == 4 => {
                dst_ip = Some(IpAddr::V4(Ipv4Addr::new(
                    value[0], value[1], value[2], value[3],
                )));
            }
            // IPV6_SRC_ADDR
            27 if value.len() == 16 => {
                let octets: [u8; 16] = value.try_into().ok()?;
                src_ip = Some(IpAddr::V6(Ipv6Addr::from(octets)));
            }
            // IPV6_DST_ADDR
            28 if value.len() == 16 => {
                let octets: [u8; 16] = value.try_into().ok()?;
                dst_ip = Some(IpAddr::V6(Ipv6Addr::from(octets)));
            }
            // DIRECTION (0 = ingress, 1 = egress)
            61 => {
                if let Some(b) = value.first() {
                    direction_egress = Some(*b == 1);
                }
            }
            // Sampling interval IEs: 34 (SAMPLING_INTERVAL), 50 (FLOW_SAMPLER_RANDOM_INTERVAL),
            // 305 (samplingPacketInterval).
            34 | 50 | 305 => {
                if let Some(v) = read_be_u64(value) {
                    let rate = u32::try_from(v).unwrap_or(MAX_SAMPLING_RATE);
                    if rate > 0 {
                        primary_sampling = Some(rate.clamp(1, MAX_SAMPLING_RATE));
                    }
                }
            }
            // Sampling fallback IE 309 (samplingSize when explicitly provided without 305).
            309 => {
                if let Some(v) = read_be_u64(value) {
                    let rate = u32::try_from(v).unwrap_or(MAX_SAMPLING_RATE);
                    if rate > 0 {
                        fallback_sampling = Some(rate.clamp(1, MAX_SAMPLING_RATE));
                    }
                }
            }
            _ => {}
        }
    }

    let learned_sampling = primary_sampling.or(fallback_sampling);
    if template.is_options {
        return Some((
            learned_sampling.map_or(DecodedRecord::Skipped, DecodedRecord::Sampling),
            offset,
        ));
    }

    let (Some(src_ip), Some(dst_ip)) = (src_ip, dst_ip) else {
        return Some((
            learned_sampling.map_or(DecodedRecord::Skipped, DecodedRecord::Sampling),
            offset,
        ));
    };

    let effective_rate = learned_sampling.unwrap_or(sampling_rate).max(1);
    let scale = u64::from(effective_rate);
    let bytes = in_bytes.saturating_add(out_bytes).saturating_mul(scale);
    let packets = in_packets.saturating_add(out_packets).saturating_mul(scale);

    Some((
        DecodedRecord::Flow(FlowRecord {
            exporter,
            version,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            proto,
            bytes,
            packets,
            sampling_rate: effective_rate,
            estimated: effective_rate > 1,
            timestamp_secs,
            direction_egress,
        }),
        offset,
    ))
}

#[inline]
pub(crate) fn be_u16(bytes: &[u8], at: usize) -> Option<u16> {
    let s = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

#[inline]
pub(crate) fn be_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let s = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_be_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 8 {
        return None;
    }
    let mut val = 0u64;
    for &b in bytes {
        val = (val << 8) | u64::from(b);
    }
    Some(val)
}
