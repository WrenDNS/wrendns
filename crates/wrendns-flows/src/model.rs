// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-001, ADR-102 (T48.1, ADR-1169) — core data types for `NetFlow` v9 and IPFIX decoding.

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Flow export wire protocol supported by the E0 spike.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowVersion {
    /// RFC 3954 `NetFlow` Version 9.
    NetFlowV9,
    /// RFC 7011 IPFIX (version 10).
    Ipfix,
}

impl FlowVersion {
    /// Numeric wire header version field.
    pub const fn wire_version(self) -> u16 {
        match self {
            Self::NetFlowV9 => 9,
            Self::Ipfix => 10,
        }
    }
}

/// Flow privacy level matching `docs/design/network-topology.md` §4.3 (`ADR-102`).
/// Level 3 refuses the collector outright.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyLevel {
    /// Full per-device minute/hour totals, 24 h per-device destinations, and network totals.
    Level0,
    /// Keyed-hashed device totals and network-wide totals; no destination addresses kept.
    Level1,
    /// Inside address dropped on decode; network-wide hourly totals only.
    Level2,
}

impl PrivacyLevel {
    /// Parse a numeric `telemetry.qlog.privacy_level`. Level 3 and above are refused.
    pub fn from_u8(level: u8) -> Result<Self, PrivacyError> {
        match level {
            0 => Ok(Self::Level0),
            1 => Ok(Self::Level1),
            2 => Ok(Self::Level2),
            3 => Err(PrivacyError::RefusedAtLevel3),
            other => Err(PrivacyError::InvalidLevel(other)),
        }
    }

    /// Numeric representation (`0..=2`).
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Level0 => 0,
            Self::Level1 => 1,
            Self::Level2 => 2,
        }
    }
}

/// Error returned when a privacy level cannot be used for the flow collector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyError {
    /// `docs/design/network-topology.md` §4.3: flow collection is refused at privacy level 3.
    RefusedAtLevel3,
    /// Outside `0..=3`.
    InvalidLevel(u8),
}

impl fmt::Display for PrivacyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RefusedAtLevel3 => f.write_str("flow collector is refused at privacy level 3"),
            Self::InvalidLevel(v) => write!(f, "invalid privacy level {v} (expected 0..=3)"),
        }
    }
}

impl std::error::Error for PrivacyError {}

/// One decoded flow record emitted from `NetFlow` v9 or IPFIX without allocating a per-packet Vec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowRecord {
    pub exporter: IpAddr,
    pub version: FlowVersion,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub bytes: u64,
    pub packets: u64,
    pub sampling_rate: u32,
    pub estimated: bool,
    pub timestamp_secs: u64,
    pub direction_egress: Option<bool>,
}

/// Summary of decoding a single UDP packet.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PacketOutcome {
    pub version: Option<FlowVersion>,
    pub flow_records: u64,
    pub template_records: u64,
    pub options_template_records: u64,
    pub options_data_records: u64,
    pub unknown_template_sets: u64,
    pub truncated_sets: u64,
    pub templates_evicted: u64,
    pub templates_withdrawn: u64,
}

/// Cumulative decoder counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodeStats {
    pub packets_ok: u64,
    pub packets_err: u64,
    pub v9_packets: u64,
    pub ipfix_packets: u64,
    pub flow_records: u64,
    pub sampled_flow_records: u64,
    pub template_records: u64,
    pub options_template_records: u64,
    pub options_data_records: u64,
    pub unknown_template_sets: u64,
    pub truncated_sets: u64,
    pub templates_evicted: u64,
    pub templates_withdrawn: u64,
}

impl DecodeStats {
    /// Merge a single packet's outcome into cumulative statistics.
    pub fn record(&mut self, outcome: PacketOutcome) {
        self.packets_ok = self.packets_ok.saturating_add(1);
        match outcome.version {
            Some(FlowVersion::NetFlowV9) => self.v9_packets = self.v9_packets.saturating_add(1),
            Some(FlowVersion::Ipfix) => self.ipfix_packets = self.ipfix_packets.saturating_add(1),
            None => {}
        }
        self.flow_records = self.flow_records.saturating_add(outcome.flow_records);
        self.template_records = self
            .template_records
            .saturating_add(outcome.template_records);
        self.options_template_records = self
            .options_template_records
            .saturating_add(outcome.options_template_records);
        self.options_data_records = self
            .options_data_records
            .saturating_add(outcome.options_data_records);
        self.unknown_template_sets = self
            .unknown_template_sets
            .saturating_add(outcome.unknown_template_sets);
        self.truncated_sets = self.truncated_sets.saturating_add(outcome.truncated_sets);
        self.templates_evicted = self
            .templates_evicted
            .saturating_add(outcome.templates_evicted);
        self.templates_withdrawn = self
            .templates_withdrawn
            .saturating_add(outcome.templates_withdrawn);
    }
}

/// Non-fatal packet decode error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// Packet shorter than the 2-byte version header or protocol header.
    PacketTooShort,
    /// Version field is neither 9 (`NetFlow` v9) nor 10 (IPFIX).
    UnsupportedVersion(u16),
    /// IPFIX header length is smaller than 16 or exceeds the received datagram length.
    InvalidLength,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PacketTooShort => f.write_str("flow packet too short"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported flow version {v}"),
            Self::InvalidLength => f.write_str("invalid flow packet length"),
        }
    }
}

impl std::error::Error for DecodeError {}
