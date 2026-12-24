//! REQ: DSC-004, DSC-015 (T25.6, ADR-908, ADR-1001) — the SNMP tables the infrastructure poller reads,
//! as pure functions: the roots of each table and its alternatives, the parse of walked varbinds into
//! typed [`Row`]s (the worker does this, so no raw varbind crosses the process boundary), and the
//! interpretation of those rows into inventory observations (the main process does this: the
//! uplink rule, the FDB ID to VLAN ID map, the bridge port to ifIndex map, LLDP neighbours).
//!
//! Nothing here does I/O or reads a clock. Device text is cut and cleaned on parse (ADR-908
//! "Untrusted strings"), and a malformed row is skipped and counted, never fatal.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use wrendns_config::SnmpTable;
use wrendns_observation::{Serial, SerialRank, SerialRole, normalise_serial};
use wrendns_snmp::oid::Oid;
use wrendns_snmp::pdu::{Value, VarBind};

use super::inventory::{NameKind, Observation, Source, is_randomized, sanitize};
use super::sources::{Ipv4Subnet, parse_mac};
use super::topology::{
    DeviceFact, NeighbourFact, PortFact, PortMacFact, TopologyFacts, cap_facts, fmt_mac,
    norm_remote_port, norm_topo_name, oper_word,
};

/// Device text kept per field (sysName and port names: 64 bytes, ADR-908).
pub(crate) const TEXT_MAX: usize = 64;
/// Serial text kept across the worker boundary (> `wrendns_observation::SERIAL_MAX` = 64 so
/// overlong serials are refused with `serial_refused: true` instead of truncated into collisions).
const SERIAL_TEXT_MAX: usize = 128;
/// More than this many learned MACs on a bridge port make it an uplink or trunk (ADR-908).
pub(crate) const UPLINK_MAC_LIMIT: usize = 8;
/// Interfaces kept per poll.
pub(crate) const MAX_IFACES: usize = 2_048;
/// ENTITY-MIB rows kept per poll (REQ: DSC-918, DSC-920, T31.9d).
pub(crate) const MAX_ENTITIES: usize = 2_048;
/// Health rows kept per poll for CPU, storage, and temperature tables (REQ: DSC-004, T45.1).
pub(crate) const MAX_HEALTH_ROWS: usize = 256;
/// LLDP neighbours kept per bridge or LLDP port (ADR-908: at most 4 per port).
pub(crate) const MAX_LLDP_PER_PORT: usize = 4;
/// RFC 6933 `IANAPhysicalClass` values used for serial ranking (T31.9d).
const ENTITY_CLASS_CHASSIS: u8 = 3;
const ENTITY_CLASS_MODULE: u8 = 9;
const ENTITY_CLASS_STACK: u8 = 11;
/// Maximum parent hops when walking `entPhysicalContainedIn` (cycle guard).
const ENTITY_PARENT_MAX_HOPS: usize = 32;

/// REQ: DSC-004 (T45.1) — classified `hrStorageType` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HrStorageKind {
    Ram,
    Disk,
}

/// A MAC address on the wire: `aa:bb:cc:dd:ee:ff`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Mac(pub(crate) [u8; 6]);

impl Mac {
    /// A MAC that can name a device: not all zero, not a group (multicast or broadcast) address.
    pub(crate) fn is_unicast(self) -> bool {
        self.0 != [0; 6] && self.0.first().is_some_and(|b| b & 0x01 == 0)
    }
}

impl std::fmt::Display for Mac {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [m0, m1, m2, m3, m4, m5] = self.0;
        write!(f, "{m0:02x}:{m1:02x}:{m2:02x}:{m3:02x}:{m4:02x}:{m5:02x}")
    }
}

impl std::fmt::Debug for Mac {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl Serialize for Mac {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Mac {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        parse_mac(&text)
            .map(Mac)
            .ok_or_else(|| serde::de::Error::custom("not a MAC address"))
    }
}

/// One thing the worker found in a table, typed. The worker sends these in batches; the main
/// process reads them with the caps of [`super::supervisor`] (ADR-908).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "k", rename_all = "snake_case")]
pub(crate) enum Row {
    /// An ARP entry: an address, its MAC and the interface it was learned on.
    Arp { ip: Ipv4Addr, mac: Mac, ifi: u32 },
    /// An interface: its index, name (ifName, else ifDescr), operational state, MAC, alias, and speed.
    Iface {
        index: u32,
        name: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        descr: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        oper: Option<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mac: Option<Mac>,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        alias: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        speed_mbps: Option<u64>,
    },
    /// REQ: DSC-918 (T38.10, ADR-1131 point 2) — `sysName.0` (never `sysDescr`).
    SysName { name: String },
    /// An address the agent holds itself, and the interface it is on.
    Own { ip: Ipv4Addr, ifi: u32 },
    /// A forwarding-table entry: a MAC, the bridge port it was learned on, the FDB ID (Q-BRIDGE
    /// only) and the status (3 = learned).
    Fdb {
        mac: Mac,
        port: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fdb: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<u8>,
    },
    /// `dot1dBasePortIfIndex`: a bridge port and its interface.
    PortIf { port: u32, ifi: u32 },
    /// `dot1qVlanFdbId`: the FDB ID a VLAN uses.
    VlanFdb { fdb: u32, vlan: u32 },
    /// An LLDP neighbour: the local port number it was seen on, its chassis MAC (when the chassis
    /// ID is a MAC address) or address or name, its port ID and subtype, and its system name.
    Lldp {
        port: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        chassis: Option<Mac>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        chassis_addr: Option<IpAddr>,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        chassis_name: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        port_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port_id_subtype: Option<u8>,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        port_desc: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        sys_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        man_addr: Option<IpAddr>,
    },
    /// An LLDP local port: its number, ID and description (to name the port a neighbour is on).
    LldpLoc {
        port: u32,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        id: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        desc: String,
    },
    /// REQ: DSC-918, DSC-920 (T31.9d) — one row of `entPhysicalTable`: index, IANA physical class
    /// (`3` chassis, `9` module, `11` stack), its parent index (`0` at top), serial, and model.
    Entity {
        index: u32,
        class: u8,
        #[serde(default)]
        contained_in: u32,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        serial: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        model: String,
    },
    /// REQ: DSC-918, DSC-920 (T31.9d) — `lldpLocChassisId` when `lldpLocChassisIdSubtype == 4`
    /// (`macAddress`) and the 6 octets are a unicast MAC.
    LldpLocChassis { mac: Mac },
    /// REQ: DSC-004 (T45.1) — IF-MIB octet and error counters (64-bit HC, else 32-bit fallback).
    IfCounter {
        index: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        in_octets: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        out_octets: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        in_errors: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        out_errors: Option<u64>,
    },
    /// REQ: DSC-004 (T45.1) — `dot3StatsDuplexStatus` (`false` = halfDuplex, `true` = fullDuplex).
    IfDuplex { index: u32, full_duplex: bool },
    /// REQ: DSC-004 (T45.1) — `hrProcessorLoad` (0..=100).
    HrCpu { index: u32, load_pct: u8 },
    /// REQ: DSC-004 (T45.1) — `hrStorageTable` row classified as RAM or disk/flash (omits free text).
    HrStorage {
        index: u32,
        kind: HrStorageKind,
        alloc_units: u32,
        size: u32,
        used: u32,
    },
    /// REQ: DSC-004 (T45.1) — `entPhySensorTable` Celsius reading scaled to millidegrees.
    SensorTemp { index: u32, millic: i32 },
}

/// One alternative of a table part (ADR-908 "Tables": the first alternative that answers is used).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum AltId {
    ArpPhysical,
    ArpMedia,
    IfTable,
    AddrNew,
    AddrOld,
    FdbQ,
    FdbD,
    BasePort,
    VlanCurrent,
    LldpRem,
    LldpLoc,
    EntityPhysical,
    LldpLocChassis,
    IfXCounter,
    IfCounter32,
    EtherlikeDuplex,
    HrProcessor,
    HrStorage,
    EntitySensor,
}

impl AltId {
    /// The MIB table's name, as the capability record shows it.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::ArpPhysical => "ipNetToPhysicalTable",
            Self::ArpMedia => "ipNetToMediaTable",
            Self::IfTable => "ifTable",
            Self::AddrNew => "ipAddressTable",
            Self::AddrOld => "ipAddrTable",
            Self::FdbQ => "dot1qTpFdbTable",
            Self::FdbD => "dot1dTpFdbTable",
            Self::BasePort => "dot1dBasePortIfIndex",
            Self::VlanCurrent => "dot1qVlanCurrentTable",
            Self::LldpRem => "lldpRemTable",
            Self::LldpLoc => "lldpLocPortTable",
            Self::EntityPhysical => "entPhysicalTable",
            Self::LldpLocChassis => "lldpLocChassisId",
            Self::IfXCounter => "ifXTableCounters",
            Self::IfCounter32 => "ifTableCounters",
            Self::EtherlikeDuplex => "dot3StatsTable",
            Self::HrProcessor => "hrProcessorTable",
            Self::HrStorage => "hrStorageTable",
            Self::EntitySensor => "entPhySensorTable",
        }
    }

    /// The alternative with this MIB name.
    pub(crate) fn from_name(n: &str) -> Option<Self> {
        ALL_ALTS.iter().copied().find(|a| a.name() == n)
    }

    /// The column roots read for the alternative, in order. The first is the probe's root: one
    /// GETNEXT on it says whether the table answers.
    pub(crate) const fn columns(self) -> &'static [&'static str] {
        match self {
            // ipNetToPhysicalPhysAddress, ipNetToPhysicalState.
            Self::ArpPhysical => &["1.3.6.1.2.1.4.35.1.4", "1.3.6.1.2.1.4.35.1.7"],
            // ipNetToMediaPhysAddress, ipNetToMediaType.
            Self::ArpMedia => &["1.3.6.1.2.1.4.22.1.2", "1.3.6.1.2.1.4.22.1.4"],
            // ifDescr, ifPhysAddress, ifOperStatus, ifName, ifAlias, ifHighSpeed, ifSpeed, sysName.
            Self::IfTable => &[
                "1.3.6.1.2.1.2.2.1.2",
                "1.3.6.1.2.1.2.2.1.6",
                "1.3.6.1.2.1.2.2.1.8",
                "1.3.6.1.2.1.31.1.1.1.1",
                "1.3.6.1.2.1.31.1.1.1.18",
                "1.3.6.1.2.1.31.1.1.1.15",
                "1.3.6.1.2.1.2.2.1.5",
                "1.3.6.1.2.1.1.5",
            ],
            // ipAddressIfIndex.
            Self::AddrNew => &["1.3.6.1.2.1.4.34.1.3"],
            // ipAdEntIfIndex.
            Self::AddrOld => &["1.3.6.1.2.1.4.20.1.2"],
            // dot1qTpFdbPort, dot1qTpFdbStatus.
            Self::FdbQ => &["1.3.6.1.2.1.17.7.1.2.2.1.2", "1.3.6.1.2.1.17.7.1.2.2.1.3"],
            // dot1dTpFdbPort, dot1dTpFdbStatus.
            Self::FdbD => &["1.3.6.1.2.1.17.4.3.1.2", "1.3.6.1.2.1.17.4.3.1.3"],
            Self::BasePort => &["1.3.6.1.2.1.17.1.4.1.2"],
            // dot1qVlanFdbId.
            Self::VlanCurrent => &["1.3.6.1.2.1.17.7.1.4.2.1.3"],
            // lldpRemChassisId, lldpRemChassisIdSubtype, lldpRemPortId, PortDesc, SysName,
            // lldpRemPortIdSubtype, lldpRemManAddrIfSubtype.
            Self::LldpRem => &[
                "1.0.8802.1.1.2.1.4.1.1.5",
                "1.0.8802.1.1.2.1.4.1.1.4",
                "1.0.8802.1.1.2.1.4.1.1.7",
                "1.0.8802.1.1.2.1.4.1.1.8",
                "1.0.8802.1.1.2.1.4.1.1.9",
                "1.0.8802.1.1.2.1.4.1.1.6",
                "1.0.8802.1.1.2.1.4.2.1.3",
            ],
            // lldpLocPortId, lldpLocPortDesc.
            Self::LldpLoc => &["1.0.8802.1.1.2.1.3.7.1.3", "1.0.8802.1.1.2.1.3.7.1.4"],
            // entPhysicalClass, entPhysicalContainedIn, entPhysicalSerialNum, entPhysicalModelName.
            Self::EntityPhysical => &[
                "1.3.6.1.2.1.47.1.1.1.1.5",
                "1.3.6.1.2.1.47.1.1.1.1.4",
                "1.3.6.1.2.1.47.1.1.1.1.11",
                "1.3.6.1.2.1.47.1.1.1.1.13",
            ],
            // lldpLocChassisIdSubtype, lldpLocChassisId (scalars, .0; T31.9d).
            Self::LldpLocChassis => &["1.0.8802.1.1.2.1.3.1", "1.0.8802.1.1.2.1.3.2"],
            // ifHCInOctets, ifHCOutOctets, ifInErrors, ifOutErrors (T45.1).
            Self::IfXCounter => &[
                "1.3.6.1.2.1.31.1.1.1.6",
                "1.3.6.1.2.1.31.1.1.1.10",
                "1.3.6.1.2.1.2.2.1.14",
                "1.3.6.1.2.1.2.2.1.20",
            ],
            // ifInOctets, ifOutOctets, ifInErrors, ifOutErrors (32-bit fallback, T45.1).
            Self::IfCounter32 => &[
                "1.3.6.1.2.1.2.2.1.10",
                "1.3.6.1.2.1.2.2.1.16",
                "1.3.6.1.2.1.2.2.1.14",
                "1.3.6.1.2.1.2.2.1.20",
            ],
            // dot3StatsDuplexStatus (T45.1).
            Self::EtherlikeDuplex => &["1.3.6.1.2.1.10.7.2.1.19"],
            // hrProcessorLoad (T45.1).
            Self::HrProcessor => &["1.3.6.1.2.1.25.3.3.1.2"],
            // hrStorageType, hrStorageAllocationUnits, hrStorageSize, hrStorageUsed (T45.1).
            // Free-text hrStorageDescr is intentionally omitted.
            Self::HrStorage => &[
                "1.3.6.1.2.1.25.2.3.1.2",
                "1.3.6.1.2.1.25.2.3.1.4",
                "1.3.6.1.2.1.25.2.3.1.5",
                "1.3.6.1.2.1.25.2.3.1.6",
            ],
            // entPhySensorType, Scale, Precision, Value, OperStatus (T45.1).
            Self::EntitySensor => &[
                "1.3.6.1.2.1.99.1.1.1.1",
                "1.3.6.1.2.1.99.1.1.1.2",
                "1.3.6.1.2.1.99.1.1.1.3",
                "1.3.6.1.2.1.99.1.1.1.4",
                "1.3.6.1.2.1.99.1.1.1.5",
            ],
        }
    }
}

pub(crate) const ALL_ALTS: [AltId; 19] = [
    AltId::ArpPhysical,
    AltId::ArpMedia,
    AltId::IfTable,
    AltId::AddrNew,
    AltId::AddrOld,
    AltId::FdbQ,
    AltId::FdbD,
    AltId::BasePort,
    AltId::VlanCurrent,
    AltId::LldpRem,
    AltId::LldpLoc,
    AltId::EntityPhysical,
    AltId::LldpLocChassis,
    AltId::IfXCounter,
    AltId::IfCounter32,
    AltId::EtherlikeDuplex,
    AltId::HrProcessor,
    AltId::HrStorage,
    AltId::EntitySensor,
];

/// One part of a table group: its alternatives, tried in order.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PartDef {
    pub(crate) table: SnmpTable,
    pub(crate) part: &'static str,
    pub(crate) alts: &'static [AltId],
}

/// The parts of every table group (ADR-908 "Tables"). The first part of a group is its main one;
/// the others only improve what the main one says (names for ports, VLAN IDs, local ports).
pub(crate) const PARTS: &[PartDef] = &[
    PartDef {
        table: SnmpTable::Arp,
        part: "arp",
        alts: &[AltId::ArpPhysical, AltId::ArpMedia],
    },
    PartDef {
        table: SnmpTable::Ifmib,
        part: "interfaces",
        alts: &[AltId::IfTable],
    },
    PartDef {
        table: SnmpTable::Ifmib,
        part: "addresses",
        alts: &[AltId::AddrNew, AltId::AddrOld],
    },
    PartDef {
        table: SnmpTable::Ifmib,
        part: "entity",
        alts: &[AltId::EntityPhysical],
    },
    PartDef {
        table: SnmpTable::Bridge,
        part: "forwarding",
        alts: &[AltId::FdbQ, AltId::FdbD],
    },
    PartDef {
        table: SnmpTable::Bridge,
        part: "ports",
        alts: &[AltId::BasePort],
    },
    PartDef {
        table: SnmpTable::Bridge,
        part: "vlans",
        alts: &[AltId::VlanCurrent],
    },
    PartDef {
        table: SnmpTable::Lldp,
        part: "neighbours",
        alts: &[AltId::LldpRem],
    },
    PartDef {
        table: SnmpTable::Lldp,
        part: "local_ports",
        alts: &[AltId::LldpLoc],
    },
    PartDef {
        table: SnmpTable::Lldp,
        part: "local_chassis",
        alts: &[AltId::LldpLocChassis],
    },
    PartDef {
        table: SnmpTable::IfCounters,
        part: "counters",
        alts: &[AltId::IfXCounter, AltId::IfCounter32],
    },
    PartDef {
        table: SnmpTable::Etherlike,
        part: "duplex",
        alts: &[AltId::EtherlikeDuplex],
    },
    PartDef {
        table: SnmpTable::HostResources,
        part: "cpu",
        alts: &[AltId::HrProcessor],
    },
    PartDef {
        table: SnmpTable::HostResources,
        part: "storage",
        alts: &[AltId::HrStorage],
    },
    PartDef {
        table: SnmpTable::EntitySensor,
        part: "sensors",
        alts: &[AltId::EntitySensor],
    },
];

/// The parts a table group polls.
pub(crate) fn parts_of(table: SnmpTable) -> impl Iterator<Item = &'static PartDef> {
    PARTS.iter().filter(move |p| p.table == table)
}

/// sysObjectID.0 (read once, for the capability record).
pub(crate) const SYS_OBJECT_ID: &str = "1.3.6.1.2.1.1.2.0";

/// How a parse went: what it kept and what it skipped.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Parsed {
    pub(crate) rows: Vec<Row>,
    /// IPv6 entries that were counted and left out (M25 is IPv4 only).
    pub(crate) ipv6_ignored: u32,
    /// Entries that were malformed or in a state that isn't an address binding.
    pub(crate) skipped: u32,
}

/// The arcs of `oid` after `root`, when `oid` is under it.
fn suffix<'a>(oid: &'a Oid, root: &Oid) -> Option<&'a [u32]> {
    let arcs = oid.arcs();
    if !arcs.starts_with(root.arcs()) {
        return None;
    }
    arcs.get(root.arcs().len()..)
}

fn int(v: &Value) -> Option<i64> {
    match v {
        Value::Integer(i) => Some(*i),
        Value::Gauge32(n) | Value::Counter32(n) | Value::TimeTicks(n) => Some(i64::from(*n)),
        _ => None,
    }
}

fn octets(v: &Value) -> Option<&[u8]> {
    match v {
        Value::OctetString(b) => Some(b.as_slice()),
        _ => None,
    }
}

fn mac_of(v: &Value) -> Option<Mac> {
    let b: [u8; 6] = octets(v)?.try_into().ok()?;
    Some(Mac(b))
}

/// Device text as plain text, cut to [`TEXT_MAX`] (ADR-908 "Untrusted strings").
fn text_of(v: &Value) -> String {
    let Some(b) = octets(v) else {
        return String::new();
    };
    let cut = b.get(..b.len().min(255)).unwrap_or(b);
    sanitize(&String::from_utf8_lossy(cut), TEXT_MAX)
}

/// Serial text as plain text, bounded to [`SERIAL_TEXT_MAX`] (> `SERIAL_MAX` = 64 so overlong
/// serials are refused with `serial_refused: true` rather than truncated into collisions).
fn serial_text_of(v: &Value) -> String {
    let Some(b) = octets(v) else {
        return String::new();
    };
    let cut = b.get(..b.len().min(255)).unwrap_or(b);
    sanitize(&String::from_utf8_lossy(cut), SERIAL_TEXT_MAX)
}

/// An ID or port name that may be a MAC or binary: text when it is printable, else hex.
fn id_text(v: &Value) -> String {
    let Some(b) = octets(v) else {
        return String::new();
    };
    let cut = b.get(..b.len().min(64)).unwrap_or(b);
    if !cut.is_empty() && cut.iter().all(|c| (0x20..0x7f).contains(c)) {
        sanitize(&String::from_utf8_lossy(cut), TEXT_MAX)
    } else {
        let hex: Vec<String> = cut.iter().take(16).map(|c| format!("{c:02x}")).collect();
        hex.join(":")
    }
}

fn u32_of(i: i64) -> Option<u32> {
    u32::try_from(i).ok()
}

fn root(text: &str) -> Option<Oid> {
    Oid::parse(text)
}

fn ipv4_of(arcs: &[u32]) -> Option<Ipv4Addr> {
    let [a, b, c, d] = arcs else {
        return None;
    };
    Some(Ipv4Addr::new(
        u8::try_from(*a).ok()?,
        u8::try_from(*b).ok()?,
        u8::try_from(*c).ok()?,
        u8::try_from(*d).ok()?,
    ))
}

fn mac_from_arcs(arcs: &[u32]) -> Option<Mac> {
    let mut out = [0u8; 6];
    if arcs.len() != 6 {
        return None;
    }
    for (slot, arc) in out.iter_mut().zip(arcs) {
        *slot = u8::try_from(*arc).ok()?;
    }
    Some(Mac(out))
}

/// Parses the walked columns of one alternative into rows. `walks` holds one walk per column of
/// [`AltId::columns`], in that order (a column that wasn't read is empty).
pub(crate) fn parse(alt: AltId, walks: &[Vec<VarBind>]) -> Parsed {
    let empty: Vec<VarBind> = Vec::new();
    let col = |i: usize| walks.get(i).unwrap_or(&empty);
    match alt {
        AltId::ArpPhysical => parse_arp_physical(col(0), col(1)),
        AltId::ArpMedia => parse_arp_media(col(0), col(1)),
        AltId::IfTable => parse_ifs(walks),
        AltId::AddrNew => parse_addr_new(col(0)),
        AltId::AddrOld => parse_addr_old(col(0)),
        AltId::FdbQ => parse_fdb_q(col(0), col(1)),
        AltId::FdbD => parse_fdb_d(col(0), col(1)),
        AltId::BasePort => parse_base_port(col(0)),
        AltId::VlanCurrent => parse_vlan_fdb(col(0)),
        AltId::LldpRem => parse_lldp_rem(walks),
        AltId::LldpLoc => parse_lldp_loc(col(0), col(1)),
        AltId::EntityPhysical => parse_entity(col(0), col(1), col(2), col(3)),
        AltId::LldpLocChassis => parse_lldp_loc_chassis(col(0), col(1)),
        AltId::IfXCounter | AltId::IfCounter32 => parse_if_counters(alt, walks),
        AltId::EtherlikeDuplex => parse_etherlike_duplex(col(0)),
        AltId::HrProcessor => parse_hr_processor(col(0)),
        AltId::HrStorage => parse_hr_storage(walks),
        AltId::EntitySensor => parse_entity_sensor(walks),
    }
}

/// Reads an unsigned counter from Counter64, Counter32, Gauge32, or a non-negative Integer.
fn counter_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Counter64(n) => Some(*n),
        Value::Counter32(n) | Value::Gauge32(n) => Some(u64::from(*n)),
        Value::Integer(i) => u64::try_from(*i).ok(),
        _ => None,
    }
}

#[derive(Default)]
struct CounterBuilder {
    in_octets: Option<u64>,
    out_octets: Option<u64>,
    in_errors: Option<u64>,
    out_errors: Option<u64>,
}

/// REQ: DSC-004 (T45.1) — IF-MIB octet and error counters (64-bit `ifXTableCounters` or 32-bit
/// `ifTableCounters` fallback), capped at [`MAX_IFACES`].
fn parse_if_counters(alt: AltId, walks: &[Vec<VarBind>]) -> Parsed {
    let mut out = Parsed::default();
    let cols = alt.columns();
    let empty: Vec<VarBind> = Vec::new();
    let walk = |i: usize| walks.get(i).unwrap_or(&empty);
    let root_of = |i: usize| cols.get(i).and_then(|t| root(t));
    let mut by: BTreeMap<u32, CounterBuilder> = BTreeMap::new();
    for col_idx in 0..4usize {
        let Some(r) = root_of(col_idx) else {
            continue;
        };
        for vb in walk(col_idx) {
            let Some([idx]) = suffix(&vb.oid, &r) else {
                out.skipped = out.skipped.saturating_add(1);
                continue;
            };
            let Some(val) = counter_u64(&vb.value) else {
                out.skipped = out.skipped.saturating_add(1);
                continue;
            };
            if by.len() >= MAX_IFACES && !by.contains_key(idx) {
                out.skipped = out.skipped.saturating_add(1);
                continue;
            }
            let b = by.entry(*idx).or_default();
            match col_idx {
                0 => b.in_octets = Some(val),
                1 => b.out_octets = Some(val),
                2 => b.in_errors = Some(val),
                3 => b.out_errors = Some(val),
                _ => {}
            }
        }
    }
    for (index, b) in by {
        out.rows.push(Row::IfCounter {
            index,
            in_octets: b.in_octets,
            out_octets: b.out_octets,
            in_errors: b.in_errors,
            out_errors: b.out_errors,
        });
    }
    out
}

/// REQ: DSC-004 (T45.1) — `dot3StatsDuplexStatus`: 2 = halfDuplex (`false`), 3 = fullDuplex
/// (`true`); 1 (`unknown`) and out-of-range values are skipped.
fn parse_etherlike_duplex(duplex: &[VarBind]) -> Parsed {
    let mut out = Parsed::default();
    let Some(r) = AltId::EtherlikeDuplex
        .columns()
        .first()
        .and_then(|t| root(t))
    else {
        return out;
    };
    let mut by: BTreeMap<u32, bool> = BTreeMap::new();
    for vb in duplex {
        let Some([idx]) = suffix(&vb.oid, &r) else {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        };
        let full_duplex = match int(&vb.value) {
            Some(2) => false,
            Some(3) => true,
            _ => {
                out.skipped = out.skipped.saturating_add(1);
                continue;
            }
        };
        if by.len() >= MAX_IFACES && !by.contains_key(idx) {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        }
        by.insert(*idx, full_duplex);
    }
    for (index, full_duplex) in by {
        out.rows.push(Row::IfDuplex { index, full_duplex });
    }
    out
}

/// REQ: DSC-004 (T45.1) — `hrProcessorLoad`: accepts integer values 0..=100, capped at
/// [`MAX_HEALTH_ROWS`].
fn parse_hr_processor(loads: &[VarBind]) -> Parsed {
    let mut out = Parsed::default();
    let Some(r) = AltId::HrProcessor.columns().first().and_then(|t| root(t)) else {
        return out;
    };
    let mut by: BTreeMap<u32, u8> = BTreeMap::new();
    for vb in loads {
        let Some([idx]) = suffix(&vb.oid, &r) else {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        };
        let Some(pct) = int(&vb.value)
            .filter(|v| (0..=100).contains(v))
            .and_then(|v| u8::try_from(v).ok())
        else {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        };
        if by.len() >= MAX_HEALTH_ROWS && !by.contains_key(idx) {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        }
        by.insert(*idx, pct);
    }
    for (index, load_pct) in by {
        out.rows.push(Row::HrCpu { index, load_pct });
    }
    out
}

#[derive(Default)]
struct HrStorageBuilder {
    kind: Option<HrStorageKind>,
    alloc_units: Option<u32>,
    size: Option<u32>,
    used: Option<u32>,
}

/// REQ: DSC-004 (T45.1) — `hrStorageTable`: classifies `hrStorageRam` (`...25.2.1.2`) as RAM and
/// `hrStorageFixedDisk` (`...25.2.1.4`) / `hrStorageFlashMemory` (`...25.2.1.9`) as disk.
/// Omits free-text `hrStorageDescr`.
fn parse_hr_storage(walks: &[Vec<VarBind>]) -> Parsed {
    const OID_RAM: &str = "1.3.6.1.2.1.25.2.1.2";
    const OID_FIXED_DISK: &str = "1.3.6.1.2.1.25.2.1.4";
    const OID_FLASH: &str = "1.3.6.1.2.1.25.2.1.9";
    let mut out = Parsed::default();
    let cols = AltId::HrStorage.columns();
    let empty: Vec<VarBind> = Vec::new();
    let walk = |i: usize| walks.get(i).unwrap_or(&empty);
    let root_of = |i: usize| cols.get(i).and_then(|t| root(t));
    let (Some(r_type), Some(r_alloc), Some(r_size), Some(r_used)) =
        (root_of(0), root_of(1), root_of(2), root_of(3))
    else {
        return out;
    };
    let (Some(oid_ram), Some(oid_disk), Some(oid_flash)) =
        (root(OID_RAM), root(OID_FIXED_DISK), root(OID_FLASH))
    else {
        return out;
    };
    let mut by: BTreeMap<u32, HrStorageBuilder> = BTreeMap::new();
    for vb in walk(0) {
        let Some([idx]) = suffix(&vb.oid, &r_type) else {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        };
        let kind = match &vb.value {
            Value::Oid(o) if *o == oid_ram => Some(HrStorageKind::Ram),
            Value::Oid(o) if *o == oid_disk || *o == oid_flash => Some(HrStorageKind::Disk),
            _ => None,
        };
        let Some(kind) = kind else {
            continue;
        };
        if by.len() >= MAX_HEALTH_ROWS && !by.contains_key(idx) {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        }
        by.entry(*idx).or_default().kind = Some(kind);
    }
    for vb in walk(1) {
        if let Some([idx]) = suffix(&vb.oid, &r_alloc)
            && let Some(b) = by.get_mut(idx)
            && let Some(v) = int(&vb.value).and_then(u32_of).filter(|v| *v > 0)
        {
            b.alloc_units = Some(v);
        }
    }
    for vb in walk(2) {
        if let Some([idx]) = suffix(&vb.oid, &r_size)
            && let Some(b) = by.get_mut(idx)
            && let Some(v) = int(&vb.value).and_then(u32_of).filter(|v| *v > 0)
        {
            b.size = Some(v);
        }
    }
    for vb in walk(3) {
        if let Some([idx]) = suffix(&vb.oid, &r_used)
            && let Some(b) = by.get_mut(idx)
            && let Some(v) = int(&vb.value).and_then(u32_of)
        {
            b.used = Some(v);
        }
    }
    for (index, b) in by {
        if let (Some(kind), Some(alloc_units), Some(size), Some(used)) =
            (b.kind, b.alloc_units, b.size, b.used)
        {
            out.rows.push(Row::HrStorage {
                index,
                kind,
                alloc_units,
                size,
                used: used.min(size),
            });
        } else {
            out.skipped = out.skipped.saturating_add(1);
        }
    }
    out
}

#[derive(Default)]
struct SensorBuilder {
    sensor_type: Option<i64>,
    scale: Option<i64>,
    precision: Option<i64>,
    value: Option<i64>,
    oper_status: Option<i64>,
}

/// REQ: DSC-004 (T45.1) — `entPhySensorTable`: keeps Celsius (`8`) sensors whose `operStatus` is
/// `ok` (`1`, or absent), converts `value * 10^(3*(scale - 9) - precision + 3)` to millidegrees,
/// and keeps finite values in `-50.0..=200.0` °C.
#[allow(clippy::cast_possible_truncation)] // clamped to -50_000.0..=200_000.0 before rounding to i32
fn parse_entity_sensor(walks: &[Vec<VarBind>]) -> Parsed {
    let mut out = Parsed::default();
    let cols = AltId::EntitySensor.columns();
    let empty: Vec<VarBind> = Vec::new();
    let walk = |i: usize| walks.get(i).unwrap_or(&empty);
    let root_of = |i: usize| cols.get(i).and_then(|t| root(t));
    let (Some(r_type), Some(r_scale), Some(r_prec), Some(r_val), Some(r_oper)) =
        (root_of(0), root_of(1), root_of(2), root_of(3), root_of(4))
    else {
        return out;
    };
    let mut by: BTreeMap<u32, SensorBuilder> = BTreeMap::new();
    for vb in walk(0) {
        let Some([idx]) = suffix(&vb.oid, &r_type) else {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        };
        let Some(st) = int(&vb.value) else {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        };
        if st != 8 {
            continue;
        }
        if by.len() >= MAX_HEALTH_ROWS && !by.contains_key(idx) {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        }
        by.entry(*idx).or_default().sensor_type = Some(st);
    }
    for (col_idx, col_root) in [(1usize, r_scale), (2, r_prec), (3, r_val), (4, r_oper)] {
        for vb in walk(col_idx) {
            if let Some([idx]) = suffix(&vb.oid, &col_root)
                && let Some(b) = by.get_mut(idx)
                && let Some(v) = int(&vb.value)
            {
                match col_idx {
                    1 => b.scale = Some(v),
                    2 => b.precision = Some(v),
                    3 => b.value = Some(v),
                    4 => b.oper_status = Some(v),
                    _ => {}
                }
            }
        }
    }
    for (index, b) in by {
        if b.sensor_type != Some(8) || b.oper_status.is_some_and(|s| s != 1) {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        }
        let scale = b.scale.unwrap_or(9);
        let precision = b.precision.unwrap_or(0);
        let Some(raw_val) = b.value else {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        };
        if !(1..=17).contains(&scale)
            || !(-8..=9).contains(&precision)
            || !(-1_000_000_000..=1_000_000_000).contains(&raw_val)
        {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        }
        let Some(exp) = scale
            .checked_sub(9)
            .and_then(|s| s.checked_mul(3))
            .and_then(|s| s.checked_sub(precision))
            .and_then(|s| s.checked_add(3))
            .and_then(|e| i32::try_from(e).ok())
        else {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        };
        let Ok(val_i32) = i32::try_from(raw_val) else {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        };
        let mc = f64::from(val_i32) * 10f64.powi(exp);
        if !mc.is_finite() || !(-50_000.0..=200_000.0).contains(&mc) {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        }
        out.rows.push(Row::SensorTemp {
            index,
            millic: mc.round() as i32,
        });
    }
    out
}

/// `ipNetToPhysicalTable`: index ifIndex, address type, address length, address. Type 1 with four
/// octets is IPv4; the IPv6 types are counted and ignored. A state of invalid, unknown or
/// incomplete is not a binding.
fn parse_arp_physical(macs: &[VarBind], states: &[VarBind]) -> Parsed {
    let mut out = Parsed::default();
    let (Some(mac_root), Some(state_root)) = (
        AltId::ArpPhysical.columns().first().and_then(|t| root(t)),
        AltId::ArpPhysical.columns().get(1).and_then(|t| root(t)),
    ) else {
        return out;
    };
    let mut state: HashMap<(u32, Ipv4Addr), i64> = HashMap::new();
    for vb in states {
        if let Some([ifi, 1, 4, addr @ ..]) = suffix(&vb.oid, &state_root)
            && let (Some(ip), Some(s)) = (ipv4_of(addr), int(&vb.value))
        {
            state.insert((*ifi, ip), s);
        }
    }
    for vb in macs {
        let Some(rest) = suffix(&vb.oid, &mac_root) else {
            continue;
        };
        match rest {
            [ifi, 1, 4, addr @ ..] => {
                let (Some(ip), Some(mac)) = (ipv4_of(addr), mac_of(&vb.value)) else {
                    out.skipped = out.skipped.saturating_add(1);
                    continue;
                };
                // reachable(1), stale(2), delay(3), probe(4) are bindings; invalid(5), unknown(6)
                // and incomplete(7) are not.
                if state.get(&(*ifi, ip)).is_some_and(|s| !(1..=4).contains(s)) {
                    out.skipped = out.skipped.saturating_add(1);
                    continue;
                }
                out.rows.push(Row::Arp { ip, mac, ifi: *ifi });
            }
            // ipv6(2), ipv6z(4) and anything else with another length.
            [_, _, _, ..] => out.ipv6_ignored = out.ipv6_ignored.saturating_add(1),
            _ => out.skipped = out.skipped.saturating_add(1),
        }
    }
    out
}

/// `ipNetToMediaTable`: index ifIndex and the IPv4 address. Type invalid(2) is not a binding.
fn parse_arp_media(macs: &[VarBind], types: &[VarBind]) -> Parsed {
    let mut out = Parsed::default();
    let (Some(mac_root), Some(type_root)) = (
        AltId::ArpMedia.columns().first().and_then(|t| root(t)),
        AltId::ArpMedia.columns().get(1).and_then(|t| root(t)),
    ) else {
        return out;
    };
    let mut kind: HashMap<(u32, Ipv4Addr), i64> = HashMap::new();
    for vb in types {
        if let Some([ifi, addr @ ..]) = suffix(&vb.oid, &type_root)
            && let (Some(ip), Some(t)) = (ipv4_of(addr), int(&vb.value))
        {
            kind.insert((*ifi, ip), t);
        }
    }
    for vb in macs {
        let Some([ifi, addr @ ..]) = suffix(&vb.oid, &mac_root) else {
            continue;
        };
        let (Some(ip), Some(mac)) = (ipv4_of(addr), mac_of(&vb.value)) else {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        };
        if kind.get(&(*ifi, ip)) == Some(&2) {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        }
        out.rows.push(Row::Arp { ip, mac, ifi: *ifi });
    }
    out
}

/// One interface being assembled from the columns of ifTable and ifXTable.
#[derive(Default)]
struct IfaceBuilder {
    descr: String,
    name: String,
    oper: Option<u8>,
    mac: Option<Mac>,
    alias: String,
    high_speed: Option<u64>,
    speed_bps: Option<u64>,
}

/// One LLDP neighbour being assembled from the columns of `lldpRemTable`.
#[derive(Default)]
struct LldpBuilder {
    chassis: Option<Vec<u8>>,
    csub: Option<i64>,
    port_id: Option<Vec<u8>>,
    psub: Option<u8>,
    port_desc: String,
    sys_name: String,
    man_addr: Option<IpAddr>,
}

/// An LLDP remote entry's index: time mark, local port number, remote index.
type LldpKey = (u32, u32, u32);

/// The builder of interface `idx`, unless the cap of interfaces is reached.
fn entry(by: &mut BTreeMap<u32, IfaceBuilder>, idx: u32) -> Option<&mut IfaceBuilder> {
    if by.len() >= MAX_IFACES && !by.contains_key(&idx) {
        return None;
    }
    Some(by.entry(idx).or_default())
}

/// ifTable, ifXTable, and `sysName.0`: one row per interface, named by ifName, else ifDescr.
#[allow(clippy::too_many_lines)]
fn parse_ifs(walks: &[Vec<VarBind>]) -> Parsed {
    let mut out = Parsed::default();
    let cols = AltId::IfTable.columns();
    let empty: Vec<VarBind> = Vec::new();
    let col = |i: usize| walks.get(i).unwrap_or(&empty);
    let root_of = |i: usize| cols.get(i).and_then(|t| root(t));
    let (Some(r_descr), Some(r_mac), Some(r_oper), Some(r_name)) =
        (root_of(0), root_of(1), root_of(2), root_of(3))
    else {
        return out;
    };
    let (r_alias, r_high_speed, r_speed, r_sys_name) =
        (root_of(4), root_of(5), root_of(6), root_of(7));
    let mut by: BTreeMap<u32, IfaceBuilder> = BTreeMap::new();
    for vb in col(0) {
        if let Some([i]) = suffix(&vb.oid, &r_descr)
            && let Some(b) = entry(&mut by, *i)
        {
            b.descr = text_of(&vb.value);
        }
    }
    for vb in col(3) {
        if let Some([i]) = suffix(&vb.oid, &r_name)
            && let Some(b) = entry(&mut by, *i)
        {
            b.name = text_of(&vb.value);
        }
    }
    for vb in col(2) {
        if let Some([i]) = suffix(&vb.oid, &r_oper)
            && let Some(b) = entry(&mut by, *i)
        {
            b.oper = int(&vb.value).and_then(|v| u8::try_from(v).ok());
        }
    }
    for vb in col(1) {
        if let Some([i]) = suffix(&vb.oid, &r_mac)
            && let Some(b) = entry(&mut by, *i)
        {
            b.mac = mac_of(&vb.value).filter(|m| m.is_unicast());
        }
    }
    if let Some(r_alias) = &r_alias {
        for vb in col(4) {
            if let Some([i]) = suffix(&vb.oid, r_alias)
                && let Some(b) = entry(&mut by, *i)
            {
                b.alias = text_of(&vb.value);
            }
        }
    }
    if let Some(r_high_speed) = &r_high_speed {
        for vb in col(5) {
            if let Some([i]) = suffix(&vb.oid, r_high_speed)
                && let Some(b) = entry(&mut by, *i)
            {
                b.high_speed = int(&vb.value).and_then(|v| u64::try_from(v).ok());
            }
        }
    }
    if let Some(r_speed) = &r_speed {
        for vb in col(6) {
            if let Some([i]) = suffix(&vb.oid, r_speed)
                && let Some(b) = entry(&mut by, *i)
            {
                b.speed_bps = int(&vb.value).and_then(|v| u64::try_from(v).ok());
            }
        }
    }
    for (index, b) in by {
        let name = if b.name.is_empty() {
            b.descr.clone()
        } else {
            b.name
        };
        let speed_mbps = b.high_speed.filter(|s| *s > 0).or_else(|| {
            b.speed_bps
                .filter(|bps| *bps >= 1_000_000)
                .map(|bps| bps / 1_000_000)
        });
        out.rows.push(Row::Iface {
            index,
            name,
            descr: b.descr,
            oper: b.oper,
            mac: b.mac,
            alias: b.alias,
            speed_mbps,
        });
    }
    if let Some(r_sys_name) = &r_sys_name {
        for vb in col(7) {
            if suffix(&vb.oid, r_sys_name) == Some(&[0]) {
                let name = text_of(&vb.value);
                if !name.is_empty() {
                    out.rows.push(Row::SysName { name });
                    break;
                }
            }
        }
    }
    out
}

/// `ipAddressTable`: the interface of each address; index address type, length, address.
fn parse_addr_new(ifs: &[VarBind]) -> Parsed {
    let mut out = Parsed::default();
    let Some(r) = AltId::AddrNew.columns().first().and_then(|t| root(t)) else {
        return out;
    };
    for vb in ifs {
        match suffix(&vb.oid, &r) {
            Some([1, 4, addr @ ..]) => {
                if let (Some(ip), Some(ifi)) = (ipv4_of(addr), int(&vb.value).and_then(u32_of)) {
                    out.rows.push(Row::Own { ip, ifi });
                } else {
                    out.skipped = out.skipped.saturating_add(1);
                }
            }
            Some([_, _, ..]) => out.ipv6_ignored = out.ipv6_ignored.saturating_add(1),
            _ => out.skipped = out.skipped.saturating_add(1),
        }
    }
    out
}

/// `ipAddrTable`: index is the IPv4 address; the value is its interface.
fn parse_addr_old(ifs: &[VarBind]) -> Parsed {
    let mut out = Parsed::default();
    let Some(r) = AltId::AddrOld.columns().first().and_then(|t| root(t)) else {
        return out;
    };
    for vb in ifs {
        let Some(addr) = suffix(&vb.oid, &r) else {
            continue;
        };
        if let (Some(ip), Some(ifi)) = (ipv4_of(addr), int(&vb.value).and_then(u32_of)) {
            out.rows.push(Row::Own { ip, ifi });
        } else {
            out.skipped = out.skipped.saturating_add(1);
        }
    }
    out
}

/// `dot1qTpFdbTable`: index FDB ID and the MAC (six arcs).
fn parse_fdb_q(ports: &[VarBind], status: &[VarBind]) -> Parsed {
    let mut out = Parsed::default();
    let cols = AltId::FdbQ.columns();
    let (Some(r_port), Some(r_status)) = (
        cols.first().and_then(|t| root(t)),
        cols.get(1).and_then(|t| root(t)),
    ) else {
        return out;
    };
    let mut st: HashMap<(u32, Mac), u8> = HashMap::new();
    for vb in status {
        if let Some([fdb, m @ ..]) = suffix(&vb.oid, &r_status)
            && let (Some(mac), Some(s)) = (
                mac_from_arcs(m),
                int(&vb.value).and_then(|v| u8::try_from(v).ok()),
            )
        {
            st.insert((*fdb, mac), s);
        }
    }
    for vb in ports {
        let Some([fdb, m @ ..]) = suffix(&vb.oid, &r_port) else {
            continue;
        };
        let (Some(mac), Some(port)) = (mac_from_arcs(m), int(&vb.value).and_then(u32_of)) else {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        };
        out.rows.push(Row::Fdb {
            mac,
            port,
            fdb: Some(*fdb),
            status: st.get(&(*fdb, mac)).copied(),
        });
    }
    out
}

/// `dot1dTpFdbTable`: index is the MAC (six arcs).
fn parse_fdb_d(ports: &[VarBind], status: &[VarBind]) -> Parsed {
    let mut out = Parsed::default();
    let cols = AltId::FdbD.columns();
    let (Some(r_port), Some(r_status)) = (
        cols.first().and_then(|t| root(t)),
        cols.get(1).and_then(|t| root(t)),
    ) else {
        return out;
    };
    let mut st: HashMap<Mac, u8> = HashMap::new();
    for vb in status {
        if let Some(m) = suffix(&vb.oid, &r_status)
            && let (Some(mac), Some(s)) = (
                mac_from_arcs(m),
                int(&vb.value).and_then(|v| u8::try_from(v).ok()),
            )
        {
            st.insert(mac, s);
        }
    }
    for vb in ports {
        let Some(m) = suffix(&vb.oid, &r_port) else {
            continue;
        };
        let (Some(mac), Some(port)) = (mac_from_arcs(m), int(&vb.value).and_then(u32_of)) else {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        };
        out.rows.push(Row::Fdb {
            mac,
            port,
            fdb: None,
            status: st.get(&mac).copied(),
        });
    }
    out
}

/// `dot1dBasePortIfIndex`: bridge port to interface.
fn parse_base_port(ifs: &[VarBind]) -> Parsed {
    let mut out = Parsed::default();
    let Some(r) = AltId::BasePort.columns().first().and_then(|t| root(t)) else {
        return out;
    };
    for vb in ifs {
        if let Some([port]) = suffix(&vb.oid, &r)
            && let Some(ifi) = int(&vb.value).and_then(u32_of)
        {
            out.rows.push(Row::PortIf { port: *port, ifi });
        } else {
            out.skipped = out.skipped.saturating_add(1);
        }
    }
    out
}

/// `dot1qVlanCurrentTable`: index time mark and VLAN ID; `dot1qVlanFdbId` is the value.
fn parse_vlan_fdb(fdbs: &[VarBind]) -> Parsed {
    let mut out = Parsed::default();
    let Some(r) = AltId::VlanCurrent.columns().first().and_then(|t| root(t)) else {
        return out;
    };
    let mut seen: BTreeSet<(u32, u32)> = BTreeSet::new();
    for vb in fdbs {
        if let Some([_, vlan]) = suffix(&vb.oid, &r)
            && let Some(fdb) = int(&vb.value).and_then(u32_of)
        {
            if seen.insert((fdb, *vlan)) {
                out.rows.push(Row::VlanFdb { fdb, vlan: *vlan });
            }
        } else {
            out.skipped = out.skipped.saturating_add(1);
        }
    }
    out
}

/// The builder of the LLDP entry an index names, unless the cap of entries is reached.
fn slot(by: &mut BTreeMap<LldpKey, LldpBuilder>, arcs: &[u32]) -> Option<LldpKey> {
    let [t, p, i] = arcs else {
        return None;
    };
    let k = (*t, *p, *i);
    if by.len() >= 512 && !by.contains_key(&k) {
        return None;
    }
    by.entry(k).or_default();
    Some(k)
}

/// Parses an IANA addressFamilyNumbers byte slice (`[1, a, b, c, d]` for IPv4, `[2, 16 bytes]` for IPv6).
fn ip_from_lldp_bytes(raw: &[u8]) -> Option<IpAddr> {
    match raw {
        [1, a, b, c, d] => Some(IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d))),
        [2, rest @ ..] => <[u8; 16]>::try_from(rest)
            .ok()
            .map(|b| IpAddr::V6(std::net::Ipv6Addr::from(b)).to_canonical()),
        _ => None,
    }
}

/// Parses an IPv4 or IPv6 address from `lldpRemManAddrIfSubtype` OID arcs:
/// `[timeMark, localPort, remIndex, addrSubtype, addrLen, addrBytes...]`.
fn ip_from_man_addr_arcs(arcs: &[u32]) -> Option<(LldpKey, IpAddr)> {
    let [time, port, idx, sub, len, rest @ ..] = arcs else {
        return None;
    };
    if *len as usize != rest.len() {
        return None;
    }
    let ip = match (*sub, rest) {
        (1, [o0, o1, o2, o3]) => IpAddr::V4(Ipv4Addr::new(
            u8::try_from(*o0).ok()?,
            u8::try_from(*o1).ok()?,
            u8::try_from(*o2).ok()?,
            u8::try_from(*o3).ok()?,
        )),
        (2, bytes) if bytes.len() == 16 => {
            let mut b = [0u8; 16];
            for (slot, arc) in b.iter_mut().zip(bytes) {
                *slot = u8::try_from(*arc).ok()?;
            }
            IpAddr::V6(std::net::Ipv6Addr::from(b)).to_canonical()
        }
        _ => return None,
    };
    Some(((*time, *port, *idx), ip))
}

/// `lldpRemTable`: index time mark, local port number and remote index. The chassis is a MAC only
/// when its subtype is macAddress(4); networkAddress(5) parses to an IP address; any other subtype
/// (or a malformed MAC/address) is kept as `chassis_name` (hashed at privacy level 1).
#[allow(clippy::too_many_lines)]
fn parse_lldp_rem(walks: &[Vec<VarBind>]) -> Parsed {
    let mut out = Parsed::default();
    let cols = AltId::LldpRem.columns();
    let empty: Vec<VarBind> = Vec::new();
    let walk = |i: usize| walks.get(i).unwrap_or(&empty);
    let root_of = |i: usize| cols.get(i).and_then(|t| root(t));
    let (Some(r_chassis), Some(r_csub), Some(r_pid), Some(r_pdesc), Some(r_name)) =
        (root_of(0), root_of(1), root_of(2), root_of(3), root_of(4))
    else {
        return out;
    };
    let (r_port_sub, r_man_addr) = (root_of(5), root_of(6));
    let mut by: BTreeMap<LldpKey, LldpBuilder> = BTreeMap::new();
    for vb in walk(0) {
        if let Some(a) = suffix(&vb.oid, &r_chassis)
            && let Some(k) = slot(&mut by, a)
            && let Some(b) = by.get_mut(&k)
        {
            b.chassis = octets(&vb.value).map(<[u8]>::to_vec);
        }
    }
    for vb in walk(1) {
        if let Some(a) = suffix(&vb.oid, &r_csub)
            && let Some(k) = slot(&mut by, a)
            && let Some(b) = by.get_mut(&k)
        {
            b.csub = int(&vb.value);
        }
    }
    for vb in walk(2) {
        if let Some(a) = suffix(&vb.oid, &r_pid)
            && let Some(k) = slot(&mut by, a)
            && let Some(b) = by.get_mut(&k)
        {
            b.port_id = octets(&vb.value).map(<[u8]>::to_vec);
        }
    }
    for vb in walk(3) {
        if let Some(a) = suffix(&vb.oid, &r_pdesc)
            && let Some(k) = slot(&mut by, a)
            && let Some(b) = by.get_mut(&k)
        {
            b.port_desc = text_of(&vb.value);
        }
    }
    for vb in walk(4) {
        if let Some(a) = suffix(&vb.oid, &r_name)
            && let Some(k) = slot(&mut by, a)
            && let Some(b) = by.get_mut(&k)
        {
            b.sys_name = text_of(&vb.value);
        }
    }
    if let Some(r_port_sub) = &r_port_sub {
        for vb in walk(5) {
            if let Some(a) = suffix(&vb.oid, r_port_sub)
                && let Some(k) = slot(&mut by, a)
                && let Some(b) = by.get_mut(&k)
            {
                b.psub = int(&vb.value).and_then(|v| u8::try_from(v).ok());
            }
        }
    }
    if let Some(r_man_addr) = &r_man_addr {
        for vb in walk(6) {
            if let Some(a) = suffix(&vb.oid, r_man_addr)
                && let Some((k, ip)) = ip_from_man_addr_arcs(a)
                && let Some(b) = by.get_mut(&k)
            {
                // Prefer IPv4 when an agent advertises multiple management addresses.
                let replace = match b.man_addr {
                    None => true,
                    Some(IpAddr::V6(_)) if ip.is_ipv4() => true,
                    _ => false,
                };
                if replace {
                    b.man_addr = Some(ip);
                }
            }
        }
    }
    for ((_, port, _), b) in by {
        // The chassis is a MAC only when its subtype says so (macAddress = 4).
        let mut chassis = None;
        let mut chassis_addr = None;
        let mut chassis_name = String::new();
        if let Some(raw) = b.chassis {
            match b.csub {
                Some(4) => {
                    if let Some(m) = <[u8; 6]>::try_from(raw.as_slice())
                        .ok()
                        .map(Mac)
                        .filter(|m| m.is_unicast())
                    {
                        chassis = Some(m);
                    } else if !raw.is_empty() {
                        chassis_name = id_text(&Value::OctetString(raw));
                    }
                }
                Some(5) => {
                    if let Some(ip) = ip_from_lldp_bytes(&raw) {
                        chassis_addr = Some(ip);
                    } else if !raw.is_empty() {
                        chassis_name = id_text(&Value::OctetString(raw));
                    }
                }
                _ => {
                    if !raw.is_empty() {
                        chassis_name = id_text(&Value::OctetString(raw));
                    }
                }
            }
        }
        let port_id = match b.port_id {
            Some(raw) if !raw.is_empty() => match b.psub {
                Some(3) => <[u8; 6]>::try_from(raw.as_slice())
                    .ok()
                    .map_or_else(|| id_text(&Value::OctetString(raw)), fmt_mac),
                Some(4) => ip_from_lldp_bytes(&raw)
                    .map_or_else(|| id_text(&Value::OctetString(raw)), |ip| ip.to_string()),
                _ => id_text(&Value::OctetString(raw)),
            },
            _ => String::new(),
        };
        out.rows.push(Row::Lldp {
            port,
            chassis,
            chassis_addr,
            chassis_name,
            port_id,
            port_id_subtype: b.psub,
            port_desc: b.port_desc,
            sys_name: b.sys_name,
            man_addr: b.man_addr,
        });
    }
    out
}

/// `lldpLocPortTable`: index is the local port number.
fn parse_lldp_loc(ids: &[VarBind], descs: &[VarBind]) -> Parsed {
    let mut out = Parsed::default();
    let cols = AltId::LldpLoc.columns();
    let (Some(r_id), Some(r_desc)) = (
        cols.first().and_then(|t| root(t)),
        cols.get(1).and_then(|t| root(t)),
    ) else {
        return out;
    };
    let mut by: BTreeMap<u32, (String, String)> = BTreeMap::new();
    for vb in ids {
        if let Some([p]) = suffix(&vb.oid, &r_id)
            && by.len() < MAX_IFACES
        {
            by.entry(*p).or_default().0 = id_text(&vb.value);
        }
    }
    for vb in descs {
        if let Some([p]) = suffix(&vb.oid, &r_desc)
            && (by.len() < MAX_IFACES || by.contains_key(p))
        {
            by.entry(*p).or_default().1 = text_of(&vb.value);
        }
    }
    for (port, (id, desc)) in by {
        out.rows.push(Row::LldpLoc { port, id, desc });
    }
    out
}

#[derive(Default)]
struct EntityBuilder {
    class: Option<u8>,
    contained_in: u32,
    serial: String,
    model: String,
}

fn entity_slot(by: &mut BTreeMap<u32, EntityBuilder>, idx: u32) -> Option<&mut EntityBuilder> {
    if idx == 0 || (by.len() >= MAX_ENTITIES && !by.contains_key(&idx)) {
        return None;
    }
    Some(by.entry(idx).or_default())
}

/// REQ: DSC-918, DSC-920 (T31.9d) — `entPhysicalTable`: keeps every valid row with a physical
/// class (including rows with an empty serial, such as `container(5)` or `stack(11)`) so parent
/// walks still find a `stack(11)` ancestor.
fn parse_entity(
    classes: &[VarBind],
    contained: &[VarBind],
    serials: &[VarBind],
    models: &[VarBind],
) -> Parsed {
    let mut out = Parsed::default();
    let cols = AltId::EntityPhysical.columns();
    let (Some(r_class), Some(r_parent), Some(r_serial)) = (
        cols.first().and_then(|t| root(t)),
        cols.get(1).and_then(|t| root(t)),
        cols.get(2).and_then(|t| root(t)),
    ) else {
        return out;
    };
    let r_model = cols.get(3).and_then(|t| root(t));
    let mut by: BTreeMap<u32, EntityBuilder> = BTreeMap::new();
    for vb in classes {
        let Some([idx]) = suffix(&vb.oid, &r_class) else {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        };
        let Some(class) = int(&vb.value).and_then(|v| u8::try_from(v).ok()) else {
            out.skipped = out.skipped.saturating_add(1);
            continue;
        };
        if let Some(b) = entity_slot(&mut by, *idx) {
            b.class = Some(class);
        } else {
            out.skipped = out.skipped.saturating_add(1);
        }
    }
    for vb in contained {
        if let Some([idx]) = suffix(&vb.oid, &r_parent)
            && let Some(parent) = int(&vb.value).and_then(u32_of)
            && let Some(b) = by.get_mut(idx)
        {
            b.contained_in = parent;
        }
    }
    for vb in serials {
        if let Some([idx]) = suffix(&vb.oid, &r_serial)
            && let Some(b) = by.get_mut(idx)
        {
            b.serial = serial_text_of(&vb.value);
        }
    }
    if let Some(r_model) = &r_model {
        for vb in models {
            if let Some([idx]) = suffix(&vb.oid, r_model)
                && let Some(b) = by.get_mut(idx)
            {
                b.model = text_of(&vb.value);
            }
        }
    }
    for (index, b) in by {
        if let Some(class) = b.class {
            out.rows.push(Row::Entity {
                index,
                class,
                contained_in: b.contained_in,
                serial: b.serial,
                model: b.model,
            });
        }
    }
    out
}

/// REQ: DSC-918, DSC-920 (T31.9d) — `lldpLocChassisId`: emits a row only when subtype is
/// `macAddress(4)` and the scalar `.0` value is a 6-byte unicast MAC.
fn parse_lldp_loc_chassis(subtypes: &[VarBind], ids: &[VarBind]) -> Parsed {
    let mut out = Parsed::default();
    let cols = AltId::LldpLocChassis.columns();
    let (Some(r_sub), Some(r_id)) = (
        cols.first().and_then(|t| root(t)),
        cols.get(1).and_then(|t| root(t)),
    ) else {
        return out;
    };
    let sub = subtypes
        .iter()
        .find(|vb| suffix(&vb.oid, &r_sub) == Some(&[0]))
        .and_then(|vb| int(&vb.value));
    let mac = ids
        .iter()
        .find(|vb| suffix(&vb.oid, &r_id) == Some(&[0]))
        .and_then(|vb| mac_of(&vb.value));
    if sub == Some(4) {
        if let Some(m) = mac.filter(|m| m.is_unicast()) {
            out.rows.push(Row::LldpLocChassis { mac: m });
        } else {
            out.skipped = out.skipped.saturating_add(1);
        }
    }
    out
}

/// REQ: DSC-004 — who counts as infrastructure when the uplink rule asks whether an LLDP neighbour
/// is a listed agent or a UniFi device (ADR-908).
#[derive(Debug, Default, Clone)]
pub(crate) struct InfraSet {
    /// The MACs of listed agents' own interfaces (learned from earlier polls and this one).
    pub(crate) macs: HashSet<Mac>,
    /// The listed agents' names and their sysNames, lower case.
    pub(crate) names: HashSet<String>,
    /// The MACs of UniFi devices (T25.10 fills this; empty until then).
    pub(crate) unifi_macs: HashSet<Mac>,
}

/// What one poll's rows meant, for the status and the metrics.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Interpreted {
    /// ARP entries merged.
    pub(crate) arp_merged: u32,
    /// ARP entries outside every `[[discovery.subnet]]`, or addresses that name no host.
    pub(crate) arp_outside_subnets: u32,
    /// The agent's own addresses merged.
    pub(crate) own_merged: u32,
    /// Forwarding entries that gave a location.
    pub(crate) fdb_located: u32,
    /// Forwarding entries left out because they were learned on an uplink or trunk port.
    pub(crate) fdb_uplink: u32,
    /// Forwarding entries left out for another reason (not learned, the agent's own MAC).
    pub(crate) fdb_skipped: u32,
    /// Ports that count as uplinks.
    pub(crate) uplink_ports: u32,
    /// LLDP neighbours merged.
    pub(crate) lldp_merged: u32,
    /// LLDP neighbours with no MAC chassis (left out).
    pub(crate) lldp_no_mac: u32,
}

/// REQ: DSC-918, DSC-004 (T38.11) — health samples extracted from one SNMP poll, always collected
/// regardless of `collect_topology`.
#[derive(Debug, Clone, Default)]
pub(crate) struct SnmpHealthBatch {
    pub(crate) devices: Vec<super::health_store::HealthDeviceSample>,
    pub(crate) ports: Vec<super::health_store::HealthPortSample>,
}

/// An interpretation: observations to merge, the agent's own interface MACs, and the counts.
#[derive(Debug, Default)]
pub(crate) struct Outcome {
    pub(crate) observations: Vec<Observation>,
    /// The MACs of the agent's own interfaces (for other agents' uplink rule).
    pub(crate) own_macs: Vec<Mac>,
    pub(crate) counts: Interpreted,
    /// REQ: DSC-918 (ADR-1131 point 2, T38.10) — bounded topology facts when `collect_topology` is on.
    pub(crate) topology: Option<TopologyFacts>,
    /// REQ: DSC-918, DSC-004 (T38.11) — device presence and port state health samples (always on).
    pub(crate) health: SnmpHealthBatch,
    /// Lower-cased and trimmed `sysName.0`, when present (also feeds `InfraSet::names`).
    pub(crate) sys_name: Option<String>,
}

fn address_names_a_host(ip: Ipv4Addr) -> bool {
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast())
}

/// What the interpretation needs besides the rows.
pub(crate) struct Context<'a> {
    pub(crate) agent: &'a str,
    pub(crate) subnets: &'a [Ipv4Subnet],
    pub(crate) infra: &'a InfraSet,
    pub(crate) now: u64,
    /// REQ: DSC-918 (ADR-1131 point 2, T38.10) — true only while discovery and `[cmdb_feed] enabled` are on.
    pub(crate) collect_topology: bool,
    /// Current Wi-Fi client MACs in the node's inventory (for `wifi_mac_count` on ports over 8).
    pub(crate) wifi_macs: &'a HashSet<Mac>,
}

#[derive(Default)]
struct EntityInfo {
    serials: Vec<Serial>,
    stack_id: Option<String>,
    identity_serial: Option<String>,
    model: Option<String>,
    lldp_loc_chassis: Option<Mac>,
}

/// REQ: DSC-918, DSC-920 (T31.9d, design section 5.3) — ranks ENTITY-MIB rows and derives
/// `stack_id`:
/// - `stack(11)` serial (normalised) is `stack_id`; when absent, `lldpLocChassisId` MAC (checked
///   through `wrendns_observation::Mac::check`) is used only when a `stack(11)` entity exists.
/// - Standalone `chassis(3)` with no `stack(11)` entity, no `stack(11)` ancestor, and at most one
///   distinct valid top-level chassis serial is `Identity/Chassis`.
/// - Otherwise `chassis(3)` is `Asset/Member`, `stack(11)` is `Asset/Stack`, `module(9)` is
///   `Asset/Module`, and any other class is `Asset/Unknown`.
#[allow(clippy::too_many_lines)]
fn interpret_entities(rows: &[Row]) -> EntityInfo {
    let mut info = EntityInfo::default();
    let mut entities: BTreeMap<u32, (u8, u32, &str, &str)> = BTreeMap::new();
    for r in rows {
        match r {
            Row::Entity {
                index,
                class,
                contained_in,
                serial,
                model,
            } => {
                entities.insert(
                    *index,
                    (*class, *contained_in, serial.as_str(), model.as_str()),
                );
            }
            Row::LldpLocChassis { mac } if info.lldp_loc_chassis.is_none() => {
                info.lldp_loc_chassis = Some(*mac);
            }
            _ => {}
        }
    }
    if entities.is_empty() {
        return info;
    }
    let has_stack_entity = entities
        .values()
        .any(|(c, _, _, _)| *c == ENTITY_CLASS_STACK);
    let has_stack_ancestor = |start: u32| -> bool {
        let mut cur = entities.get(&start).map_or(0, |(_, p, _, _)| *p);
        let mut visited: Vec<u32> = Vec::with_capacity(ENTITY_PARENT_MAX_HOPS);
        visited.push(start);
        for _ in 0..ENTITY_PARENT_MAX_HOPS {
            if cur == 0 || visited.contains(&cur) {
                return false;
            }
            visited.push(cur);
            let Some(&(class, parent, _, _)) = entities.get(&cur) else {
                return false;
            };
            if class == ENTITY_CLASS_STACK {
                return true;
            }
            cur = parent;
        }
        false
    };

    if has_stack_entity {
        info.stack_id = entities
            .values()
            .filter(|(c, _, s, _)| *c == ENTITY_CLASS_STACK && !s.is_empty())
            .find_map(|(_, _, s, _)| normalise_serial(s).ok())
            .or_else(|| {
                info.lldp_loc_chassis
                    .and_then(|m| wrendns_observation::Mac(m.0).check().ok())
                    .map(|m| m.to_string())
            });
    }

    info.model = entities
        .values()
        .find(|(c, _, _, m)| *c == ENTITY_CLASS_STACK && !m.is_empty())
        .or_else(|| {
            entities
                .values()
                .find(|(c, _, _, m)| *c == ENTITY_CLASS_CHASSIS && !m.is_empty())
        })
        .map(|(_, _, _, m)| (*m).to_owned());

    let top_chassis_serials: BTreeSet<String> = entities
        .iter()
        .filter(|(idx, (c, _, s, _))| {
            *c == ENTITY_CLASS_CHASSIS && !s.is_empty() && !has_stack_ancestor(**idx)
        })
        .filter_map(|(_, (_, _, s, _))| normalise_serial(s).ok())
        .collect();
    let standalone_chassis = !has_stack_entity && top_chassis_serials.len() <= 1;

    let mut ranked: Vec<(u8, u32, Serial, bool)> = Vec::new();
    for (&idx, &(class, _, raw, _)) in &entities {
        if raw.is_empty() {
            continue;
        }
        let (rank, role, priority) = match class {
            ENTITY_CLASS_CHASSIS if standalone_chassis && !has_stack_ancestor(idx) => {
                (SerialRank::Identity, SerialRole::Chassis, 0u8)
            }
            ENTITY_CLASS_CHASSIS => (SerialRank::Asset, SerialRole::Member, 2u8),
            ENTITY_CLASS_STACK => (SerialRank::Asset, SerialRole::Stack, 1u8),
            ENTITY_CLASS_MODULE => (SerialRank::Asset, SerialRole::Module, 3u8),
            _ => (SerialRank::Asset, SerialRole::Unknown, 4u8),
        };
        let (value, valid) = match normalise_serial(raw) {
            Ok(norm) => (norm, true),
            Err(_) => (raw.to_owned(), false),
        };
        ranked.push((priority, idx, Serial { value, rank, role }, valid));
    }
    ranked.sort_by_key(|(priority, idx, _, _)| (*priority, *idx));
    let mut seen_values: HashSet<String> = HashSet::new();
    for (_, _, serial, valid) in ranked {
        if !seen_values.insert(serial.value.clone()) {
            continue;
        }
        if valid && serial.rank == SerialRank::Identity && info.identity_serial.is_none() {
            info.identity_serial = Some(serial.value.clone());
        }
        info.serials.push(serial);
    }
    info
}

struct IfaceMeta<'a> {
    name: &'a str,
    descr: &'a str,
    oper: Option<u8>,
    mac: Option<Mac>,
    alias: &'a str,
    speed_mbps: Option<u64>,
}

/// REQ: DSC-004, DSC-918 (ADR-908, ADR-910, ADR-1131 points 2-3) — turns a poll's rows into
/// observations and, when `cx.collect_topology` is true, bounded topology facts:
/// - ARP entries become class 3 bindings (`Source::SnmpArp`), inside the listed subnets only;
/// - the agent's own addresses become bindings with its interface's MAC and its name;
/// - forwarding entries give a VLAN and a port (`if<index>` or `port<n>` only, never `ifName`),
///   except on an uplink or trunk port (more than 8 learned MACs, or an LLDP neighbour that is
///   itself a listed agent or a UniFi device);
/// - LLDP neighbours with a MAC chassis give that device its name and the port it hangs off;
///   non-MAC neighbours are still counted in `lldp_no_mac` and kept in topology facts.
#[allow(clippy::too_many_lines)] // one pass per kind of row over the same few maps
pub(crate) fn interpret(rows: &[Row], cx: &Context<'_>) -> Outcome {
    type FdbPortEntry = (u32, Option<u32>, BTreeMap<Mac, BTreeSet<u16>>);
    let mut out = Outcome::default();
    let entities = interpret_entities(rows);
    let mut ifaces: BTreeMap<u32, IfaceMeta<'_>> = BTreeMap::new();
    let mut port_if: HashMap<u32, u32> = HashMap::new();
    let mut vlan_of_fdb: HashMap<u32, u32> = HashMap::new();
    let mut lldp_loc: HashMap<u32, (&str, &str)> = HashMap::new();
    let mut sys_name: Option<String> = None;
    let mut has_bridge_rows = false;
    for r in rows {
        match r {
            Row::Iface {
                index,
                name,
                descr,
                oper,
                mac,
                alias,
                speed_mbps,
            } => {
                ifaces.insert(
                    *index,
                    IfaceMeta {
                        name: name.as_str(),
                        descr: descr.as_str(),
                        oper: *oper,
                        mac: *mac,
                        alias: alias.as_str(),
                        speed_mbps: *speed_mbps,
                    },
                );
            }
            Row::SysName { name } if sys_name.is_none() => {
                sys_name = norm_topo_name(name);
            }
            Row::PortIf { port, ifi } => {
                has_bridge_rows = true;
                port_if.insert(*port, *ifi);
            }
            Row::Fdb { .. } => {
                has_bridge_rows = true;
            }
            Row::VlanFdb { fdb, vlan } => {
                // The FDB ID is not the VLAN ID (ADR-908); the first VLAN that uses an ID names it.
                vlan_of_fdb.entry(*fdb).or_insert(*vlan);
            }
            Row::LldpLoc { port, id, desc } => {
                lldp_loc.insert(*port, (id.as_str(), desc.as_str()));
            }
            _ => {}
        }
    }
    out.sys_name.clone_from(&sys_name);
    let in_subnets = |ip: Ipv4Addr| cx.subnets.iter().any(|s| s.contains(ip));
    let own_macs: HashSet<Mac> = ifaces.values().filter_map(|i| i.mac).collect();
    out.own_macs = own_macs.iter().copied().collect();
    out.own_macs.sort();

    // REQ: DSC-918 (ADR-1131 point 3, amending ADR-1001 point 5) — port identity is strictly
    // numeric (`if<index>` or `port<n>`), never `ifName` or `ifDescr`.
    let bridge_port_id = |port: u32| -> String {
        match port_if.get(&port) {
            Some(ifi) => format!("if{ifi}"),
            None => format!("port{port}"),
        }
    };
    let located = |label: &str| sanitize(&format!("{} {label}", cx.agent), TEXT_MAX);

    let has_entity_facts =
        !entities.serials.is_empty() || entities.stack_id.is_some() || entities.model.is_some();

    let mut own_ips: Vec<IpAddr> = Vec::new();
    let mut primary_mac: Option<Mac> = None;

    // ARP and the agent's own addresses.
    for r in rows {
        match r {
            Row::Arp { ip, mac, ifi } => {
                if !address_names_a_host(*ip) || !in_subnets(*ip) || !mac.is_unicast() {
                    out.counts.arp_outside_subnets =
                        out.counts.arp_outside_subnets.saturating_add(1);
                    continue;
                }
                let mut o = Observation::new(Source::SnmpArp, cx.now);
                o.mac = Some(mac.0);
                o.ip = Some(IpAddr::V4(*ip));
                if cx.collect_topology {
                    let h = o.hint_mut();
                    h.arp_owner = Some("device".to_owned());
                    h.arp_if_index = Some(*ifi);
                }
                out.observations.push(o);
                out.counts.arp_merged = out.counts.arp_merged.saturating_add(1);
            }
            Row::Own { ip, ifi } => {
                let Some(meta) = ifaces.get(ifi) else {
                    continue;
                };
                let Some(mac) = meta.mac else {
                    continue;
                };
                if !address_names_a_host(*ip) || !in_subnets(*ip) {
                    continue;
                }
                if primary_mac.is_none() {
                    primary_mac = Some(mac);
                }
                own_ips.push(IpAddr::V4(*ip));
                let mut o = Observation::new(Source::SnmpArp, cx.now);
                o.mac = Some(mac.0);
                o.ip = Some(IpAddr::V4(*ip));
                o.name = Some((NameKind::Snmp, cx.agent.to_owned()));
                // REQ: DSC-903 (R4) — the agent is one device whatever its interfaces' MACs.
                let h = o.hint_mut();
                h.device_key = Some("device".to_owned());
                if has_entity_facts {
                    h.serial.clone_from(&entities.identity_serial);
                    h.serials.clone_from(&entities.serials);
                    h.stack_id.clone_from(&entities.stack_id);
                    h.model.clone_from(&entities.model);
                }
                out.observations.push(o);
                out.counts.own_merged = out.counts.own_merged.saturating_add(1);
            }
            _ => {}
        }
    }
    if out.counts.own_merged == 0
        && has_entity_facts
        && let Some(mac) = entities
            .lldp_loc_chassis
            .or_else(|| out.own_macs.first().copied())
    {
        if primary_mac.is_none() {
            primary_mac = Some(mac);
        }
        let mut o = Observation::new(Source::Snmp, cx.now);
        o.mac = Some(mac.0);
        o.name = Some((NameKind::Snmp, cx.agent.to_owned()));
        let h = o.hint_mut();
        h.device_key = Some("device".to_owned());
        h.serial.clone_from(&entities.identity_serial);
        h.serials.clone_from(&entities.serials);
        h.stack_id.clone_from(&entities.stack_id);
        h.model.clone_from(&entities.model);
        out.observations.push(o);
    }

    // LLDP neighbours: which port each is on, by interface.
    let lldp_if = |port: u32| -> Option<u32> {
        if let Some((id, desc)) = lldp_loc.get(&port) {
            let hit = ifaces.iter().find(|(_, meta)| {
                [*id, *desc]
                    .iter()
                    .any(|t| !t.is_empty() && (*t == meta.name || *t == meta.descr))
            });
            if let Some((i, _)) = hit {
                return Some(*i);
            }
        }
        ifaces.contains_key(&port).then_some(port)
    };
    let lldp_label = |port: u32| -> String {
        if let Some((id, desc)) = lldp_loc.get(&port) {
            if !desc.is_empty() {
                return (*desc).to_owned();
            }
            if !id.is_empty() {
                return (*id).to_owned();
            }
        }
        match lldp_if(port) {
            Some(i) => format!("if{i}"),
            None => format!("port{port}"),
        }
    };
    let is_infra = |chassis: Option<Mac>, sys: &str, cname: &str| -> bool {
        chassis.is_some_and(|m| {
            cx.infra.macs.contains(&m) || cx.infra.unifi_macs.contains(&m) || own_macs.contains(&m)
        }) || norm_topo_name(sys).is_some_and(|n| cx.infra.names.contains(&n))
            || norm_topo_name(cname).is_some_and(|n| cx.infra.names.contains(&n))
    };
    let mut infra_ifs: HashSet<u32> = HashSet::new();
    let mut infra_lldp_ports: HashSet<u32> = HashSet::new();
    let mut per_port: HashMap<u32, usize> = HashMap::new();
    let mut topo_neighbours: BTreeMap<String, (u32, Option<u32>, Vec<NeighbourFact>)> =
        BTreeMap::new();
    for r in rows {
        if let Row::Lldp {
            port,
            chassis,
            chassis_addr,
            chassis_name,
            port_id: rem_port_id,
            port_id_subtype,
            port_desc,
            sys_name: rem_sys_name,
            man_addr,
        } = r
        {
            if is_infra(*chassis, rem_sys_name, chassis_name) {
                infra_lldp_ports.insert(*port);
                if let Some(i) = lldp_if(*port) {
                    infra_ifs.insert(i);
                }
            }
            let n = per_port.entry(*port).or_insert(0);
            *n = n.saturating_add(1);
            if *n > MAX_LLDP_PER_PORT {
                continue;
            }
            if cx.collect_topology {
                let (pid, pidx, ifi) = match lldp_if(*port) {
                    Some(i) => (format!("if{i}"), i, Some(i)),
                    None => (format!("port{port}"), *port, None),
                };
                let nf = NeighbourFact {
                    mac: chassis.map(|m| m.0),
                    address: (*man_addr).or(*chassis_addr),
                    chassis_name: norm_topo_name(chassis_name),
                    sys_name: norm_topo_name(rem_sys_name),
                    remote_port: norm_remote_port(rem_port_id),
                    remote_port_subtype: *port_id_subtype,
                    alias: (!port_desc.is_empty()).then(|| sanitize(port_desc, TEXT_MAX)),
                };
                topo_neighbours
                    .entry(pid)
                    .or_insert_with(|| (pidx, ifi, Vec::new()))
                    .2
                    .push(nf);
            }
            let Some(mac) = chassis else {
                out.counts.lldp_no_mac = out.counts.lldp_no_mac.saturating_add(1);
                continue;
            };
            if own_macs.contains(mac) {
                continue;
            }
            let mut o = Observation::new(Source::Snmp, cx.now);
            o.mac = Some(mac.0);
            if !rem_sys_name.is_empty() {
                o.name = Some((NameKind::Snmp, rem_sys_name.clone()));
            }
            o.lldp.push(sanitize(
                &format!("{} {}", cx.agent, lldp_label(*port)),
                TEXT_MAX,
            ));
            out.observations.push(o);
            out.counts.lldp_merged = out.counts.lldp_merged.saturating_add(1);
        }
    }

    // Forwarding entries: learned only, never the agent's own MAC, and never on an uplink.
    let mut learned_on: HashMap<u32, HashSet<Mac>> = HashMap::new();
    let mut fdb_by_port: BTreeMap<String, FdbPortEntry> = BTreeMap::new();
    for r in rows {
        if let Row::Fdb {
            mac,
            port,
            fdb,
            status,
        } = r
            && status.is_none_or(|s| s == 3)
        {
            learned_on.entry(*port).or_default().insert(*mac);
            if cx.collect_topology && !own_macs.contains(mac) && mac.is_unicast() {
                let (pid, pidx, ifi) = match port_if.get(port) {
                    Some(i) => (format!("if{i}"), *i, Some(*i)),
                    None => (format!("port{port}"), *port, None),
                };
                let vlans = fdb_by_port
                    .entry(pid)
                    .or_insert_with(|| (pidx, ifi, BTreeMap::new()))
                    .2
                    .entry(*mac)
                    .or_default();
                if let Some(v) = fdb
                    .and_then(|f| vlan_of_fdb.get(&f).copied())
                    .and_then(|v| u16::try_from(v).ok())
                {
                    vlans.insert(v);
                }
            }
        }
    }
    let mut uplink: HashSet<u32> = HashSet::new();
    let mut uplink_reasons: HashMap<u32, &'static str> = HashMap::new();
    for (port, macs) in &learned_on {
        let by_lldp = port_if.get(port).is_some_and(|i| infra_ifs.contains(i))
            || (!port_if.contains_key(port)
                && (infra_ifs.contains(port) || infra_lldp_ports.contains(port)));
        if by_lldp {
            uplink.insert(*port);
            uplink_reasons.insert(*port, "lldp_infra");
        } else if macs.len() > UPLINK_MAC_LIMIT {
            uplink.insert(*port);
            uplink_reasons.insert(*port, "mac_count");
        }
    }
    // A port whose neighbour is infrastructure is an uplink even with no learned MAC.
    out.counts.uplink_ports = u32::try_from(uplink.len()).unwrap_or(u32::MAX);
    for r in rows {
        let Row::Fdb {
            mac,
            port,
            fdb,
            status,
        } = r
        else {
            continue;
        };
        if status.is_some_and(|s| s != 3) || own_macs.contains(mac) || !mac.is_unicast() {
            out.counts.fdb_skipped = out.counts.fdb_skipped.saturating_add(1);
            continue;
        }
        if uplink.contains(port) {
            out.counts.fdb_uplink = out.counts.fdb_uplink.saturating_add(1);
            continue;
        }
        // REQ: DSC-918 (A1 AC 7) — never emit a client port_ref (`parent`) for an infra MAC.
        let is_known_infra = cx.infra.macs.contains(mac) || cx.infra.unifi_macs.contains(mac);
        let pid = bridge_port_id(*port);
        let mut o = Observation::new(Source::Snmp, cx.now);
        o.mac = Some(mac.0);
        o.port = Some(located(&pid));
        if !is_known_infra {
            o.hint_mut().port_ref = Some(("device".to_owned(), pid));
        }
        o.vlan = fdb
            .and_then(|f| vlan_of_fdb.get(&f).copied())
            .and_then(|v| u16::try_from(v).ok());
        out.observations.push(o);
        out.counts.fdb_located = out.counts.fdb_located.saturating_add(1);
    }

    // REQ: DSC-918, DSC-004 (T38.11, T45.1) — health samples are always collected while discovery is
    // on, regardless of `[cmdb_feed] enabled` (`cx.collect_topology`).
    out.health = collect_snmp_health(rows, &ifaces);

    if cx.collect_topology {
        let mut dev_macs: Vec<[u8; 6]> = out.own_macs.iter().map(|m| m.0).collect();
        if let Some(m) = entities.lldp_loc_chassis {
            dev_macs.push(m.0);
        }
        dev_macs.sort_unstable();
        dev_macs.dedup();
        own_ips.sort_unstable();
        own_ips.dedup();
        let role = if has_bridge_rows {
            Some("switch".to_owned())
        } else if out.counts.arp_merged > 0 || out.counts.own_merged > 0 {
            Some("gateway".to_owned())
        } else {
            None
        };
        let device = DeviceFact {
            device_key: "device".to_owned(),
            primary_mac: primary_mac
                .or(entities.lldp_loc_chassis)
                .or_else(|| out.own_macs.first().copied())
                .map(|m| m.0),
            macs: dev_macs,
            bssids: Vec::new(),
            addresses: own_ips,
            sys_name,
            model: entities.model,
            role,
        };
        let mut ports: BTreeMap<String, PortFact> = BTreeMap::new();
        for (&idx, meta) in &ifaces {
            let pid = format!("if{idx}");
            let is_infra_lldp = infra_ifs.contains(&idx);
            let p = PortFact {
                device_key: "device".to_owned(),
                port_id: pid.clone(),
                port_index: idx,
                if_index: Some(idx),
                if_name: norm_topo_name(meta.name),
                alias: (!meta.alias.is_empty()).then(|| meta.alias.to_owned()),
                mac: meta.mac.map(|m| m.0),
                oper: meta.oper.and_then(oper_word),
                speed_mbps: meta.speed_mbps,
                wan: false,
                uplink: is_infra_lldp,
                uplink_reason: is_infra_lldp.then_some("lldp_infra"),
                ..PortFact::default()
            };
            ports.insert(pid, p);
        }
        // Attach uplink reasons determined from FDB counts (keyed by bridge port).
        for (bridge_port, reason) in &uplink_reasons {
            let pid = bridge_port_id(*bridge_port);
            let (pidx, ifi) = match port_if.get(bridge_port) {
                Some(i) => (*i, Some(*i)),
                None => (*bridge_port, None),
            };
            let p = ports.entry(pid.clone()).or_insert_with(|| PortFact {
                device_key: "device".to_owned(),
                port_id: pid,
                port_index: pidx,
                if_index: ifi,
                ..PortFact::default()
            });
            p.uplink = true;
            // `lldp_infra` takes precedence over `mac_count`.
            if p.uplink_reason != Some("lldp_infra") {
                p.uplink_reason = Some(*reason);
            }
        }
        for (pid, (pidx, ifi, mac_map)) in fdb_by_port {
            let p = ports.entry(pid.clone()).or_insert_with(|| PortFact {
                device_key: "device".to_owned(),
                port_id: pid,
                port_index: pidx,
                if_index: ifi,
                ..PortFact::default()
            });
            p.mac_count = u32::try_from(mac_map.len()).unwrap_or(u32::MAX);
            p.wifi_mac_count =
                u32::try_from(mac_map.keys().filter(|m| cx.wifi_macs.contains(*m)).count())
                    .unwrap_or(u32::MAX);
            if mac_map.len() > UPLINK_MAC_LIMIT {
                p.uplink = true;
                if p.uplink_reason.is_none() {
                    p.uplink_reason = Some("mac_count");
                }
            }
            for (mac, vlans) in mac_map {
                let is_infra_mac =
                    cx.infra.macs.contains(&mac) || cx.infra.unifi_macs.contains(&mac);
                p.port_macs.push(PortMacFact {
                    mac: mac.0,
                    vlans: vlans.into_iter().collect(),
                    randomised: is_randomized(mac.0),
                    is_infra: is_infra_mac,
                });
            }
        }
        for (pid, (pidx, ifi, neighs)) in topo_neighbours {
            let p = ports.entry(pid.clone()).or_insert_with(|| PortFact {
                device_key: "device".to_owned(),
                port_id: pid,
                port_index: pidx,
                if_index: ifi,
                ..PortFact::default()
            });
            p.neighbours.extend(neighs);
        }
        let mut facts = TopologyFacts {
            devices: vec![device],
            ports: ports.into_values().collect(),
            drops: super::topology::TopologyDrops::default(),
        };
        cap_facts(&mut facts);
        out.topology = Some(facts);
    }
    out
}

/// REQ: DSC-918, DSC-004 (T38.11, T45.1) — aggregates device and port health samples from SNMP
/// rows (IF-MIB counters, `EtherLike` duplex, HOST-RESOURCES CPU/RAM/storage, ENTITY-SENSOR temps).
#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
fn collect_snmp_health(rows: &[Row], ifaces: &BTreeMap<u32, IfaceMeta<'_>>) -> SnmpHealthBatch {
    type CounterQuad = (Option<u64>, Option<u64>, Option<u64>, Option<u64>);
    let mut cpu_sum: u64 = 0;
    let mut cpu_count: u64 = 0;
    let mut ram_used: u128 = 0;
    let mut ram_size: u128 = 0;
    let mut disk_max_pct: Option<f64> = None;
    let mut temp_max_millic: Option<i32> = None;
    let mut duplexes: BTreeMap<u32, bool> = BTreeMap::new();
    let mut counters: BTreeMap<u32, CounterQuad> = BTreeMap::new();
    for r in rows {
        match r {
            Row::HrCpu { load_pct, .. } => {
                cpu_sum = cpu_sum.saturating_add(u64::from(*load_pct));
                cpu_count = cpu_count.saturating_add(1);
            }
            Row::HrStorage {
                kind,
                alloc_units,
                size,
                used,
                ..
            } => {
                let unit = u128::from(*alloc_units);
                let sz = u128::from(*size);
                let us = u128::from((*used).min(*size));
                match kind {
                    HrStorageKind::Ram => {
                        ram_used = ram_used.saturating_add(us.saturating_mul(unit));
                        ram_size = ram_size.saturating_add(sz.saturating_mul(unit));
                    }
                    HrStorageKind::Disk if sz > 0 => {
                        let pct = (us as f64 / sz as f64) * 100.0;
                        if pct.is_finite() {
                            disk_max_pct = Some(disk_max_pct.map_or(pct, |cur| cur.max(pct)));
                        }
                    }
                    HrStorageKind::Disk => {}
                }
            }
            Row::SensorTemp { millic, .. } => {
                temp_max_millic = Some(temp_max_millic.map_or(*millic, |cur| cur.max(*millic)));
            }
            Row::IfDuplex { index, full_duplex } => {
                duplexes.insert(*index, *full_duplex);
            }
            Row::IfCounter {
                index,
                in_octets,
                out_octets,
                in_errors,
                out_errors,
            } => {
                counters.insert(*index, (*in_octets, *out_octets, *in_errors, *out_errors));
            }
            _ => {}
        }
    }
    let round1 = |v: f64| ((v * 10.0).round() / 10.0) as f32;
    let cpu_pct = (cpu_count > 0).then(|| round1(cpu_sum as f64 / cpu_count as f64));
    let mem_pct = (ram_size > 0).then(|| round1((ram_used as f64 / ram_size as f64) * 100.0));
    let storage_pct = disk_max_pct.map(round1);
    let temp_c = temp_max_millic.map(|mc| round1(f64::from(mc) / 1000.0));

    let mut port_ids: BTreeSet<u32> = BTreeSet::new();
    port_ids.extend(ifaces.keys().copied());
    port_ids.extend(duplexes.keys().copied());
    port_ids.extend(counters.keys().copied());

    let mut ports = Vec::with_capacity(port_ids.len());
    for idx in port_ids {
        let meta = ifaces.get(&idx);
        let full_duplex = duplexes.get(&idx).copied();
        let (rx_octets, tx_octets, rx_errors, tx_errors) = counters
            .get(&idx)
            .copied()
            .unwrap_or((None, None, None, None));
        ports.push(super::health_store::HealthPortSample {
            device_id: "device".to_owned(),
            port_id: format!("if{idx}"),
            oper: meta.and_then(|m| m.oper).and_then(oper_word),
            speed_mbps: meta.and_then(|m| m.speed_mbps),
            full_duplex,
            rx_octets,
            tx_octets,
            rx_errors,
            tx_errors,
            poe_cw: None,
        });
    }
    SnmpHealthBatch {
        devices: vec![super::health_store::HealthDeviceSample {
            device_id: "device".to_owned(),
            cpu_pct,
            mem_pct,
            storage_pct,
            temp_c,
        }],
        ports,
    }
}

#[cfg(test)]
#[path = "snmp_tables_tests.rs"]
mod tests;
