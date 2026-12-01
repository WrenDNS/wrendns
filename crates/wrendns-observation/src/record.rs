// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.9a; ADR-1118 point 4 and its notes of 2026-11-30; design
//! `docs/design/cmdb-companion.md` sections 3.1 and 3.4) — the record `wrendns.observation/1`.
//!
//! Reading a record (`Deserialize`) always normalises it, so a record from an external system
//! meets the same rules as a node's: strings cleaned and cut (DSC-015), MACs and serials
//! normalised (refused ones dropped), FQDNs checked, the limits applied, `obs_id` checked against
//! its inputs, and the `wren_app` rules enforced whatever the record claims. A producer builds a
//! record with [`Observation::new`], sets the fields, and calls [`Observation::finish`], which
//! applies the same normalisation and sets `obs_id` and, for a `full` record, `body_hash`.
//!
//! Within a major version fields are only added: a reader ignores a field it does not know, and
//! reads a `name_kind` it does not know as unknown. `outbound` and `echo_of` are added by T44.4.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::lists::SOURCE_SYSTEMS;
use crate::normalise::{Mac, Status, normalise_fqdn, normalise_serial};
use crate::safe_string::{TEXT_MAX, clean_opt, clean_text};

/// The schema this crate reads and writes.
pub const SCHEMA: &str = "wrendns.observation/1";

/// `source_instance`, at most this many bytes.
pub const INSTANCE_MAX: usize = 128;
/// `collector`, at most this many bytes (the design gives no limit; the instance's is used).
pub const COLLECTOR_MAX: usize = 128;
/// `source_record_id` and `name`, at most this many bytes.
pub const RECORD_ID_MAX: usize = 255;
/// `manufacturer`, `model`, `device_type`, `os_name`, `os_version`, `firmware`, `assigned_to`,
/// `used_by` and `stack_id`, at most this many bytes.
pub const FIELD_MAX: usize = 128;
/// `serials`, at most this many.
pub const MAX_SERIALS: usize = 64;
/// `macs`, at most this many.
pub const MAX_MACS: usize = 256;
/// `addresses`, at most this many.
pub const MAX_ADDRESSES: usize = 16;
/// `stable_keys`, at most this many.
pub const MAX_STABLE_KEYS: usize = 8;
/// `attrs`, at most this many entries.
pub const MAX_ATTRS: usize = 24;
/// A list value in `attrs`, at most this many items (the in-node CMDB's limit).
pub const MAX_ATTR_LIST: usize = 16;
/// The `attrs` key set when a serial was refused.
pub const ATTR_SERIAL_REFUSED: &str = "serial_refused";
/// The `attrs` key a `wren_app` record carries the app's version in.
pub const ATTR_APP_VERSION: &str = "app_version";

/// Why a record was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationError {
    /// The field at fault.
    pub field: &'static str,
    /// What is wrong with it.
    pub reason: String,
}

impl ObservationError {
    fn new(field: &'static str, reason: impl Into<String>) -> Self {
        Self {
            field,
            reason: reason.into(),
        }
    }
}

impl fmt::Display for ObservationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.reason)
    }
}

impl std::error::Error for ObservationError {}

/// `[a-z0-9_]{1,32}`: the shape of `source_system`, `name_kind`, a stable key's kind and an
/// `attrs` key.
pub fn is_token(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A location slug as `[[location]]` takes it: lowercase letters, digits and hyphens, 1 to 32
/// characters, not starting or ending with a hyphen.
pub fn is_location_slug(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn hex(bytes: &[u8]) -> String {
    use fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// `obs_id`: the first 128 bits of SHA-256 over `source_system`, `source_instance`,
/// `source_record_id` and `observed_at` (decimal), NUL-separated, written as 32 lower hex.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObsId(pub [u8; 16]);

impl ObsId {
    /// REQ: DSC-918 — the id of an observation; the same observation sent twice has the same id.
    pub fn compute(
        source_system: &str,
        source_instance: &str,
        source_record_id: &str,
        observed_at: i64,
    ) -> Self {
        let mut h = Sha256::new();
        h.update(source_system.as_bytes());
        h.update([0u8]);
        h.update(source_instance.as_bytes());
        h.update([0u8]);
        h.update(source_record_id.as_bytes());
        h.update([0u8]);
        h.update(observed_at.to_string().as_bytes());
        let d = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&d[..16]);
        Self(out)
    }
}

impl fmt::Display for ObsId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex(&self.0))
    }
}

impl FromStr for ObsId {
    type Err = ObservationError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        unhex::<16>(s)
            .map(Self)
            .ok_or_else(|| ObservationError::new("obs_id", "not 32 lower hex digits"))
    }
}

impl Serialize for ObsId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ObsId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// `body_hash`: 64 bits of SHA-256 over the normalised body (not the raw record), as 16 lower
/// hex, so a `seen` refers to a body the companion already has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct BodyHash(pub [u8; 8]);

impl fmt::Display for BodyHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex(&self.0))
    }
}

impl FromStr for BodyHash {
    type Err = ObservationError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        unhex::<8>(s)
            .map(Self)
            .ok_or_else(|| ObservationError::new("body_hash", "not 16 lower hex digits"))
    }
}

impl Serialize for BodyHash {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for BodyHash {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Where a record came from: one of [`SOURCE_SYSTEMS`], or `external_<name>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceSystem(String);

impl SourceSystem {
    /// The Wren desktop app's device report (DSC-922; owner decision 2026-11-30).
    pub const WREN_APP: &'static str = "wren_app";
    /// The node's device registry.
    pub const WRENDNS_REGISTRY: &'static str = "wrendns_registry";

    /// A source system, checked: `[a-z0-9_]{1,32}`, and a listed value or `external_<name>`.
    pub fn new(s: &str) -> Result<Self, ObservationError> {
        if !is_token(s) {
            return Err(ObservationError::new(
                "source_system",
                "not [a-z0-9_]{1,32}",
            ));
        }
        let external = s.strip_prefix("external_").is_some_and(|n| !n.is_empty());
        if !external && !SOURCE_SYSTEMS.contains(&s) {
            return Err(ObservationError::new(
                "source_system",
                format!("`{s}` is not a known source system or external_<name>"),
            ));
        }
        Ok(Self(s.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this is the Wren desktop app's report.
    pub fn is_wren_app(&self) -> bool {
        self.0 == Self::WREN_APP
    }

    /// Whether this is a source that is not a WrenDNS node.
    pub fn is_external(&self) -> bool {
        self.0.starts_with("external_")
    }
}

impl fmt::Display for SourceSystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for SourceSystem {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SourceSystem {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::new(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// `kind`: a full body, an unchanged body (`seen`), or absent (`gone`, ADR-924).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Full,
    Seen,
    Gone,
}

/// `ci_category`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CiCategory {
    Device,
    Interface,
    Network,
    Node,
    Service,
    Upstream,
}

/// What a name is (`name_kind`, owner decision 2026-11-30): the inventory's name kinds of
/// ADR-910, DSC-925's DNS kinds, and `device_report` for a `wren_app` host name. A value a reader
/// does not know reads as [`NameKind::Unknown`], which keeps the value so it is written back.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NameKind {
    ClientName,
    HaUser,
    RouterAlias,
    HaIntegration,
    Mdns,
    Snmp,
    Import,
    History,
    LocalRecord,
    DnsPtr,
    DeviceReport,
    /// A value of the right shape this reader does not know (`unknown` when the shape is wrong).
    Unknown(String),
}

impl NameKind {
    /// The wire form.
    pub fn as_str(&self) -> &str {
        match self {
            Self::ClientName => "client_name",
            Self::HaUser => "ha_user",
            Self::RouterAlias => "router_alias",
            Self::HaIntegration => "ha_integration",
            Self::Mdns => "mdns",
            Self::Snmp => "snmp",
            Self::Import => "import",
            Self::History => "history",
            Self::LocalRecord => "local_record",
            Self::DnsPtr => "dns_ptr",
            Self::DeviceReport => "device_report",
            Self::Unknown(s) => s,
        }
    }

    /// Reads a value; one this crate does not know is [`NameKind::Unknown`].
    pub fn parse(s: &str) -> Self {
        match s {
            "client_name" => Self::ClientName,
            "ha_user" => Self::HaUser,
            "router_alias" => Self::RouterAlias,
            "ha_integration" => Self::HaIntegration,
            "mdns" => Self::Mdns,
            "snmp" => Self::Snmp,
            "import" => Self::Import,
            "history" => Self::History,
            "local_record" => Self::LocalRecord,
            "dns_ptr" => Self::DnsPtr,
            "device_report" => Self::DeviceReport,
            s if is_token(s) => Self::Unknown(s.to_owned()),
            _ => Self::Unknown("unknown".to_owned()),
        }
    }

    /// Whether this reader knows the value.
    pub fn is_known(&self) -> bool {
        !matches!(self, Self::Unknown(_))
    }
}

impl Serialize for NameKind {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for NameKind {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self::parse(&String::deserialize(d)?))
    }
}

/// A serial's rank (design section 5.2): only `identity` is used for identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SerialRank {
    Identity,
    /// Also what an unknown rank reads as: never identity unless said so.
    #[default]
    Asset,
}

impl Serialize for SerialRank {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(match self {
            Self::Identity => "identity",
            Self::Asset => "asset",
        })
    }
}

impl<'de> Deserialize<'de> for SerialRank {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(if String::deserialize(d)? == "identity" {
            Self::Identity
        } else {
            Self::Asset
        })
    }
}

/// A serial's role; an unknown role reads as `unknown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SerialRole {
    Chassis,
    Stack,
    Member,
    Module,
    #[default]
    Unknown,
}

impl SerialRole {
    fn as_str(self) -> &'static str {
        match self {
            Self::Chassis => "chassis",
            Self::Stack => "stack",
            Self::Member => "member",
            Self::Module => "module",
            Self::Unknown => "unknown",
        }
    }
}

impl Serialize for SerialRole {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for SerialRole {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(match String::deserialize(d)?.as_str() {
            "chassis" => Self::Chassis,
            "stack" => Self::Stack,
            "member" => Self::Member,
            "module" => Self::Module,
            _ => Self::Unknown,
        })
    }
}

/// One serial: `value` normalised, with its rank and role.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Serial {
    pub value: String,
    #[serde(default)]
    pub rank: SerialRank,
    #[serde(default)]
    pub role: SerialRole,
}

/// An address with its class (1 to 5, ADR-910). **Never an identifier.**
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Address {
    pub ip: IpAddr,
    pub class: u8,
}

/// `parent.relation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Relation {
    /// A module in a chassis, a member in a stack.
    ContainedIn,
    /// A client on a port.
    ConnectedTo,
    RunsOn,
}

/// `parent`: the record this one is contained in, connected to or runs on.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Parent {
    pub source_record_id: String,
    pub relation: Relation,
}

/// A stable key that survives a MAC change (never a UniFi client `_id`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StableKey {
    pub kind: String,
    pub value: String,
}

/// One observation: one record per source, per source record, per observation window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "Wire")]
pub struct Observation {
    pub schema: String,
    pub obs_id: ObsId,
    pub source_system: SourceSystem,
    pub source_instance: String,
    pub collector: String,
    pub source_record_id: String,
    /// Unix ms, UTC.
    pub observed_at: i64,
    /// Unix ms, UTC; set by the companion.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ingested_at: Option<i64>,
    /// Unix s: the start of the observation window.
    pub window: i64,
    pub kind: Kind,
    pub body_hash: BodyHash,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ci_category: Option<CiCategory>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ci_class: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_kind: Option<NameKind>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub serials: Vec<Serial>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack_id: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub macs: Vec<Mac>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<Address>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fqdn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ram_mib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_gib: Option<u64>,
    #[serde(skip_serializing_if = "Status::is_unknown")]
    pub status: Status,
    /// Unix ms.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<i64>,
    /// Unix ms.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disconnected_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assigned_to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub used_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<Parent>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub stable_keys: Vec<StableKey>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub attrs: BTreeMap<String, Value>,
    /// The source's record as it said it, after redaction (section 3.2; redaction and the 16 KiB
    /// cap are the producer's, T31.9b). Only with `kind = full`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<Map<String, Value>>,
}

impl Observation {
    /// A record with the envelope set and an empty body; [`Observation::finish`] it before use.
    pub fn new(
        source_system: SourceSystem,
        source_instance: &str,
        collector: &str,
        source_record_id: &str,
        observed_at: i64,
        window: i64,
        kind: Kind,
    ) -> Self {
        Self {
            schema: SCHEMA.to_owned(),
            obs_id: ObsId([0; 16]),
            source_system,
            source_instance: source_instance.to_owned(),
            collector: collector.to_owned(),
            source_record_id: source_record_id.to_owned(),
            observed_at,
            ingested_at: None,
            window,
            kind,
            body_hash: BodyHash::default(),
            location: None,
            ci_category: None,
            ci_class: None,
            name: None,
            name_kind: None,
            serials: Vec::new(),
            stack_id: None,
            macs: Vec::new(),
            addresses: Vec::new(),
            fqdn: None,
            manufacturer: None,
            model: None,
            device_type: None,
            os_name: None,
            os_version: None,
            firmware: None,
            cpu_count: None,
            ram_mib: None,
            disk_gib: None,
            status: Status::Unknown,
            last_seen: None,
            disconnected_at: None,
            assigned_to: None,
            used_by: None,
            parent: None,
            stable_keys: Vec::new(),
            port: None,
            attrs: BTreeMap::new(),
            raw: None,
        }
    }

    /// Normalises the record and sets `obs_id`, and for a `full` record `body_hash`.
    pub fn finish(mut self) -> Result<Self, ObservationError> {
        self.normalise()?;
        if self.kind == Kind::Full {
            self.body_hash = self.compute_body_hash();
        }
        Ok(self)
    }

    /// The id this record's envelope gives.
    pub fn compute_obs_id(&self) -> ObsId {
        ObsId::compute(
            self.source_system.as_str(),
            &self.source_instance,
            &self.source_record_id,
            self.observed_at,
        )
    }

    /// The hash of the normalised body: every field below the envelope except `last_seen`
    /// (which moves on every read and would make every record `full`) and `raw`.
    pub fn compute_body_hash(&self) -> BodyHash {
        let body = Body {
            location: self.location.as_deref(),
            ci_category: self.ci_category,
            ci_class: self.ci_class.as_deref(),
            name: self.name.as_deref(),
            name_kind: self.name_kind.as_ref(),
            serials: &self.serials,
            stack_id: self.stack_id.as_deref(),
            macs: &self.macs,
            addresses: &self.addresses,
            fqdn: self.fqdn.as_deref(),
            manufacturer: self.manufacturer.as_deref(),
            model: self.model.as_deref(),
            device_type: self.device_type.as_deref(),
            os_name: self.os_name.as_deref(),
            os_version: self.os_version.as_deref(),
            firmware: self.firmware.as_deref(),
            cpu_count: self.cpu_count,
            ram_mib: self.ram_mib,
            disk_gib: self.disk_gib,
            status: self.status,
            disconnected_at: self.disconnected_at,
            assigned_to: self.assigned_to.as_deref(),
            used_by: self.used_by.as_deref(),
            parent: self.parent.as_ref(),
            stable_keys: &self.stable_keys,
            port: self.port.as_deref(),
            attrs: &self.attrs,
        };
        // Serialising borrowed strings, numbers and a BTreeMap cannot fail; an empty input on
        // the impossible error still gives a stable hash.
        let bytes = serde_json::to_vec(&body).unwrap_or_default();
        let d = Sha256::digest(&bytes);
        let mut out = [0u8; 8];
        out.copy_from_slice(&d[..8]);
        BodyHash(out)
    }

    /// REQ: DSC-918, DSC-015 — applies every rule of design section 3.1 in place and sets
    /// `obs_id`. Values that fail a rule are dropped (a refused serial leaves `serial_refused`
    /// in `attrs`); a missing envelope field is an error.
    pub fn normalise(&mut self) -> Result<(), ObservationError> {
        SCHEMA.clone_into(&mut self.schema);
        self.source_instance = clean_text(&self.source_instance, INSTANCE_MAX);
        self.collector = clean_text(&self.collector, COLLECTOR_MAX);
        self.source_record_id = clean_text(&self.source_record_id, RECORD_ID_MAX);
        if self.source_instance.is_empty() {
            return Err(ObservationError::new("source_instance", "empty"));
        }
        if self.collector.is_empty() {
            return Err(ObservationError::new("collector", "empty"));
        }
        if self.source_record_id.is_empty() {
            return Err(ObservationError::new("source_record_id", "empty"));
        }
        self.location = self.location.take().filter(|l| is_location_slug(l));
        self.ci_class = self.ci_class.take().filter(|c| is_token(c));
        self.name = self.name.take().and_then(|n| clean_opt(&n, RECORD_ID_MAX));
        if self.name.is_none() {
            self.name_kind = None;
        }
        self.normalise_serials();
        self.stack_id = opt_clean(self.stack_id.take(), FIELD_MAX);
        let mut seen = std::collections::HashSet::new();
        self.macs.retain(|m| seen.insert(*m));
        self.macs.truncate(MAX_MACS);
        self.addresses.retain(|a| (1..=5).contains(&a.class));
        self.addresses.truncate(MAX_ADDRESSES);
        self.fqdn = self.fqdn.take().and_then(|f| normalise_fqdn(&f).ok());
        for f in [
            &mut self.manufacturer,
            &mut self.model,
            &mut self.device_type,
            &mut self.os_name,
            &mut self.os_version,
            &mut self.firmware,
            &mut self.assigned_to,
            &mut self.used_by,
        ] {
            *f = opt_clean(f.take(), FIELD_MAX);
        }
        self.parent = self.parent.take().and_then(|mut p| {
            p.source_record_id = clean_text(&p.source_record_id, RECORD_ID_MAX);
            (!p.source_record_id.is_empty()).then_some(p)
        });
        self.stable_keys = std::mem::take(&mut self.stable_keys)
            .into_iter()
            .filter_map(|k| {
                let value = clean_text(&k.value, TEXT_MAX);
                (is_token(&k.kind) && !value.is_empty()).then_some(StableKey {
                    kind: k.kind,
                    value,
                })
            })
            .take(MAX_STABLE_KEYS)
            .collect();
        self.port = opt_clean(self.port.take(), TEXT_MAX);
        self.attrs = clean_attrs(std::mem::take(&mut self.attrs));
        if self.kind != Kind::Full {
            self.raw = None;
        }
        if self.source_system.is_wren_app() {
            self.apply_wren_app_rules();
        }
        self.obs_id = self.compute_obs_id();
        Ok(())
    }

    fn normalise_serials(&mut self) {
        let mut refused = false;
        let mut out: Vec<Serial> = Vec::new();
        for s in std::mem::take(&mut self.serials) {
            match normalise_serial(&s.value) {
                Ok(value) => {
                    if out.len() < MAX_SERIALS && !out.iter().any(|o| o.value == value) {
                        out.push(Serial { value, ..s });
                    }
                }
                Err(_) => refused = true,
            }
        }
        self.serials = out;
        if refused {
            self.attrs
                .insert(ATTR_SERIAL_REFUSED.to_owned(), Value::Bool(true));
        }
    }

    /// REQ: DSC-918, DSC-922 (owner decision 2026-11-30; ADR-1118 note (g)) — a `wren_app`
    /// record is a claim: its serial is always `asset`, its host name is `device_report`, and it
    /// carries only the host name, OS, app version, serial and the adapters' MACs and addresses:
    /// no `fqdn` and no `stable_keys`, whatever the record says.
    fn apply_wren_app_rules(&mut self) {
        for s in &mut self.serials {
            s.rank = SerialRank::Asset;
        }
        if self.name.is_some() {
            self.name_kind = Some(NameKind::DeviceReport);
        }
        self.fqdn = None;
        self.stable_keys.clear();
        self.stack_id = None;
        self.manufacturer = None;
        self.model = None;
        self.device_type = None;
        self.os_version = None;
        self.firmware = None;
        self.cpu_count = None;
        self.ram_mib = None;
        self.disk_gib = None;
        self.assigned_to = None;
        self.used_by = None;
        self.parent = None;
        self.port = None;
        self.attrs
            .retain(|k, _| k == ATTR_APP_VERSION || k == ATTR_SERIAL_REFUSED);
    }
}

fn opt_clean(v: Option<String>, max: usize) -> Option<String> {
    v.and_then(|s| clean_opt(&s, max))
}

/// `attrs`: keys `[a-z0-9_]{1,32}`; values text (cut to 255 bytes), numbers, booleans or lists of
/// text; anything else (an object, `null`) dropped; at most 24 entries.
fn clean_attrs(attrs: BTreeMap<String, Value>) -> BTreeMap<String, Value> {
    attrs
        .into_iter()
        .filter(|(k, _)| is_token(k))
        .filter_map(|(k, v)| {
            let v = match v {
                Value::String(s) => Value::String(clean_text(&s, TEXT_MAX)),
                Value::Number(_) | Value::Bool(_) => v,
                Value::Array(a) => Value::Array(
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| Value::String(clean_text(s, TEXT_MAX))))
                        .take(MAX_ATTR_LIST)
                        .collect(),
                ),
                _ => return None,
            };
            Some((k, v))
        })
        .take(MAX_ATTRS)
        .collect()
}

/// The fields `body_hash` covers, in a fixed order.
#[derive(Serialize)]
struct Body<'a> {
    location: Option<&'a str>,
    ci_category: Option<CiCategory>,
    ci_class: Option<&'a str>,
    name: Option<&'a str>,
    name_kind: Option<&'a NameKind>,
    serials: &'a [Serial],
    stack_id: Option<&'a str>,
    macs: &'a [Mac],
    addresses: &'a [Address],
    fqdn: Option<&'a str>,
    manufacturer: Option<&'a str>,
    model: Option<&'a str>,
    device_type: Option<&'a str>,
    os_name: Option<&'a str>,
    os_version: Option<&'a str>,
    firmware: Option<&'a str>,
    cpu_count: Option<u32>,
    ram_mib: Option<u64>,
    disk_gib: Option<u64>,
    status: Status,
    disconnected_at: Option<i64>,
    assigned_to: Option<&'a str>,
    used_by: Option<&'a str>,
    parent: Option<&'a Parent>,
    stable_keys: &'a [StableKey],
    port: Option<&'a str>,
    attrs: &'a BTreeMap<String, Value>,
}

/// The wire form as read, before normalisation. Unknown fields are ignored (section 3.4).
#[derive(Deserialize)]
struct Wire {
    schema: String,
    #[serde(default)]
    obs_id: Option<ObsId>,
    source_system: SourceSystem,
    source_instance: String,
    collector: String,
    source_record_id: String,
    observed_at: i64,
    #[serde(default)]
    ingested_at: Option<i64>,
    window: i64,
    kind: Kind,
    #[serde(default)]
    body_hash: Option<BodyHash>,
    #[serde(default)]
    location: Option<String>,
    #[serde(default)]
    ci_category: Option<CiCategory>,
    #[serde(default)]
    ci_class: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    name_kind: Option<NameKind>,
    #[serde(default)]
    serials: Vec<Serial>,
    #[serde(default)]
    stack_id: Option<String>,
    #[serde(default)]
    macs: Vec<String>,
    #[serde(default)]
    addresses: Vec<Address>,
    #[serde(default)]
    fqdn: Option<String>,
    #[serde(default)]
    manufacturer: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    device_type: Option<String>,
    #[serde(default)]
    os_name: Option<String>,
    #[serde(default)]
    os_version: Option<String>,
    #[serde(default)]
    firmware: Option<String>,
    #[serde(default)]
    cpu_count: Option<u32>,
    #[serde(default)]
    ram_mib: Option<u64>,
    #[serde(default)]
    disk_gib: Option<u64>,
    #[serde(default)]
    status: Status,
    #[serde(default)]
    last_seen: Option<i64>,
    #[serde(default)]
    disconnected_at: Option<i64>,
    #[serde(default)]
    assigned_to: Option<String>,
    #[serde(default)]
    used_by: Option<String>,
    #[serde(default)]
    parent: Option<Parent>,
    #[serde(default)]
    stable_keys: Vec<StableKey>,
    #[serde(default)]
    port: Option<String>,
    #[serde(default)]
    attrs: BTreeMap<String, Value>,
    #[serde(default)]
    raw: Option<Map<String, Value>>,
}

impl TryFrom<Wire> for Observation {
    type Error = ObservationError;

    fn try_from(w: Wire) -> Result<Self, Self::Error> {
        if w.schema != SCHEMA {
            return Err(ObservationError::new(
                "schema",
                format!("`{}` is not {SCHEMA}", w.schema),
            ));
        }
        let mut o = Self {
            schema: w.schema,
            obs_id: ObsId([0; 16]),
            source_system: w.source_system,
            source_instance: w.source_instance,
            collector: w.collector,
            source_record_id: w.source_record_id,
            observed_at: w.observed_at,
            ingested_at: w.ingested_at,
            window: w.window,
            kind: w.kind,
            body_hash: w.body_hash.unwrap_or_default(),
            location: w.location,
            ci_category: w.ci_category,
            ci_class: w.ci_class,
            name: w.name,
            name_kind: w.name_kind,
            serials: w.serials,
            stack_id: w.stack_id,
            macs: w
                .macs
                .iter()
                .filter_map(|m| Mac::normalise(m).ok())
                .collect(),
            addresses: w.addresses,
            fqdn: w.fqdn,
            manufacturer: w.manufacturer,
            model: w.model,
            device_type: w.device_type,
            os_name: w.os_name,
            os_version: w.os_version,
            firmware: w.firmware,
            cpu_count: w.cpu_count,
            ram_mib: w.ram_mib,
            disk_gib: w.disk_gib,
            status: w.status,
            last_seen: w.last_seen,
            disconnected_at: w.disconnected_at,
            assigned_to: w.assigned_to,
            used_by: w.used_by,
            parent: w.parent,
            stable_keys: w.stable_keys,
            port: w.port,
            attrs: w.attrs,
            raw: w.raw,
        };
        o.normalise()?;
        if let Some(claimed) = w.obs_id
            && claimed != o.obs_id
        {
            return Err(ObservationError::new(
                "obs_id",
                "does not match source_system, source_instance, source_record_id and observed_at",
            ));
        }
        match w.body_hash {
            Some(_) => {}
            None if o.kind == Kind::Full => o.body_hash = o.compute_body_hash(),
            None => {
                return Err(ObservationError::new(
                    "body_hash",
                    "required for a seen or gone record",
                ));
            }
        }
        Ok(o)
    }
}
