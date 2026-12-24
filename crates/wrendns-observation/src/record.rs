// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.9a; ADR-1118 point 4 and its notes of 2026-11-30; design
//! `docs/design/cmdb-companion.md` sections 3.1 and 3.4) — the record `wrendns.observation/1`.
//!
//! Reading a record (`Deserialize`) always normalises it, so a record from an external system
//! meets the same rules as a node's: strings cleaned and cut (DSC-015), MACs and serials
//! normalised (refused ones dropped), FQDNs checked, the limits applied, the envelope's
//! identifiers refused when too long or unclean, `obs_id` checked against its inputs, `raw`
//! capped at 16 KiB, `ingested_at` cleared, and the `wren_app` rules (its raw record's
//! allow-list included) enforced whatever the record claims. A producer builds a record with
//! [`Observation::new`], sets the fields, and calls [`Observation::finish`], which applies the
//! same normalisation (a `Mac` built directly is checked as a read one is) and sets `obs_id`
//! and, for a `full` record, `body_hash`. Not here: the redaction of credentials in `raw` and
//! the privacy-level hashing, which are the producer's (T31.9b).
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
use crate::safe_string::{
    TEXT_MAX, clean_opt, clean_text, clean_text_chars, is_clean_within_chars,
};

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
/// The `attrs` key set when a serial was refused: a placeholder, a serial too short or
/// repeated, or one over [`crate::normalise::SERIAL_MAX`]. **A hint from the sender, never
/// evidence:** a source can set it with no refused serial, so nothing may match, rank or decide
/// on it (ADR-1118 notes (j)(5) and (k)).
pub const ATTR_SERIAL_REFUSED: &str = "serial_refused";
/// The `attrs` key a `wren_app` record carries the app's version in.
pub const ATTR_APP_VERSION: &str = "app_version";
/// `raw`, at most this many bytes as compact JSON (design section 3.2).
pub const RAW_MAX: usize = 16 * 1024;
/// The key set to `true` in `raw` when fields were dropped to meet [`RAW_MAX`].
pub const RAW_TRUNCATED: &str = "raw_truncated";
/// A reader's error text, at most this many bytes, cleaned (DSC-015): the sender's values reach
/// it through serde's messages, and it reaches logs and answers.
pub const ERROR_MAX: usize = 256;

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
///
/// **Unauthenticated.** A reader keeps the value it is sent (a newer minor version may hash
/// fields it does not know), so a source can claim any value. Use it only scoped to the record's
/// `(source_system, source_instance, source_record_id)`, never as a global key.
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
///
/// Reading one (`Deserialize`, through any serde format) gives errors at most [`ERROR_MAX`]
/// bytes, with no control or hidden format character, whatever the sender wrote.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Observation {
    pub schema: String,
    pub obs_id: ObsId,
    pub source_system: SourceSystem,
    pub source_instance: String,
    pub collector: String,
    pub source_record_id: String,
    /// Unix ms, UTC.
    pub observed_at: i64,
    /// Unix ms, UTC; set by the companion. The reader never takes it from the sender.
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
    /// The source's record as it said it, after redaction (section 3.2). Only with `kind = full`.
    /// The 16 KiB cap ([`RAW_MAX`], `raw_truncated` set inside it) and a `wren_app` record's
    /// allow-list are enforced here, by `finish()` and by the reader; the redaction of
    /// credentials and the privacy-level hashing are the producer's (T31.9b), so a reader cannot
    /// tell whether an external source redacted its raw record.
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
    /// in `attrs`); an empty, too long or unclean envelope identifier is an error.
    pub fn normalise(&mut self) -> Result<(), ObservationError> {
        SCHEMA.clone_into(&mut self.schema);
        // The envelope's identifiers are refused, never cut or stripped: two ids made equal by
        // cutting would share an `obs_id` and a crosswalk key (T31.9a review, note (j)).
        check_ident("source_instance", &self.source_instance, INSTANCE_MAX)?;
        check_ident("collector", &self.collector, COLLECTOR_MAX)?;
        check_ident("source_record_id", &self.source_record_id, RECORD_ID_MAX)?;
        self.location = self.location.take().filter(|l| is_location_slug(l));
        self.ci_class = self.ci_class.take().filter(|c| is_token(c));
        self.name = self.name.take().and_then(|n| clean_opt(&n, RECORD_ID_MAX));
        // A kind a producer built directly is written as it would read back (ADR-1118 note (k)).
        self.name_kind = self
            .name
            .as_ref()
            .and(self.name_kind.take())
            .map(|k| NameKind::parse(k.as_str()));
        let serial_refused = self.normalise_serials();
        self.stack_id = opt_clean(self.stack_id.take(), FIELD_MAX);
        let mut seen = std::collections::HashSet::new();
        self.macs.retain(|m| m.check().is_ok() && seen.insert(*m));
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
        // A parent's id and a stable key's value are identifiers too: dropped, never cut or
        // stripped, so two records never share one by cutting (ADR-1118 note (k)).
        self.parent = self.parent.take().filter(|p| {
            check_ident(
                "parent.source_record_id",
                &p.source_record_id,
                RECORD_ID_MAX,
            )
            .is_ok()
        });
        self.stable_keys = std::mem::take(&mut self.stable_keys)
            .into_iter()
            .filter(|k| is_token(&k.kind) && check_ident("stable_keys", &k.value, TEXT_MAX).is_ok())
            .take(MAX_STABLE_KEYS)
            .collect();
        self.port = opt_clean(self.port.take(), TEXT_MAX);
        // The marker is kept when it is `true` (a record re-read must read back to itself), and
        // always has room: the other entries are cut to make it (T31.9a review).
        let mut attrs = std::mem::take(&mut self.attrs);
        let claimed = attrs.remove(ATTR_SERIAL_REFUSED) == Some(Value::Bool(true));
        let marker = serial_refused || claimed;
        self.attrs = clean_attrs(attrs, MAX_ATTRS - usize::from(marker));
        if marker {
            self.attrs
                .insert(ATTR_SERIAL_REFUSED.to_owned(), Value::Bool(true));
        }
        if self.kind != Kind::Full {
            self.raw = None;
        }
        if self.source_system.is_wren_app() {
            self.apply_wren_app_rules();
        }
        if let Some(raw) = self.raw.as_mut() {
            cap_raw(raw);
        }
        self.obs_id = self.compute_obs_id();
        Ok(())
    }

    /// Normalises the serials; whether one was refused.
    fn normalise_serials(&mut self) -> bool {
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
        refused
    }

    /// REQ: DSC-918, DSC-922 (owner decision 2026-11-30; ADR-1118 notes (g) and (j)) — a
    /// `wren_app` record is a claim: its serial is always `asset` with role `unknown`, its host
    /// name is `device_report`, and it carries only the host name, OS, app version, serial and
    /// the adapters' MACs and addresses: no `fqdn`, no `stable_keys`, no status, class or
    /// category, and a raw record of the report's listed fields only ([`wren_app_raw`]), whatever
    /// the record says.
    fn apply_wren_app_rules(&mut self) {
        for s in &mut self.serials {
            s.rank = SerialRank::Asset;
            s.role = SerialRole::Unknown;
        }
        if self.name.is_some() {
            self.name_kind = Some(NameKind::DeviceReport);
        }
        self.status = Status::Unknown;
        self.ci_class = None;
        self.ci_category = None;
        self.raw = self.raw.as_ref().map(wren_app_raw);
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

/// An envelope identifier: not empty, at most `max` bytes, and unchanged by the DSC-015
/// cleaning (no control or hidden format character, no leading or trailing space); refused
/// otherwise, never cut.
fn check_ident(field: &'static str, v: &str, max: usize) -> Result<(), ObservationError> {
    if v.is_empty() {
        return Err(ObservationError::new(field, "empty"));
    }
    if v.len() > max {
        return Err(ObservationError::new(
            field,
            format!("longer than {max} bytes"),
        ));
    }
    if clean_text(v, max) != v {
        return Err(ObservationError::new(
            field,
            "holds a control or format character, or a leading or trailing space",
        ));
    }
    Ok(())
}

/// How a text value of a `wren_app` raw record is bounded: cut to the report's limit and cleaned
/// (DSC-015), as the node treats the report (`docs/design/device-link.md`, "How the node treats
/// claimed values"); or, for an identifier or an address, dropped when it is over the limit or
/// the cleaning would change it, never cut (ADR-1118 note (k)). A limit the report gives in
/// characters is counted in characters as the design counts them (Unicode scalar values after
/// NFC, `docs/design/device-link.md` section 0; note (l)); the other limits, of ASCII values and
/// of values the report gives no limit for, are in bytes.
#[derive(Clone, Copy)]
enum RawText {
    /// Cut to this many bytes.
    Cut(usize),
    /// Dropped when over this many bytes.
    Refuse(usize),
    /// Put in NFC and cut to this many characters ([`clean_text_chars`]).
    CutChars(usize),
    /// Dropped when over this many characters or not already in NFC
    /// ([`is_clean_within_chars`]).
    RefuseChars(usize),
}

/// A `since` value: the report gives no limit; 64 bytes holds any RFC 3339 time (note (k)).
const RAW_SINCE: RawText = RawText::Cut(64);

/// The report fields (DSC-922, `docs/design/device-link.md`) a `wren_app` raw record keeps, each
/// with the keys kept inside it and their limits; every other key, `resolvers`, `encryptedDns`
/// and every `server` among them, is dropped (design section 3.1).
const WREN_APP_RAW_OBJECTS: &[(&str, &[(&str, RawText)])] = &[
    (
        "hostName",
        &[("value", RawText::RefuseChars(253)), ("since", RAW_SINCE)],
    ),
    (
        "os",
        &[
            ("family", RawText::Cut(32)),
            ("version", RawText::CutChars(64)),
        ],
    ),
    (
        "serial",
        &[("value", RawText::RefuseChars(64)), ("since", RAW_SINCE)],
    ),
];
/// An adapter's MAC keys and an address's keys, in a `wren_app` raw record (a MAC value at most
/// as long as its colon form; a `randomised` or `prefixLength` sent as text is cut short).
const WREN_APP_RAW_MAC: &[(&str, RawText)] = &[
    ("value", RawText::Refuse(17)),
    ("since", RAW_SINCE),
    ("randomised", RawText::Cut(8)),
];
const WREN_APP_RAW_ADDRESS: &[(&str, RawText)] = &[
    ("address", RawText::Refuse(64)),
    ("prefixLength", RawText::Cut(8)),
    ("since", RAW_SINCE),
];
/// `appVersion`, at most 32 characters (the report's limit, counted in characters).
const WREN_APP_RAW_APP_VERSION: RawText = RawText::CutChars(32);
/// At most this many adapters, and addresses per adapter, as the report allows.
const WREN_APP_RAW_LIST_MAX: usize = 16;

/// A scalar of a `wren_app` raw record, bounded: text by its rule, numbers, booleans and null
/// as they are; `None` for an object, an array or a refused text.
fn raw_scalar(v: &Value, rule: RawText) -> Option<Value> {
    match (v, rule) {
        (Value::Object(_) | Value::Array(_), _) => None,
        (Value::String(s), RawText::Cut(max)) => Some(Value::String(clean_text(s, max))),
        (Value::String(s), RawText::Refuse(max)) => {
            (s.len() <= max && clean_text(s, max) == *s).then(|| v.clone())
        }
        (Value::String(s), RawText::CutChars(max)) => Some(Value::String(clean_text_chars(s, max))),
        (Value::String(s), RawText::RefuseChars(max)) => {
            is_clean_within_chars(s, max).then(|| v.clone())
        }
        _ => Some(v.clone()),
    }
}

/// A JSON object with only the listed keys whose values are scalars, bounded by
/// [`raw_scalar`]; `None` when the value is not an object.
fn keep_scalars(v: &Value, keys: &[(&str, RawText)]) -> Option<Value> {
    let o = v.as_object()?;
    Some(Value::Object(
        keys.iter()
            .filter_map(|(k, rule)| {
                let x = raw_scalar(o.get(*k)?, *rule)?;
                Some(((*k).to_owned(), x))
            })
            .collect(),
    ))
}

/// REQ: DSC-918, DSC-922 (design section 3.1; T31.9a review, ADR-1118 notes (j) and (k)) — a
/// `wren_app` raw record rebuilt from an allow-list: `hostName`, `os`, `appVersion`, `serial`
/// and each adapter's `mac` and `addresses`, each text bounded ([`RawText`]), nothing else; and
/// [`RAW_TRUNCATED`] when it is `true`, so the allow-list keeps what [`cap_raw`] set. The two
/// commute on a record read back: the allow-list leaves its own output unchanged and keeps the
/// flag, and the cap leaves a record at or under [`RAW_MAX`] unchanged, so a record written
/// reads back to itself byte for byte.
fn wren_app_raw(raw: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for (key, inner) in WREN_APP_RAW_OBJECTS {
        if let Some(v) = raw.get(*key).and_then(|v| keep_scalars(v, inner)) {
            out.insert((*key).to_owned(), v);
        }
    }
    if let Some(v @ Value::String(_)) = raw.get("appVersion")
        && let Some(v) = raw_scalar(v, WREN_APP_RAW_APP_VERSION)
    {
        out.insert("appVersion".to_owned(), v);
    }
    if raw.get(RAW_TRUNCATED) == Some(&Value::Bool(true)) {
        out.insert(RAW_TRUNCATED.to_owned(), Value::Bool(true));
    }
    if let Some(adapters) = raw.get("adapters").and_then(Value::as_array) {
        let kept: Vec<Value> = adapters
            .iter()
            .filter_map(Value::as_object)
            .take(WREN_APP_RAW_LIST_MAX)
            .map(|a| {
                let mut o = Map::new();
                if let Some(m) = a.get("mac").and_then(|m| keep_scalars(m, WREN_APP_RAW_MAC)) {
                    o.insert("mac".to_owned(), m);
                }
                if let Some(list) = a.get("addresses").and_then(Value::as_array) {
                    o.insert(
                        "addresses".to_owned(),
                        Value::Array(
                            list.iter()
                                .filter_map(|x| keep_scalars(x, WREN_APP_RAW_ADDRESS))
                                .take(WREN_APP_RAW_LIST_MAX)
                                .collect(),
                        ),
                    );
                }
                Value::Object(o)
            })
            .collect();
        out.insert("adapters".to_owned(), Value::Array(kept));
    }
    out
}

/// The size of a value as compact JSON.
fn json_len(v: &impl Serialize) -> usize {
    serde_json::to_vec(v).map_or(usize::MAX, |b| b.len())
}

/// REQ: DSC-918 (design section 3.2; T31.9a review, ADR-1118 note (j)) — `raw` at most
/// [`RAW_MAX`] bytes as compact JSON. Over it, top-level fields are dropped, the largest first,
/// those that are not identity fields ([`RAW_IDENTITY_KEYS`]) before those that are, until the
/// record with `raw_truncated: true` fits. A record at or under the cap is unchanged, so a capped
/// record reads back to itself.
fn cap_raw(raw: &mut Map<String, Value>) {
    if json_len(&*raw) <= RAW_MAX {
        return;
    }
    raw.remove(RAW_TRUNCATED);
    // Each entry's share of the object: `"key":value` and a comma.
    let mut entries: Vec<(bool, usize, String)> = raw
        .iter()
        .map(|(k, v)| {
            let identity = is_raw_identity_key(k);
            (identity, json_len(k) + 1 + json_len(v) + 1, k.clone())
        })
        .collect();
    // Non-identity first, then the largest first.
    entries.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    let marker = json_len(&RAW_TRUNCATED) + 1 + json_len(&true) + 1;
    let mut total = 2 + marker + entries.iter().map(|e| e.1).sum::<usize>();
    for (_, size, key) in entries {
        if total <= RAW_MAX {
            break;
        }
        raw.remove(&key);
        total = total.saturating_sub(size);
    }
    raw.insert(RAW_TRUNCATED.to_owned(), Value::Bool(true));
}

/// Raw keys read as identity fields when the cap drops fields (compared in lower case with `_`
/// and `-` removed): the keys a source's MAC, serial, host name or own id are commonly under.
pub const RAW_IDENTITY_KEYS: &[&str] = &[
    "id",
    "uuid",
    "mac",
    "macs",
    "macaddress",
    "serial",
    "serials",
    "serialnumber",
    "serialno",
    "hostname",
    "name",
    "fqdn",
];

fn is_raw_identity_key(k: &str) -> bool {
    let n: String = k
        .chars()
        .filter(|c| !matches!(c, '_' | '-'))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    RAW_IDENTITY_KEYS.contains(&n.as_str())
}

/// `attrs`: keys `[a-z0-9_]{1,32}`; values text (cut to 255 bytes), numbers, booleans, or lists
/// (at most [`MAX_ATTR_LIST`] items) of text, numbers, or bounded flat objects whose keys pass
/// [`is_token`] and whose values are text, numbers, booleans, or lists of text/numbers (for
/// topology facts such as `port_macs` and `neighbours`, ADR-1131 point 2). A top-level object,
/// `null`, or deeply nested object is dropped; at most `max` entries.
fn clean_attrs(attrs: BTreeMap<String, Value>, max: usize) -> BTreeMap<String, Value> {
    attrs
        .into_iter()
        .filter(|(k, _)| is_token(k))
        .filter_map(|(k, v)| {
            let v = match v {
                Value::String(s) => Value::String(clean_text(&s, TEXT_MAX)),
                Value::Number(_) | Value::Bool(_) => v,
                Value::Array(a) => Value::Array(
                    a.iter()
                        .filter_map(clean_attr_elem)
                        .take(MAX_ATTR_LIST)
                        .collect(),
                ),
                _ => return None,
            };
            Some((k, v))
        })
        .take(max)
        .collect()
}

/// Cleans one element of a top-level `attrs` list: text, number, or a flat token-keyed object.
fn clean_attr_elem(v: &Value) -> Option<Value> {
    match v {
        Value::String(s) => Some(Value::String(clean_text(s, TEXT_MAX))),
        Value::Number(n) => Some(Value::Number(n.clone())),
        Value::Object(o) => {
            let mut clean = Map::new();
            for (k, inner) in o {
                if !is_token(k) {
                    continue;
                }
                if clean.len() >= MAX_ATTRS {
                    break;
                }
                let cleaned = match inner {
                    Value::String(s) => Value::String(clean_text(s, TEXT_MAX)),
                    Value::Number(n) => Value::Number(n.clone()),
                    Value::Bool(b) => Value::Bool(*b),
                    Value::Array(items) => Value::Array(
                        items
                            .iter()
                            .filter_map(|x| match x {
                                Value::String(s) => Some(Value::String(clean_text(s, TEXT_MAX))),
                                Value::Number(n) => Some(Value::Number(n.clone())),
                                _ => None,
                            })
                            .take(MAX_ATTR_LIST)
                            .collect(),
                    ),
                    _ => continue,
                };
                clean.insert(k.clone(), cleaned);
            }
            (!clean.is_empty()).then_some(Value::Object(clean))
        }
        _ => None,
    }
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
    // `ingested_at` is not read: the companion sets it (design section 3.1).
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
            // The sender's value only cleaned and cut: it reaches logs and answers.
            return Err(ObservationError::new(
                "schema",
                format!("`{}` is not {SCHEMA}", clean_text(&w.schema, 64)),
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
            // Set by the companion after reading (design section 3.1), never the sender's.
            ingested_at: None,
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

/// A reader's error, as it is when its text is already clean and at most [`ERROR_MAX`] bytes
/// (its class kept), else rebuilt with that text cleaned and cut (a data error).
fn bound_error<E: serde::de::Error>(e: E) -> E {
    let text = e.to_string();
    let clean = clean_text(&text, ERROR_MAX);
    if clean == text { e } else { E::custom(clean) }
}

impl<'de> Deserialize<'de> for Observation {
    /// REQ: DSC-918, DSC-015 (T31.9a closure check; ADR-1118 notes (k) and (l)) — every error
    /// text is clean and at most [`ERROR_MAX`] bytes: serde's own messages (an unknown `kind`,
    /// `ci_category` or `relation`, a wrong type) quote the sender's value whole, control
    /// characters included, so such a message is cleaned and cut, which makes it a data error.
    /// An error whose text is already clean and within the bound is returned as it is, so the
    /// format's own class survives: a `serde_json` syntax or end-of-input error (`is_syntax()`,
    /// `is_eof()`), whose text is fixed and never quotes the input, stays one.
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let w = Wire::deserialize(d).map_err(bound_error)?;
        Self::try_from(w)
            .map_err(|e| serde::de::Error::custom(clean_text(&e.to_string(), ERROR_MAX)))
    }
}
