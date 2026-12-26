// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-922, DSC-015 (T42.7; ADR-1123 point 9, ADR-1226) - the report of a linked computer: what the
//! app claims about its network side.
//!
//! **Nothing here is believed.** A report never makes a matcher, moves no device to another group and
//! changes no answer: the configuration is not even in reach of this module. A claimed value is never a
//! reason to refuse a report either: it is cleaned ([`read`]), and what cannot be kept is stored as
//! unknown.
//!
//! The link's row keeps the time, the MACs and what conflicts with another device ([`accept`]), so every
//! node can show these. The text of the report stays on the primary ([`Stored`]).
//!
//! No claimed value is in a log line or in the text of an error.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use utoipa::ToSchema;
use wrendns_observation::normalise::{Mac, normalise_serial};
use wrendns_observation::safe_string::clean_text_chars;
use wrendns_store::state::State;

use super::ops::{Caller, Entry, LinkOp, LinkWrite, Outcome, recheck};
use super::rows::{ConflictField, LinkState, ReportConflict, Reported, Rows};
use crate::auth::crypto;
use crate::problem::{Code, Problem};
use crate::time::{format_us, parse_rfc3339};

/// The most octets a report has.
pub const MAX_BODY: usize = 16 * 1024;
/// A link reports at most once in this many seconds.
pub const EVERY_SECS: u64 = 60;
const MAX_ADAPTERS: usize = 16;
const MAX_ADDRESSES: usize = 16;
const MAX_RESOLVERS: usize = 16;
const MAX_BROWSERS: usize = 8;
/// Conflicts named on one link.
const MAX_CONFLICTS: usize = 16;
/// Addresses remembered of one link; the one unseen for longest goes first.
const MAX_HISTORY: usize = 128;

/// A claimed text, and since when.
#[derive(Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct ReportText {
    pub value: Option<String>,
    pub since: Option<String>,
}

/// The operating system.
#[derive(Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct ReportOs {
    /// `windows`, `macos`, `linux` or `other`.
    pub family: Option<String>,
    /// At most 64 characters.
    pub version: Option<String>,
}

/// An adapter's MAC address.
#[derive(Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct ReportMac {
    /// 12 lower-case hexadecimal digits.
    #[schema(example = "02005e005301")]
    pub value: Option<String>,
    pub since: Option<String>,
    /// The system makes it up and may change it; null when the app can't tell.
    pub randomised: Option<bool>,
}

/// Whether an adapter is up.
#[derive(Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct ReportUp {
    pub value: Option<bool>,
    pub since: Option<String>,
}

/// An address of an adapter.
#[derive(Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReportAddress {
    /// Without brackets and without a zone.
    #[schema(example = "2001:db8::53")]
    pub address: Option<String>,
    pub prefix_length: Option<u8>,
    pub since: Option<String>,
}

/// A network adapter.
#[derive(Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct ReportAdapter {
    /// The system's name of it, at most 64 characters. Never the name of a Wi-Fi network.
    #[schema(example = "en0")]
    pub name: Option<String>,
    /// `ethernet`, `wifi`, `vpn`, `cellular`, `virtual` or `other`.
    pub kind: Option<String>,
    pub since: Option<String>,
    pub mac: Option<ReportMac>,
    pub up: Option<ReportUp>,
    /// At most 16.
    pub addresses: Option<Vec<ReportAddress>>,
}

/// A DNS server that the computer uses.
#[derive(Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct ReportResolver {
    #[schema(example = "192.0.2.1")]
    pub address: Option<String>,
    /// The place of its adapter in `adapters`, from 0.
    pub adapter: Option<u32>,
    /// `dhcp`, `ra`, `static`, `vpn` or `unknown`.
    pub source: Option<String>,
    pub since: Option<String>,
}

/// The system's own encrypted DNS.
#[derive(Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct ReportSystemDns {
    /// `off`, `on` or `unknown`.
    pub state: Option<String>,
    /// The resolver's host only.
    #[schema(example = "dns.example")]
    pub server: Option<String>,
    pub since: Option<String>,
}

/// A browser's encrypted DNS.
#[derive(Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReportBrowserDns {
    /// `chrome`, `edge`, `firefox`, `brave` or `other`.
    pub browser: Option<String>,
    /// `off`, `on` or `unknown`.
    pub state: Option<String>,
    /// The resolver's host only.
    #[schema(example = "dns.example")]
    pub server: Option<String>,
    /// Set by a policy of the computer.
    pub by_policy: Option<bool>,
    pub since: Option<String>,
}

/// Encrypted DNS that goes around the computer's own resolver.
#[derive(Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct ReportEncryptedDns {
    pub os: Option<ReportSystemDns>,
    /// At most 8.
    pub browsers: Option<Vec<ReportBrowserDns>>,
}

/// `PUT /api/v1/self/report`: what the app says of its computer's network side. Every member but `schema`
/// may be absent or null, which means unknown. The node checks none of it.
#[derive(Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceReport {
    /// `1`.
    #[schema(example = 1)]
    pub schema: u32,
    /// The computer's clock when it sent this (RFC 3339).
    pub reported_at: Option<String>,
    /// The app left out a part to keep the report small.
    pub truncated: Option<bool>,
    /// At most 32 characters.
    pub app_version: Option<String>,
    pub os: Option<ReportOs>,
    /// At most 253 characters.
    pub host_name: Option<ReportText>,
    /// The hardware's serial number, at most 64 characters.
    pub serial: Option<ReportText>,
    /// At most 16.
    pub adapters: Option<Vec<ReportAdapter>>,
    /// At most 16.
    pub resolvers: Option<Vec<ReportResolver>>,
    pub encrypted_dns: Option<ReportEncryptedDns>,
}

/// A report that says nothing, as a computer may send it.
impl Default for DeviceReport {
    fn default() -> Self {
        Self {
            schema: 1,
            reported_at: None,
            truncated: None,
            app_version: None,
            os: None,
            host_name: None,
            serial: None,
            adapters: None,
            resolvers: None,
            encrypted_dns: None,
        }
    }
}

// A claimed value is in no log line.
macro_rules! say_nothing {
    ($($t:ident),*) => {$(
        impl std::fmt::Debug for $t {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($t), "(..)"))
            }
        }
    )*};
}
say_nothing!(
    ReportText,
    ReportOs,
    ReportMac,
    ReportUp,
    ReportAddress,
    ReportAdapter,
    ReportResolver,
    ReportSystemDns,
    ReportBrowserDns,
    ReportEncryptedDns,
    DeviceReport,
    SeenAddress,
    Stored,
    ReportedAddress
);

/// One JSON object of the report, and where it is.
struct Part<'a> {
    at: String,
    map: Option<&'a Map<String, Value>>,
}

fn wrong(field: &str, what: &str) -> Problem {
    let name = if field.is_empty() { "body" } else { field };
    Problem::invalid(format!("`{name}` must be {what}")).field(name)
}

impl<'a> Part<'a> {
    fn of(at: String, v: &'a Value) -> Result<Self, Problem> {
        match v {
            Value::Null => Ok(Self { at, map: None }),
            Value::Object(m) => Ok(Self { at, map: Some(m) }),
            _ => Err(wrong(&at, "an object")),
        }
    }

    fn path(&self, k: &str) -> String {
        if self.at.is_empty() {
            k.to_owned()
        } else {
            format!("{}.{k}", self.at)
        }
    }

    /// The member `k`, unless it is absent or null.
    fn get(&self, k: &str) -> Option<&'a Value> {
        self.map?.get(k).filter(|v| !v.is_null())
    }

    fn raw(&self, k: &str) -> Result<Option<&'a str>, Problem> {
        self.get(k)
            .map(|v| v.as_str().ok_or_else(|| wrong(&self.path(k), "a text")))
            .transpose()
    }

    /// A text without control, bidirectional or format characters, of at most `max` characters.
    fn text(&self, k: &str, max: usize) -> Result<Option<String>, Problem> {
        Ok(self
            .raw(k)?
            .map(|s| clean_text_chars(s, max))
            .filter(|s| !s.is_empty()))
    }

    /// One of `known`, or `other` for anything else.
    fn word(&self, k: &str, known: &[&str], other: &str) -> Result<Option<String>, Problem> {
        Ok(self.raw(k)?.map(|s| {
            let hit = known.iter().find(|w| **w == s);
            (*hit.unwrap_or(&other)).to_owned()
        }))
    }

    /// A time as it was sent, unless it is none.
    fn time(&self, k: &str) -> Result<Option<String>, Problem> {
        let ok = |s: &&str| s.len() <= 64 && parse_rfc3339(s).is_some();
        Ok(self.raw(k)?.filter(ok).map(str::to_owned))
    }

    fn flag(&self, k: &str) -> Result<Option<bool>, Problem> {
        self.get(k)
            .map(|v| {
                v.as_bool()
                    .ok_or_else(|| wrong(&self.path(k), "true or false"))
            })
            .transpose()
    }

    /// A number; the inner `None` is one that is no whole number from 0.
    fn number(&self, k: &str) -> Result<Option<u64>, Problem> {
        match self.get(k) {
            None => Ok(None),
            Some(Value::Number(n)) => Ok(n.as_u64()),
            Some(_) => Err(wrong(&self.path(k), "a number")),
        }
    }

    fn address(&self, k: &str) -> Result<Option<IpAddr>, Problem> {
        Ok(self.raw(k)?.and_then(bare_address))
    }

    fn server(&self, k: &str) -> Result<Option<String>, Problem> {
        Ok(self.raw(k)?.and_then(host_only))
    }

    /// The object `k`.
    fn object<T>(
        &self,
        k: &str,
        f: impl FnOnce(&Self) -> Result<T, Problem>,
    ) -> Result<Option<T>, Problem> {
        self.get(k)
            .map(|v| f(&Self::of(self.path(k), v)?))
            .transpose()
    }

    /// The first `max` objects of the array `k`, in the order sent.
    fn list<T>(
        &self,
        k: &str,
        max: usize,
        f: impl Fn(&Self) -> Result<T, Problem>,
    ) -> Result<Option<Vec<T>>, Problem> {
        let Some(v) = self.get(k) else {
            return Ok(None);
        };
        let path = self.path(k);
        v.as_array()
            .ok_or_else(|| wrong(&path, "a list"))?
            .iter()
            .take(max)
            .enumerate()
            .map(|(i, v)| f(&Self::of(format!("{path}[{i}]"), v)?))
            .collect::<Result<_, _>>()
            .map(Some)
    }
}

/// An address without a port; one pair of brackets around it goes.
fn bare_address(s: &str) -> Option<IpAddr> {
    let s = s.trim();
    let inner = s
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .unwrap_or(s);
    inner.parse().ok()
}

/// REQ: DSC-922 (AC 2; design section 2, Encrypted-DNS servers) - the host of a resolver's address or URL,
/// read as a URL's authority is. The rest may hold a key or a password: it is dropped here, before
/// anything is stored, and a value whose host is not plain is dropped whole.
#[must_use]
pub fn host_only(raw: &str) -> Option<String> {
    let s = raw.trim();
    let rest = match s.split_once("://") {
        // Another scheme (a DNS stamp) is no host: its text holds the whole address and more.
        Some((scheme, rest)) => ["https", "tls", "quic", "h3", "http"]
            .iter()
            .any(|k| scheme.eq_ignore_ascii_case(k))
            .then_some(rest)?,
        None => s,
    };
    let end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let port = |p: &str| p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit());
    if let Some(r) = host.strip_prefix('[') {
        let (ip, after) = r.split_once(']')?;
        let ok = after.is_empty() || after.strip_prefix(':').is_some_and(port);
        let ip: std::net::Ipv6Addr = ip.parse().ok()?;
        return ok.then(|| ip.to_string());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    let name = match host.split_once(':') {
        Some((n, p)) => port(p).then_some(n)?,
        None => host,
    };
    let name = name.strip_suffix('.').unwrap_or(name);
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    (name.len() <= 253 && name.split('.').all(label)).then(|| name.to_ascii_lowercase())
}

/// REQ: DSC-922 (AC 1 to 3) - the report in `body`, cleaned. The only refusals: more than [`MAX_BODY`]
/// octets, no JSON, another `schema`, and a member of a wrong type. No refusal repeats what was sent.
pub fn read(body: &[u8]) -> Result<DeviceReport, Problem> {
    if body.len() > MAX_BODY {
        return Err(too_large());
    }
    let v: Value =
        serde_json::from_slice(body).map_err(|_| wrong("", "the JSON of a device report"))?;
    clean(&v)
}

/// The primary cleans what a member passes on again, and so does a node that reads a kept report: none of
/// them relies on the one before. A report that was cleaned stays as it is.
impl<'de> Deserialize<'de> for DeviceReport {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        clean(&Value::deserialize(d)?).map_err(|p| serde::de::Error::custom(p.detail))
    }
}

fn clean(v: &Value) -> Result<DeviceReport, Problem> {
    if !v.is_object() {
        return Err(wrong("", "an object"));
    }
    let r = Part::of(String::new(), v)?;
    if r.get("schema").and_then(Value::as_u64) != Some(1) {
        return Err(wrong("schema", "1"));
    }
    let text = |max: usize| {
        move |p: &Part<'_>| {
            Ok(ReportText {
                value: p.text("value", max)?,
                since: p.time("since")?,
            })
        }
    };
    let adapters = r.list("adapters", MAX_ADAPTERS, adapter)?;
    let known = adapters.as_ref().map_or(0, Vec::len);
    Ok(DeviceReport {
        schema: 1,
        reported_at: r.time("reportedAt")?,
        truncated: r.flag("truncated")?,
        app_version: r.text("appVersion", 32)?,
        os: r.object("os", |p| {
            Ok(ReportOs {
                family: p.word("family", &["windows", "macos", "linux"], "other")?,
                version: p.text("version", 64)?,
            })
        })?,
        host_name: r.object("hostName", text(253))?,
        serial: r.object("serial", text(64))?,
        adapters,
        resolvers: r.list("resolvers", MAX_RESOLVERS, |p| {
            let at = p.number("adapter")?.and_then(|n| u32::try_from(n).ok());
            Ok(ReportResolver {
                address: p.address("address")?.map(|a| a.to_string()),
                adapter: at.filter(|n| usize::try_from(*n).is_ok_and(|n| n < known)),
                source: p.word("source", &["dhcp", "ra", "static", "vpn"], "unknown")?,
                since: p.time("since")?,
            })
        })?,
        encrypted_dns: r.object("encryptedDns", |p| {
            Ok(ReportEncryptedDns {
                os: p.object("os", |p| {
                    Ok(ReportSystemDns {
                        state: p.word("state", &["off", "on"], "unknown")?,
                        server: p.server("server")?,
                        since: p.time("since")?,
                    })
                })?,
                browsers: p.list("browsers", MAX_BROWSERS, |p| {
                    let known = ["chrome", "edge", "firefox", "brave"];
                    Ok(ReportBrowserDns {
                        browser: p.word("browser", &known, "other")?,
                        state: p.word("state", &["off", "on"], "unknown")?,
                        server: p.server("server")?,
                        by_policy: p.flag("byPolicy")?,
                        since: p.time("since")?,
                    })
                })?,
            })
        })?,
    })
}

fn adapter(p: &Part<'_>) -> Result<ReportAdapter, Problem> {
    let kinds = ["ethernet", "wifi", "vpn", "cellular", "virtual"];
    Ok(ReportAdapter {
        name: p.text("name", 64)?,
        kind: p.word("kind", &kinds, "other")?,
        since: p.time("since")?,
        mac: p.object("mac", |p| {
            Ok(ReportMac {
                value: p
                    .raw("value")?
                    .and_then(|m| Mac::normalise(m).ok())
                    .map(|m| m.to_string()),
                since: p.time("since")?,
                randomised: p.flag("randomised")?,
            })
        })?,
        up: p.object("up", |p| {
            Ok(ReportUp {
                value: p.flag("value")?,
                since: p.time("since")?,
            })
        })?,
        addresses: p.list("addresses", MAX_ADDRESSES, |p| {
            let ip = p.address("address")?;
            let longest = ip.map(|a| if a.is_ipv4() { 32 } else { 128 });
            Ok(ReportAddress {
                address: ip.map(|a| a.to_string()),
                prefix_length: p
                    .number("prefixLength")?
                    .and_then(|n| u8::try_from(n).ok())
                    .filter(|n| longest.is_some_and(|l| *n <= l)),
                since: p.time("since")?,
            })
        })?,
    })
}

/// The refusal of a body over [`MAX_BODY`].
#[must_use]
pub fn too_large() -> Problem {
    Problem::new(Code::TooLarge, "a device report has at most 16 KiB")
}

impl DeviceReport {
    /// The MACs of its adapters, each once.
    #[must_use]
    pub fn macs(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for a in self.adapters.iter().flatten() {
            if let Some(m) = a.mac.as_ref().and_then(|m| m.value.as_ref())
                && !out.contains(m)
            {
                out.push(m.clone());
            }
        }
        out
    }

    /// What tells its serial from another, unless it is none that a maker gives one machine: a digest, so
    /// that the serial itself is on the primary only.
    fn serial_mark(&self) -> Option<String> {
        let s = self.serial.as_ref()?.value.as_deref()?;
        let s = normalise_serial(s).ok()?;
        let d = ring::digest::digest(&ring::digest::SHA256, s.as_bytes());
        Some(crypto::hex(&d.as_ref()[..16]))
    }

    fn addresses(&self) -> impl Iterator<Item = &String> {
        self.adapters
            .iter()
            .flatten()
            .flat_map(|a| a.addresses.iter().flatten())
            .filter_map(|a| a.address.as_ref())
    }
}

/// A MAC that a configured device is matched by, and the device's registry ID.
pub type KnownMac = (String, String);

/// REQ: DSC-922 (AC 4, 5, 9) - takes the report in `w` into `rows` at `now`: checks the link again, the install
/// and the pace, and notes what it shares with another device. `known` are the MACs in the matchers of
/// the configured devices; they are read, never written.
pub fn accept(
    rows: &mut Rows,
    w: &LinkWrite,
    known: &[KnownMac],
    now: u64,
) -> Result<Outcome, Problem> {
    recheck(rows, &w.op)?;
    let (LinkOp::Report { token, report, .. }, Caller::Device { .. }) = (&w.op, &w.caller) else {
        return Err(Problem::internal("not a device report"));
    };
    let (macs, serial) = (report.macs(), report.serial_mark());
    let own = &token.device;
    let mut conflicts: Vec<ReportConflict> = Vec::new();
    let mut found = |field: ConflictField, device: &str| {
        let c = ReportConflict {
            field,
            device: device.to_owned(),
        };
        if device != own && conflicts.len() < MAX_CONFLICTS && !conflicts.contains(&c) {
            conflicts.push(c);
        }
    };
    for (mac, device) in known {
        if macs.contains(mac) {
            found(ConflictField::Mac, device);
        }
    }
    for l in rows.links.values().filter(|l| l.live()) {
        let Some(r) = &l.report else { continue };
        if r.macs.iter().any(|m| macs.contains(m)) {
            found(ConflictField::Mac, &l.device);
        }
        if serial.is_some() && r.serial == serial {
            found(ConflictField::Serial, &l.device);
        }
    }
    let l = rows
        .links
        .get_mut(&token.link)
        .filter(|l| l.live())
        .ok_or_else(super::store::unknown)?;
    // A time in the future is from a clock that was wrong: it holds up nothing.
    let last = l.report.as_ref().and_then(|r| now.checked_sub(r.at));
    if let Some(ago) = last.filter(|a| *a < EVERY_SECS) {
        return Err(Problem::new(
            Code::RateLimited,
            "a computer reports at most once a minute",
        )
        .retry_after(EVERY_SECS - ago));
    }
    let before = l.report.take().map(|r| r.conflicts).unwrap_or_default();
    // Told once: the finding stays on the link for as long as the reports say the same.
    let entries = conflicts
        .iter()
        .filter(|c| !before.contains(c))
        .map(|c| Entry {
            action: "device.report.conflict",
            target: format!("{own}/{}", token.link),
            detail: json!({
                "label": l.label,
                "field": c.field,
                "otherDevice": c.device,
                "from": w.remote,
            }),
        })
        .collect();
    l.report = Some(Reported {
        at: now,
        macs,
        serial,
        conflicts,
    });
    Ok(Outcome {
        entries,
        ..Outcome::default()
    })
}

/// An address that a link's reports named, by this node's clock.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeenAddress {
    pub address: String,
    pub first: u64,
    pub last: u64,
}

/// The last report of a link, as the primary keeps it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stored {
    /// When this node got it: [`Reported::at`] of the link names the same report.
    pub received: u64,
    pub report: DeviceReport,
    pub addresses: Vec<SeenAddress>,
}

const PREFIX: &str = "device_links.report.";

fn key(link: &str) -> String {
    format!("{PREFIX}{link}")
}

fn stored(state: &State, link: &str) -> Result<Option<Stored>, Problem> {
    let text = state
        .meta_get(&key(link))
        .map_err(|e| Problem::internal(e.to_string()))?;
    Ok(text.and_then(|t| {
        serde_json::from_str(&t)
            .inspect_err(|_| tracing::warn!(%link, "the last report of a linked computer does not read; the next one replaces it"))
            .ok()
    }))
}

/// Drops the addresses that no report named for `retention` seconds, and those past [`MAX_HISTORY`].
fn trim(addresses: &mut Vec<SeenAddress>, now: u64, retention: u64) {
    addresses.retain(|a| a.last.saturating_add(retention) >= now);
    addresses.sort_by(|a, b| b.last.cmp(&a.last).then_with(|| a.address.cmp(&b.address)));
    addresses.truncate(MAX_HISTORY);
}

/// Keeps `report` as the last one of `link`, with the addresses its reports named in the last `retention`
/// seconds. Blocking.
pub fn keep(
    state: &State,
    link: &str,
    report: &DeviceReport,
    now: u64,
    retention: u64,
) -> Result<(), Problem> {
    let mut addresses = stored(state, link)?
        .map(|s| s.addresses)
        .unwrap_or_default();
    for a in report.addresses() {
        match addresses.iter_mut().find(|s| s.address == *a) {
            Some(s) => s.last = now,
            None => addresses.push(SeenAddress {
                address: a.clone(),
                first: now,
                last: now,
            }),
        }
    }
    trim(&mut addresses, now, retention);
    let s = Stored {
        received: now,
        report: report.clone(),
        addresses,
    };
    let text = serde_json::to_string(&s).map_err(|e| Problem::internal(e.to_string()))?;
    state
        .meta_set(&key(link), Some(&text))
        .map_err(|e| Problem::internal(e.to_string()))
}

/// The last report of the link `link` of `device`, if this node has the one that `rows` name. After a
/// failover it may not: the computer then reports again within hours. Blocking.
pub fn last(
    state: &State,
    rows: &Rows,
    device: &str,
    link: &str,
    now: u64,
    retention: u64,
) -> Result<Option<Stored>, Problem> {
    let at = rows
        .links
        .get(link)
        .filter(|l| l.device == device && l.state != LinkState::Ended)
        .and_then(|l| l.report.as_ref())
        .map(|r| r.at);
    let Some(at) = at else { return Ok(None) };
    Ok(stored(state, link)?
        .filter(|s| s.received == at)
        .map(|mut s| {
            trim(&mut s.addresses, now, retention);
            s
        }))
}

/// Forgets the reports of links that `rows` no longer have one for: a link that ended leaves nothing that
/// was claimed. Blocking.
pub fn sweep(state: &State, rows: &Rows) {
    let kept = |k: &str| {
        k.strip_prefix(PREFIX)
            .and_then(|id| rows.links.get(id))
            .is_some_and(|l| l.report.is_some())
    };
    let gone = state
        .meta_keys(PREFIX)
        .map(|keys| keys.into_iter().filter(|k| !kept(k)).collect::<Vec<_>>());
    let done = gone.and_then(|g| g.iter().try_for_each(|k| state.meta_set(k, None)));
    if let Err(e) = done {
        tracing::warn!("the reports of links that are over can't be cleared yet: {e}");
    }
}

/// An address that earlier reports named.
#[derive(Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReportedAddress {
    pub address: String,
    pub first_reported_at: String,
    pub last_reported_at: String,
}

/// `GET /api/v1/clients/{id}/links/{linkId}/report`. All of `claimed` is what the app says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceLinkReport {
    /// When the node got it.
    pub received_at: String,
    /// The report. Each `since` is corrected by the difference between the computer's clock and the node's.
    pub claimed: DeviceReport,
    /// Every address that this link's reports named in the last 7 days.
    pub addresses: Vec<ReportedAddress>,
}

/// `s` as an administrator sees it.
#[must_use]
pub fn view(s: Stored) -> DeviceLinkReport {
    let at = |t: u64| format_us(t.saturating_mul(1_000_000));
    let mut claimed = s.report;
    if let Some(sent) = claimed.reported_at.as_deref().and_then(parse_rfc3339) {
        let fix = |t: &mut Option<String>| {
            if let Some(v) = t.as_deref().and_then(parse_rfc3339) {
                // Ages are what the computer's clock is good for.
                let right = if v <= sent {
                    s.received.saturating_sub(sent - v)
                } else {
                    s.received.saturating_add(v - sent)
                };
                *t = Some(at(right));
            }
        };
        for t in [&mut claimed.host_name, &mut claimed.serial]
            .into_iter()
            .flatten()
        {
            fix(&mut t.since);
        }
        for a in claimed.adapters.iter_mut().flatten() {
            fix(&mut a.since);
            a.mac.iter_mut().for_each(|m| fix(&mut m.since));
            a.up.iter_mut().for_each(|u| fix(&mut u.since));
            for x in a.addresses.iter_mut().flatten() {
                fix(&mut x.since);
            }
        }
        for r in claimed.resolvers.iter_mut().flatten() {
            fix(&mut r.since);
        }
        if let Some(e) = &mut claimed.encrypted_dns {
            e.os.iter_mut().for_each(|o| fix(&mut o.since));
            for b in e.browsers.iter_mut().flatten() {
                fix(&mut b.since);
            }
        }
    }
    DeviceLinkReport {
        received_at: at(s.received),
        claimed,
        addresses: s
            .addresses
            .into_iter()
            .map(|a| ReportedAddress {
                address: a.address,
                first_reported_at: at(a.first),
                last_reported_at: at(a.last),
            })
            .collect(),
    }
}

#[cfg(test)]
#[path = "report_tests.rs"]
mod tests;
