// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.9a; design `docs/design/cmdb-companion.md` section 3.1) — the normalisers
//! for serials, MACs, FQDNs and status. One library, used by the node and by the companion, so
//! a record from an external system meets exactly the rules a node's record meets.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::lists::{PLACEHOLDER_SERIALS, REFUSED_MAC_PREFIXES};

/// Why a serial was refused (it is then stored as nothing, with `serial_refused` in `attrs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialRefused {
    /// Fewer than 4 characters after normalisation.
    TooShort,
    /// One character repeated (all zeros among them).
    Repeated,
    /// On the placeholder list ([`PLACEHOLDER_SERIALS`]).
    Placeholder,
}

impl fmt::Display for SerialRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooShort => "fewer than 4 characters",
            Self::Repeated => "one character repeated",
            Self::Placeholder => "a placeholder",
        })
    }
}

impl std::error::Error for SerialRefused {}

/// Serials longer than this are cut (the design gives no limit for a serial; the record's other
/// identifiers are at most 255 bytes, and no real serial comes near 64).
pub const SERIAL_MAX: usize = 64;

/// REQ: DSC-918 — a serial: upper case, every character that is not A to Z or 0 to 9 removed;
/// refused when shorter than 4, one character repeated (all zeros included) or a placeholder.
pub fn normalise_serial(raw: &str) -> Result<String, SerialRefused> {
    let s: String = raw
        .chars()
        .map(|c| c.to_ascii_uppercase())
        .filter(char::is_ascii_alphanumeric)
        .take(SERIAL_MAX)
        .collect();
    if s.len() < 4 {
        return Err(SerialRefused::TooShort);
    }
    let first = s.as_bytes()[0];
    if s.bytes().all(|b| b == first) {
        return Err(SerialRefused::Repeated);
    }
    if PLACEHOLDER_SERIALS.contains(&s.as_str()) {
        return Err(SerialRefused::Placeholder);
    }
    Ok(s)
}

/// Why a MAC was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacRefused {
    /// Not 12 hex digits once the separators are removed.
    NotAMac,
    /// `000000000000`.
    AllZeros,
    /// `ffffffffffff`.
    AllOnes,
    /// The multicast (group) bit is set.
    Multicast,
    /// In a VRRP or HSRP virtual range ([`REFUSED_MAC_PREFIXES`]).
    VirtualRouter,
}

impl fmt::Display for MacRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotAMac => "not a MAC address",
            Self::AllZeros => "all zeros",
            Self::AllOnes => "all ones",
            Self::Multicast => "a multicast address",
            Self::VirtualRouter => "a VRRP or HSRP virtual address",
        })
    }
}

impl std::error::Error for MacRefused {}

/// A normalised MAC address, written as 12 lower hex digits with no separators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    /// REQ: DSC-918 — a MAC from any common form (`aa:bb:..`, `aa-bb-..`, `aabb.ccdd.eeff`, bare):
    /// the separators `:`, `-`, `.` and spaces removed, then 12 hex digits; refused when all
    /// zeros, all ones, multicast, or in a VRRP or HSRP virtual range. The locally administered
    /// bit is kept (matching reads it, design section 5.4).
    pub fn normalise(raw: &str) -> Result<Self, MacRefused> {
        let mut hex = [0u8; 12];
        let mut n = 0usize;
        for c in raw.trim().chars() {
            if matches!(c, ':' | '-' | '.' | ' ') {
                continue;
            }
            let d = c.to_digit(16).ok_or(MacRefused::NotAMac)?;
            let slot = hex.get_mut(n).ok_or(MacRefused::NotAMac)?;
            *slot = u8::try_from(d).map_err(|_| MacRefused::NotAMac)?;
            n += 1;
        }
        if n != 12 {
            return Err(MacRefused::NotAMac);
        }
        let mut b = [0u8; 6];
        for (i, o) in b.iter_mut().enumerate() {
            *o = (hex[2 * i] << 4) | hex[2 * i + 1];
        }
        let mac = Self(b);
        if b == [0; 6] {
            return Err(MacRefused::AllZeros);
        }
        if b == [0xff; 6] {
            return Err(MacRefused::AllOnes);
        }
        if b[0] & 0x01 != 0 {
            return Err(MacRefused::Multicast);
        }
        let text = mac.to_string();
        if REFUSED_MAC_PREFIXES.iter().any(|p| text.starts_with(p)) {
            return Err(MacRefused::VirtualRouter);
        }
        Ok(mac)
    }

    /// Whether the locally administered bit is set (a randomised address, ADR-910).
    pub const fn is_locally_administered(self) -> bool {
        self.0[0] & 0x02 != 0
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for Mac {
    type Err = MacRefused;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::normalise(s)
    }
}

impl Serialize for Mac {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Mac {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::normalise(&s).map_err(serde::de::Error::custom)
    }
}

/// Why a name is not an FQDN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FqdnRefused {
    /// Empty, or a label empty, over 63 bytes, or holding a character outside `a-z`, `0-9`, `-`
    /// and `_`, or starting or ending with `-`.
    BadLabel,
    /// IDNA processing failed.
    Idna,
    /// Longer than 253 bytes.
    TooLong,
    /// Fewer than two labels.
    SingleLabel,
    /// A `.local` mDNS name: that is a `name`, not an FQDN.
    MdnsLocal,
    /// An address literal, or a last label of digits only.
    Address,
}

impl fmt::Display for FqdnRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadLabel => "not a valid DNS label",
            Self::Idna => "not a valid internationalized name",
            Self::TooLong => "longer than 253 bytes",
            Self::SingleLabel => "fewer than two labels",
            Self::MdnsLocal => "a .local mDNS name",
            Self::Address => "an address, not a name",
        })
    }
}

impl std::error::Error for FqdnRefused {}

/// The longest FQDN kept, in bytes, without the trailing dot.
pub const FQDN_MAX: usize = 253;

/// REQ: DSC-918 — an FQDN: lower case, IDNA A-labels, the trailing dot removed, at most 253
/// bytes, at least two labels; a `.local` name and an address are refused.
pub fn normalise_fqdn(raw: &str) -> Result<String, FqdnRefused> {
    let t = raw.trim();
    let t = t.strip_suffix('.').unwrap_or(t);
    if t.is_empty() {
        return Err(FqdnRefused::BadLabel);
    }
    if t.parse::<IpAddr>().is_ok() {
        return Err(FqdnRefused::Address);
    }
    let ascii = if t.is_ascii() {
        t.to_ascii_lowercase()
    } else {
        idna::domain_to_ascii(t).map_err(|_| FqdnRefused::Idna)?
    };
    if ascii.len() > FQDN_MAX {
        return Err(FqdnRefused::TooLong);
    }
    let labels: Vec<&str> = ascii.split('.').collect();
    for l in &labels {
        let ok = !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'));
        if !ok {
            return Err(FqdnRefused::BadLabel);
        }
    }
    if labels.len() < 2 {
        return Err(FqdnRefused::SingleLabel);
    }
    let last = labels.last().copied().unwrap_or_default();
    if last == "local" {
        return Err(FqdnRefused::MdnsLocal);
    }
    if last.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FqdnRefused::Address);
    }
    Ok(ascii)
}

/// A record's status (design section 3.1), mapped per source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Status {
    /// `OPERATIONAL`.
    Operational,
    /// `NON_OPERATIONAL`.
    NonOperational,
    /// `UNKNOWN`: the source says nothing either way.
    #[default]
    Unknown,
}

impl Status {
    /// The wire form.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Operational => "OPERATIONAL",
            Self::NonOperational => "NON_OPERATIONAL",
            Self::Unknown => "UNKNOWN",
        }
    }

    /// REQ: DSC-918 — the wire form read back, case and `-` or space for `_` ignored; anything else
    /// is `UNKNOWN` (a status a reader does not know claims nothing).
    pub fn normalise(raw: &str) -> Self {
        let s: String = raw
            .trim()
            .chars()
            .map(|c| match c {
                '-' | ' ' => '_',
                c => c.to_ascii_uppercase(),
            })
            .collect();
        match s.as_str() {
            "OPERATIONAL" => Self::Operational,
            "NON_OPERATIONAL" => Self::NonOperational,
            _ => Self::Unknown,
        }
    }

    /// A UniFi device `state`: 1 (connected) is operational, 0 (disconnected) is not; every other
    /// state (adopting, upgrading, provisioning and the rest) is unknown.
    pub const fn from_unifi_state(state: i64) -> Self {
        match state {
            1 => Self::Operational,
            0 => Self::NonOperational,
            _ => Self::Unknown,
        }
    }

    /// A Home Assistant state: `unavailable` is non-operational; every other state is unknown
    /// (the design names only `unavailable`; the most cautious reading, ADR-1118 note (i)).
    pub fn from_home_assistant(state: &str) -> Self {
        if state.trim().eq_ignore_ascii_case("unavailable") {
            Self::NonOperational
        } else {
            Self::Unknown
        }
    }

    /// A lease with no reachability information.
    pub const fn from_lease() -> Self {
        Self::Unknown
    }

    /// Whether this is `UNKNOWN` (the default, left out of the wire form).
    pub const fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }
}

impl Serialize for Status {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Status {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self::normalise(&String::deserialize(d)?))
    }
}
