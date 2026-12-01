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
    /// Longer than [`SERIAL_MAX`] characters after normalisation (refused, not cut, so two
    /// serials never become one by cutting).
    TooLong,
}

impl fmt::Display for SerialRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooShort => "fewer than 4 characters",
            Self::Repeated => "one character repeated",
            Self::Placeholder => "a placeholder",
            Self::TooLong => "longer than 64 characters",
        })
    }
}

impl std::error::Error for SerialRefused {}

/// Serials longer than this, after normalisation, are refused (the design gives no limit for a
/// serial; no real serial comes near 64). Refused rather than cut, so two serials that differ
/// only past the limit never become one (T31.9a review, ADR-1118 note (j)).
pub const SERIAL_MAX: usize = 64;

/// REQ: DSC-918 — a serial: upper case, every character that is not A to Z or 0 to 9 removed;
/// refused when shorter than 4, longer than [`SERIAL_MAX`], one character repeated (all zeros
/// included) or a placeholder.
pub fn normalise_serial(raw: &str) -> Result<String, SerialRefused> {
    let s: String = raw
        .chars()
        .map(|c| c.to_ascii_uppercase())
        .filter(char::is_ascii_alphanumeric)
        .take(SERIAL_MAX + 1)
        .collect();
    if s.len() > SERIAL_MAX {
        return Err(SerialRefused::TooLong);
    }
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
        Self(b).check()
    }

    /// REQ: DSC-918 — the refusal rules of [`Mac::normalise`] applied to a `Mac` already built
    /// (a producer may build one directly; `finish()` checks it with this).
    pub fn check(self) -> Result<Self, MacRefused> {
        let b = self.0;
        if b == [0; 6] {
            return Err(MacRefused::AllZeros);
        }
        if b == [0xff; 6] {
            return Err(MacRefused::AllOnes);
        }
        if b[0] & 0x01 != 0 {
            return Err(MacRefused::Multicast);
        }
        let text = self.to_string();
        if REFUSED_MAC_PREFIXES.iter().any(|p| text.starts_with(p)) {
            return Err(MacRefused::VirtualRouter);
        }
        Ok(self)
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
    /// IDNA processing failed, or an `xn--` label is not valid Punycode.
    Idna,
    /// Longer than 253 bytes, or the input longer than [`FQDN_INPUT_MAX`] bytes.
    TooLong,
    /// Fewer than two labels.
    SingleLabel,
    /// A `.local` mDNS name: that is a `name`, not an FQDN.
    MdnsLocal,
    /// An address literal, or a last label of digits only or of `0x` and hex digits.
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

/// An input longer than this, in bytes, is refused before any work (no name of at most
/// [`FQDN_MAX`] bytes as A-labels is longer than this as U-labels in practice; the bound keeps
/// IDNA's work small, T31.9a review).
pub const FQDN_INPUT_MAX: usize = 1024;

/// REQ: DSC-918 — an FQDN: lower case, IDNA A-labels, the trailing dot removed, at most 253
/// bytes, at least two labels; a `.local` name and an address (a literal, or a last label of
/// digits or of `0x` and hex digits) are refused. An input over [`FQDN_INPUT_MAX`] bytes is
/// refused first, and an ASCII name with an `xn--` label goes through IDNA as a non-ASCII name
/// does, so both meet the same rules.
pub fn normalise_fqdn(raw: &str) -> Result<String, FqdnRefused> {
    if raw.len() > FQDN_INPUT_MAX {
        return Err(FqdnRefused::TooLong);
    }
    let t = raw.trim();
    let t = t.strip_suffix('.').unwrap_or(t);
    if t.is_empty() {
        return Err(FqdnRefused::BadLabel);
    }
    if t.parse::<IpAddr>().is_ok() {
        return Err(FqdnRefused::Address);
    }
    let ascii = if t.is_ascii() {
        let lower = t.to_ascii_lowercase();
        if lower.split('.').any(|l| l.starts_with("xn--")) {
            let checked = idna::domain_to_ascii(&lower).map_err(|_| FqdnRefused::Idna)?;
            if checked != lower {
                return Err(FqdnRefused::Idna);
            }
        }
        lower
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
    let hex_number = last
        .strip_prefix("0x")
        .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
    if last.bytes().all(|b| b.is_ascii_digit()) || hex_number {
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
