// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-923, FLT-006, DNS-901 (T36.8a, spec/14 §6.6, ADR-1177) - a roaming device's keys as the
//! configuration in force holds them: a DoH key as the SHA-256 of its 26 characters, a DoT label as
//! it is (it is sent in clear). Each has a key ID that means nothing else and is never used again.

/// The characters of a DoH key and of a DoT label: 26 of `a-z` and `2-7`, 130 random bits.
pub const KEY_CHARS: usize = 26;
/// The most keys of one device.
pub const MAX_KEYS_PER_DEVICE: usize = 8;
/// The most keys of a cluster.
pub const MAX_KEYS: usize = 1024;

/// What a device presents. No `Debug` output holds either value.
#[derive(Clone, PartialEq, Eq)]
pub enum KeySecret {
    /// The DNS label before the server's name (DoT and DoQ).
    Label(Box<str>),
    /// The SHA-256 of the key in the DoH path.
    DohSha256([u8; 32]),
}

impl std::fmt::Debug for KeySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Label(_) => "Label(..)",
            Self::DohSha256(_) => "DohSha256(..)",
        })
    }
}

/// One key of a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceKey {
    pub key_id: [u8; 16],
    /// The device's registry ID (`[[client]] id`).
    pub device: Box<str>,
    pub secret: KeySecret,
    /// When it was made (Unix seconds).
    pub created: u64,
    /// After a rotation: the Unix second from which the old value is refused. 0: no end.
    pub until: u64,
}

/// Whether `s` has the form of a DoH key and of a DoT label.
#[must_use]
pub fn is_key(s: &str) -> bool {
    s.len() == KEY_CHARS && s.bytes().all(|c| matches!(c, b'a'..=b'z' | b'2'..=b'7'))
}
