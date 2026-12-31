// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917 (ADR-1237; design `docs/design/companion-own-names.md` sections 2 and 6) - what a companion
//! proves: the code that both sides compute at the approval, and the signature of each call.
//!
//! Every text that is hashed or signed begins with its own purpose, and each part of it has its length
//! before it (4 octets, big endian), so no two different inputs make the same octets. The contract's
//! test vectors (`docs/companions/vectors/name-grant-vectors.json`) are checked here.

use std::net::IpAddr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{SHA256, digest};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

use crate::problem::{Code, Problem};

/// The header of a signed call.
pub const HEADER: &str = "x-wrendns-name-grant";
const COMMIT: &[u8] = b"wrendns-names-commit/1";
const CODE: &[u8] = b"wrendns-names-code/1";
const CALL: &[u8] = b"wrendns-names-call/1";
const KEY: &[u8] = b"wrendns-names-key/1";
/// Crockford's base32: no I, L, O or U.
const BASE32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// The characters of a code, without the hyphen.
pub const CODE_CHARS: usize = 8;

/// `N` octets from base64url without padding.
#[must_use]
pub fn octets<const N: usize>(text: &str) -> Option<[u8; N]> {
    URL_SAFE_NO_PAD.decode(text).ok()?.try_into().ok()
}

#[must_use]
pub fn text(octets: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(octets)
}

fn message(purpose: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut out = purpose.to_vec();
    for p in parts {
        // A part is a few KiB at most.
        out.extend_from_slice(&u32::try_from(p.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(p);
    }
    out
}

/// What the companion sends before it knows the node's nonce, so that neither side can search for a
/// code: SHA-256 of the purpose and its own nonce.
#[must_use]
pub fn commit(nonce_c: &[u8; 32]) -> [u8; 32] {
    let mut all = COMMIT.to_vec();
    all.extend_from_slice(nonce_c);
    sha256(&all)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(digest(&SHA256, bytes).as_ref());
    out
}

/// What both sides put into the code. Each uses what it saw itself: the companion the key of the
/// certificate it was shown and the address it stated, the node its own key and the address that
/// the connection came from.
#[derive(Debug, Clone, Copy)]
pub struct CodeParts<'a> {
    pub issuer: &'a str,
    /// SHA-256 of the SPKI of the node's certificate.
    pub node_spki: &'a [u8; 32],
    pub public_key: &'a [u8; 32],
    pub id: &'a str,
    pub label: &'a str,
    pub address: IpAddr,
    pub nonce_c: &'a [u8; 32],
    pub nonce_n: &'a [u8; 32],
}

/// The code, as `K7QD9MXA`: 40 bits.
#[must_use]
pub fn code(p: &CodeParts<'_>) -> String {
    let address = p.address.to_canonical().to_string();
    let hash = sha256(&message(
        CODE,
        &[
            p.issuer.as_bytes(),
            p.node_spki,
            p.public_key,
            p.id.as_bytes(),
            p.label.as_bytes(),
            address.as_bytes(),
            p.nonce_c,
            p.nonce_n,
        ],
    ));
    let bits = hash
        .iter()
        .take(5)
        .fold(0_u64, |n, b| (n << 8) | u64::from(*b));
    (0..CODE_CHARS)
        .rev()
        .map(|i| char::from(BASE32[usize::try_from((bits >> (5 * i)) & 31).unwrap_or(0)]))
        .collect()
}

/// A typed code in the form of [`code`]: hyphens and spaces go, and the letters that Crockford's alphabet
/// leaves out are read as the digits they look like. `None`: this is no code.
#[must_use]
pub fn typed_code(typed: &str) -> Option<String> {
    let out: String = typed
        .chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        })
        .collect();
    (out.len() == CODE_CHARS && out.bytes().all(|b| BASE32.contains(&b))).then_some(out)
}

/// The header of a signed call. All of it is signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedHeader {
    /// The companion's ID.
    pub id: String,
    /// The address that the companion is reached at, as it states it: the one it calls from, unless an
    /// administrator confirmed two (ADR-1243).
    pub address: IpAddr,
    /// The MAC of its interface: a claim.
    pub mac: Option<String>,
    /// The time in milliseconds, always higher than in the call before.
    pub counter: u64,
    /// A random value that each start of the companion makes.
    pub instance: String,
    /// Ed25519, base64url.
    pub signature: String,
}

/// `aa:bb:cc:dd:ee:ff`, lowercase.
#[must_use]
pub fn is_mac(s: &str) -> bool {
    s.len() == 17
        && s.bytes().enumerate().all(|(i, b)| {
            if i % 3 == 2 {
                b == b':'
            } else {
                matches!(b, b'0'..=b'9' | b'a'..=b'f')
            }
        })
}

fn bad_header(what: &str) -> Problem {
    Problem::new(
        Code::Unauthorized,
        format!("the X-Wrendns-Name-Grant header doesn't read: {what}"),
    )
}

impl SignedHeader {
    /// Reads `id=…;address=…;mac=…;counter=…;instance=…;sig=…`: each once, `mac` may be left out, nothing
    /// else.
    ///
    /// # Errors
    /// 401 with what is wrong.
    pub fn parse(value: &str) -> Result<Self, Problem> {
        const NAMES: [&str; 6] = ["id", "address", "mac", "counter", "instance", "sig"];
        if value.len() > 512 {
            return Err(bad_header("it is too long"));
        }
        let mut got: [Option<&str>; 6] = [None; 6];
        for part in value.split(';') {
            let (k, v) = part
                .trim()
                .split_once('=')
                .ok_or_else(|| bad_header("a part without `=`"))?;
            let at = NAMES
                .iter()
                .position(|n| *n == k)
                .ok_or_else(|| bad_header("an unknown part"))?;
            if got[at].replace(v).is_some() {
                return Err(bad_header("a part that is there twice"));
            }
        }
        let [id, address, mac, counter, instance, sig] = got;
        let need = |v: Option<&str>, what: &str| {
            v.filter(|v| !v.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| bad_header(&format!("`{what}` is missing")))
        };
        let instance = need(instance, "instance")?;
        if instance.len() < 16
            || instance.len() > 64
            || !instance
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(bad_header(
                "`instance` is 16 to 64 letters, digits, - and _",
            ));
        }
        if mac.is_some_and(|m| !is_mac(m)) {
            return Err(bad_header("`mac` is like 02:00:5e:10:00:01, in lowercase"));
        }
        // One text for one address, because the text is signed.
        let address = need(address, "address")?;
        let ip: IpAddr = address
            .parse()
            .map_err(|_| bad_header("`address` is no IP address"))?;
        if ip.to_canonical().to_string() != address {
            return Err(bad_header("`address` isn't in its shortest form"));
        }
        let counter_text = need(counter, "counter")?;
        let counter: u64 = counter_text
            .parse()
            .ok()
            .filter(|n: &u64| n.to_string() == counter_text)
            .ok_or_else(|| bad_header("`counter` is no number"))?;
        Ok(Self {
            id: need(id, "id")?,
            address: ip,
            mac: mac.map(str::to_owned),
            counter,
            instance,
            signature: need(sig, "sig")?,
        })
    }

    /// The octets that the companion signs for `method`, `path` (without a query) and `body`.
    #[must_use]
    pub fn message(&self, method: &str, path: &str, body: &[u8], issuer: &str) -> Vec<u8> {
        message(
            CALL,
            &[
                method.as_bytes(),
                path.as_bytes(),
                &sha256(body),
                issuer.as_bytes(),
                self.id.as_bytes(),
                self.address.to_string().as_bytes(),
                self.mac.as_deref().unwrap_or_default().as_bytes(),
                self.counter.to_string().as_bytes(),
                self.instance.as_bytes(),
            ],
        )
    }
}

/// Whether `signature` is the holder's of `public_key` for `message` (both base64url).
#[must_use]
pub fn verified(public_key: &str, message: &[u8], signature: &str) -> bool {
    let (Some(key), Some(sig)) = (octets::<32>(public_key), octets::<64>(signature)) else {
        return false;
    };
    UnparsedPublicKey::new(&ED25519, key)
        .verify(message, &sig)
        .is_ok()
}

/// What a new key signs, to show that the companion has it.
#[must_use]
pub fn new_key_message(issuer: &str, id: &str, new_key: &str, counter: u64) -> Vec<u8> {
    message(
        KEY,
        &[
            issuer.as_bytes(),
            id.as_bytes(),
            new_key.as_bytes(),
            counter.to_string().as_bytes(),
        ],
    )
}

#[cfg(test)]
#[path = "proof_tests.rs"]
mod tests;
