// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.11b; ADR-1121 points 8 and 12; contract v1,
//! `docs/design/companion-plugins.md` section 7.14.5) - the pairing bundle, the members and the
//! key set, and the merging rules of a refresh.
//!
//! - The key set is built per member: member N's keys are those in N's own answer, else those of
//!   N's last answer or of the bundle. A key another member reports for N is never used, so one
//!   member cannot add a key for another.
//! - An answer counts only if its `node` is a member and is in its own `members`. The member list
//!   changes only when a majority of the current members answer with the same list (sorted by
//!   node); a removed member's keys leave the set at once.
//! - A key's `kid` must be the first 16 bytes, base64url, of SHA-256 of its raw key; a key that
//!   is not is dropped. At most 3 keys a member, 32 members, 4 `api` addresses and 2 pins each.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};

use super::ticket::VerifyKey;

pub const MAX_MEMBERS: usize = 32;
pub const MAX_KEYS_PER_MEMBER: usize = 3;
pub const MAX_API_PER_MEMBER: usize = 4;
pub const MAX_PINS_PER_MEMBER: usize = 2;
/// The companion id this program is registered under (ADR-1121's `cmdb` entry, T31.24).
pub const COMPANION_ID: &str = "cmdb";

/// One JWK as the node publishes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
    pub kid: String,
    #[serde(default)]
    pub alg: String,
    #[serde(rename = "use", default)]
    pub key_use: String,
    pub node: String,
    #[serde(default)]
    pub status: String,
}

/// A member of the cluster.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Member {
    pub node: String,
    pub api: Vec<String>,
    pub tls_pins: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwks {
    #[serde(default)]
    pub keys: Vec<Jwk>,
}

/// The pairing bundle of section 7.14.5 (the fields this program uses; others are ignored).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bundle {
    pub schema: String,
    pub contract: u32,
    pub companion_id: String,
    #[serde(default)]
    pub label: String,
    pub issuer: String,
    pub token: String,
    pub upstream: String,
    pub members: Vec<Member>,
    #[serde(default)]
    pub jwks: Jwks,
    #[serde(default)]
    pub frame_origins: Vec<String>,
    #[serde(default)]
    pub launch_origins: Vec<String>,
}

impl std::fmt::Debug for Bundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The token is a secret: never printed.
        f.debug_struct("Bundle")
            .field("companion_id", &self.companion_id)
            .field("issuer", &self.issuer)
            .field("upstream", &self.upstream)
            .field("members", &self.members.len())
            .finish_non_exhaustive()
    }
}

/// The answer of `GET /api/v1/companions/self/keys`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct KeysAnswer {
    pub schema: String,
    pub node: String,
    pub keys: Vec<Jwk>,
    pub members: Vec<Member>,
}

fn node_ok(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 63
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !n.starts_with('-')
}

/// An origin as section 7.14.1 has it: `https://` and a lower-case host, `:port` only when not
/// 443, no path. (`http://` is accepted only in a development build, for tests.)
pub fn origin_ok(o: &str) -> bool {
    let rest = o.strip_prefix("https://").or_else(|| {
        crate::config::dev_signin_allowed(!cfg!(debug_assertions))
            .then(|| o.strip_prefix("http://"))
            .flatten()
    });
    let Some(rest) = rest else { return false };
    !rest.is_empty()
        && rest.len() <= 255
        && !rest.ends_with(":443")
        && rest
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.:[]".contains(&b))
}

fn pin_ok(p: &str) -> bool {
    p == "webpki"
        || p.strip_prefix("spki_sha256:").is_some_and(|h| {
            h.len() == 43
                && h.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

impl Member {
    /// Whether the member is well formed and within the limits.
    pub fn ok(&self) -> bool {
        node_ok(&self.node)
            && !self.api.is_empty()
            && self.api.len() <= MAX_API_PER_MEMBER
            && self.api.iter().all(|a| origin_ok(a))
            && !self.tls_pins.is_empty()
            && self.tls_pins.len() <= MAX_PINS_PER_MEMBER
            && self.tls_pins.iter().all(|p| pin_ok(p))
    }
}

/// The `kid` of a raw key: the first 16 bytes of its SHA-256, base64url.
pub fn kid_of(raw: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(&digest(&SHA256, raw).as_ref()[..16])
}

/// A JWK's raw key, when it is an Ed25519 signing key whose `kid` is its own.
pub fn key_of(j: &Jwk) -> Option<[u8; 32]> {
    if j.kty != "OKP" || j.crv != "Ed25519" || (!j.alg.is_empty() && j.alg != "EdDSA") {
        return None;
    }
    if !j.key_use.is_empty() && j.key_use != "sig" {
        return None;
    }
    let raw: [u8; 32] = URL_SAFE_NO_PAD.decode(&j.x).ok()?.try_into().ok()?;
    (kid_of(&raw) == j.kid && node_ok(&j.node)).then_some(raw)
}

/// The members and the key set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeySet {
    pub members: Vec<Member>,
    /// node -> its keys (from its own answer, or the bundle).
    pub keys: BTreeMap<String, Vec<Jwk>>,
}

impl KeySet {
    /// The set a bundle starts with.
    pub fn from_bundle(b: &Bundle) -> Self {
        let mut s = Self {
            members: b
                .members
                .iter()
                .filter(|m| m.ok())
                .take(MAX_MEMBERS)
                .cloned()
                .collect(),
            keys: BTreeMap::new(),
        };
        s.members.sort();
        let names = s.member_names();
        for j in &b.jwks.keys {
            if names.contains(&j.node) && key_of(j).is_some() {
                let v = s.keys.entry(j.node.clone()).or_default();
                if v.len() < MAX_KEYS_PER_MEMBER {
                    v.push(j.clone());
                }
            }
        }
        s
    }

    /// The names of the members.
    pub fn member_names(&self) -> BTreeSet<String> {
        self.members.iter().map(|m| m.node.clone()).collect()
    }

    /// The key a `kid` names, with its node; only a current member's.
    pub fn find(&self, kid: &str) -> Option<VerifyKey> {
        let names = self.member_names();
        self.keys
            .iter()
            .filter(|(n, _)| names.contains(*n))
            .flat_map(|(n, v)| v.iter().map(move |j| (n, j)))
            .find(|(_, j)| j.kid == kid)
            .and_then(|(n, j)| {
                key_of(j).map(|public| VerifyKey {
                    node: n.clone(),
                    public,
                })
            })
    }

    /// Merges the answers of one refresh (`(asked member, answer)`; a member that did not answer
    /// is absent). Whether anything changed.
    pub fn merge(&mut self, answers: &[(String, KeysAnswer)]) -> bool {
        let before = self.clone();
        let names = self.member_names();
        let mut lists: Vec<Vec<Member>> = Vec::new();
        for (asked, a) in answers {
            // An answer counts only from a member we asked, naming itself, listed in its own
            // members.
            if a.node != *asked
                || !names.contains(&a.node)
                || !a.members.iter().any(|m| m.node == a.node)
                || a.members.len() > MAX_MEMBERS
            {
                continue;
            }
            let own: Vec<Jwk> = a
                .keys
                .iter()
                .filter(|j| j.node == a.node && key_of(j).is_some())
                .take(MAX_KEYS_PER_MEMBER)
                .cloned()
                .collect();
            self.keys.insert(a.node.clone(), own);
            if a.members.iter().all(Member::ok) {
                let mut l = a.members.clone();
                l.sort();
                lists.push(l);
            }
        }
        // The member list: a majority of the current members name the same one.
        let need = names.len() / 2 + 1;
        let mut tally: BTreeMap<&Vec<Member>, usize> = BTreeMap::new();
        for l in &lists {
            *tally.entry(l).or_default() += 1;
        }
        if let Some((l, _)) = tally.into_iter().find(|(_, n)| *n >= need)
            && *l != self.members
        {
            self.members.clone_from(l);
        }
        let now_names = self.member_names();
        self.keys.retain(|n, _| now_names.contains(n));
        *self != before
    }
}
