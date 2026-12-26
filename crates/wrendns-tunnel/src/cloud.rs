// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-921, CLD-922, CLD-923, CLD-924 (spec/14 §4.6, §6.4 to §6.6, Appendix A; ADR-1174 to
//! ADR-1177) — the frames and signed objects of the feature groups `cloud-view-v1` and
//! `device-keys-v1`: the cluster signing key's pin, the one-way cloud view with its Accepted and
//! switching-off statements, list sources by hash, and device keys.
//!
//! This module holds the wire forms and the checks that the bytes alone allow. The node lists
//! neither group yet, so it sends none of these frames and ignores and counts the ones it gets.

use prost::Message;

use crate::proto::{Body, Fault, is_code, is_id};
use crate::tls::CaKey;

/// The feature group of §4.6, §6.4 and §6.5.
pub const CLOUD_VIEW_V1: &str = "cloud-view-v1";
/// The feature group of §6.6.
pub const DEVICE_KEYS_V1: &str = "device-keys-v1";
/// REQ: CLD-924 (§3, §6.5; ADR-1192 point 8) — the cloud takes the texts of lists from **this tenant**. The
/// broker lists it only to a tenant that the operator of the service cleared.
pub const LIST_TEXT_V1: &str = "list-text-v1";

/// The domains of the cluster signing key's objects (§6.3 "Signing domains").
pub const CLUSTER_KEY_DOMAIN: &str = "wrendns-cluster-key-v1";
pub const VIEW_DOMAIN: &str = "wrendns-cloud-view-v1";
pub const ACCEPTED_DOMAIN: &str = "wrendns-cloud-accepted-v1";
pub const SYNC_DOMAIN: &str = "wrendns-cloud-sync-v1";

/// The blob kinds of §6.4 and §6.5, and the largest object of each.
pub const VIEW_KIND: &str = "cloud_view";
pub const MAX_VIEW_BYTES: usize = 4 << 20;
pub const LIST_KIND: &str = "list_source";
pub const MAX_LIST_BYTES: u64 = 64 << 20;

/// Most device keys a cluster has, in a set and in a view alike (§6.6), and most of one device.
pub const MAX_DEVICE_KEYS: usize = 1024;
pub const MAX_KEYS_PER_DEVICE: usize = 8;
/// Most key statements in one `ClusterKey` (§4.6).
pub const MAX_KEY_STATEMENTS: usize = 8;
/// The layout of [`CloudViewSigned`].
pub const VIEW_FORMAT: u32 = 1;
/// The highest view revision that this build knows (§6.4, ADR-1176 point 14).
pub const VIEW_REVISION: u32 = 1;

// ---- control frames ---------------------------------------------------------------------------

/// Up (36): device keys the broker may pass on, or with `replace_all` the whole set.
#[derive(Clone, PartialEq, Message)]
pub struct DeviceKeyRegistered {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub generation: u64,
    #[prost(uint64, tag = "3")]
    pub seq: u64,
    #[prost(bool, tag = "4")]
    pub replace_all: bool,
    #[prost(message, repeated, tag = "5")]
    pub entries: Vec<DeviceKeyEntry>,
}

/// One key: its ID, and its DoT label (empty for a DoH key).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct DeviceKeyEntry {
    #[prost(bytes = "vec", tag = "1")]
    pub key_id: Vec<u8>,
    #[prost(string, tag = "2")]
    pub dot_label: String,
}

/// Up (37): keys that no longer count, whatever set arrives later.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct DeviceKeyRevoked {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub generation: u64,
    #[prost(uint64, tag = "3")]
    pub seq: u64,
    #[prost(bytes = "vec", repeated, tag = "4")]
    pub key_ids: Vec<Vec<u8>>,
}

/// Down (38): the answer to both.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct DeviceKeyResult {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(string, tag = "2")]
    pub result: String,
    #[prost(string, tag = "3")]
    pub reason: String,
    #[prost(uint64, tag = "4")]
    pub limit_value: u64,
    #[prost(uint64, tag = "5")]
    pub held_generation: u64,
    #[prost(uint64, tag = "6")]
    pub held_seq: u64,
    #[prost(bytes = "vec", repeated, tag = "7")]
    pub revoked_key_ids: Vec<Vec<u8>>,
}

/// Down (52): the cloud asks for a list's source by the hash the current view names.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ListBlobRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub generation: u64,
    #[prost(uint64, tag = "3")]
    pub epoch: u64,
    #[prost(uint64, tag = "4")]
    pub seq: u64,
    #[prost(bytes = "vec", tag = "5")]
    pub source_sha256: Vec<u8>,
}

/// Up (53): the answer; with `list_offered` a `BlobOffer` follows.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ListBlobResult {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub source_sha256: Vec<u8>,
    #[prost(string, tag = "3")]
    pub result: String,
    #[prost(uint32, tag = "4")]
    pub retry_after_s: u32,
}

/// Up (72): the cluster signing key's statements, oldest first.
#[derive(Clone, PartialEq, Message)]
pub struct ClusterKey {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(message, repeated, tag = "2")]
    pub statements: Vec<KeyStatement>,
}

/// One statement: `sig` by the new key, `old_sig` by the key it replaces (empty in a first one).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct KeyStatement {
    #[prost(bytes = "vec", tag = "1")]
    pub signed: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub sig: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub old_sig: Vec<u8>,
}

/// Down (73): the state of the pin.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ClusterKeyResult {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(string, tag = "2")]
    pub result: String,
    #[prost(bytes = "vec", tag = "3")]
    pub pinned_spki_sha256: Vec<u8>,
    /// Only with `key_refused`: `not_primary`, or empty for every other cause.
    #[prost(string, tag = "4")]
    pub reason: String,
}

/// Down (74): what the cloud did with a view, or what it serves.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct CloudViewStatus {
    #[prost(uint64, tag = "1")]
    pub generation: u64,
    #[prost(uint64, tag = "2")]
    pub epoch: u64,
    #[prost(uint64, tag = "3")]
    pub seq: u64,
    #[prost(bytes = "vec", tag = "4")]
    pub view_sha256: Vec<u8>,
    #[prost(string, tag = "5")]
    pub result: String,
    #[prost(string, tag = "6")]
    pub reason: String,
    #[prost(string, tag = "7")]
    pub limit: String,
    #[prost(uint64, tag = "8")]
    pub limit_value: u64,
    #[prost(uint64, tag = "9")]
    pub actual_value: u64,
    #[prost(string, tag = "10")]
    pub detail: String,
    #[prost(uint64, tag = "11")]
    pub held_generation: u64,
    #[prost(uint64, tag = "12")]
    pub held_epoch: u64,
    #[prost(uint64, tag = "13")]
    pub held_seq: u64,
    #[prost(bytes = "vec", repeated, tag = "14")]
    pub revoked_key_ids: Vec<Vec<u8>>,
    /// Unix seconds, with `view_received`: the cloud looks at this view not before then.
    #[prost(uint64, tag = "15")]
    pub judged_after: u64,
}

/// Up (75): every member and the cloud hold this view ([`AcceptedSigned`]).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct AcceptedStatement {
    #[prost(bytes = "vec", tag = "1")]
    pub signed: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub sig: Vec<u8>,
}

/// Up (76): sync is off; delete what is at or below this generation ([`CloudSyncSigned`]).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct CloudSyncOff {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub signed: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub sig: Vec<u8>,
}

/// Down (77): the answer.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct CloudSyncOffResult {
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    #[prost(string, tag = "2")]
    pub result: String,
}

// ---- signed objects ---------------------------------------------------------------------------

/// The bytes inside [`KeyStatement::signed`].
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ClusterKeySigned {
    #[prost(bytes = "vec", tag = "1")]
    pub tenant_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub cluster_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub new_spki: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub old_spki_sha256: Vec<u8>,
    #[prost(uint64, tag = "5")]
    pub issued: u64,
}

/// The bytes inside [`AcceptedStatement::signed`].
#[derive(Clone, PartialEq, Eq, Message)]
pub struct AcceptedSigned {
    #[prost(bytes = "vec", tag = "1")]
    pub tenant_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub cluster_id: Vec<u8>,
    #[prost(uint64, tag = "3")]
    pub generation: u64,
    #[prost(uint64, tag = "4")]
    pub epoch: u64,
    #[prost(uint64, tag = "5")]
    pub seq: u64,
    #[prost(bytes = "vec", tag = "6")]
    pub view_sha256: Vec<u8>,
    #[prost(uint64, tag = "7")]
    pub issued: u64,
}

/// The bytes inside [`CloudSyncOff::signed`].
#[derive(Clone, PartialEq, Eq, Message)]
pub struct CloudSyncSigned {
    #[prost(bytes = "vec", tag = "1")]
    pub tenant_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub cluster_id: Vec<u8>,
    #[prost(uint64, tag = "3")]
    pub generation: u64,
    #[prost(uint64, tag = "4")]
    pub issued: u64,
}

/// The blob `cloud_view`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct CloudView {
    #[prost(bytes = "vec", tag = "1")]
    pub signed: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub sig: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub signer_spki_sha256: Vec<u8>,
}

/// The bytes inside [`CloudView::signed`] (§6.4).
#[derive(Clone, PartialEq, Message)]
pub struct CloudViewSigned {
    #[prost(uint32, tag = "1")]
    pub format: u32,
    #[prost(bytes = "vec", tag = "2")]
    pub tenant_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub cluster_id: Vec<u8>,
    #[prost(uint64, tag = "4")]
    pub generation: u64,
    #[prost(uint64, tag = "5")]
    pub epoch: u64,
    #[prost(uint64, tag = "6")]
    pub seq: u64,
    #[prost(uint64, tag = "7")]
    pub created: u64,
    #[prost(string, tag = "8")]
    pub node_version: String,
    #[prost(string, tag = "9")]
    pub timezone: String,
    /// The privacy level plus 1; see [`privacy_level`].
    #[prost(uint32, tag = "10")]
    pub privacy_level: u32,
    #[prost(bytes = "vec", tag = "11")]
    pub presets_sha256: Vec<u8>,
    #[prost(message, repeated, tag = "12")]
    pub entries: Vec<ViewEntry>,
    #[prost(message, repeated, tag = "13")]
    pub lists: Vec<ViewList>,
    #[prost(message, repeated, tag = "14")]
    pub devices: Vec<ViewDevice>,
    #[prost(message, repeated, tag = "15")]
    pub omitted: Vec<Omitted>,
    #[prost(message, optional, tag = "16")]
    pub events_key: Option<EventsKey>,
    #[prost(message, repeated, tag = "17")]
    pub safe_search: Vec<SafeSearchEngine>,
    #[prost(uint32, tag = "18")]
    pub revision: u32,
}

/// One entry of the policy; `body` is RFC 8785 JSON.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ViewEntry {
    #[prost(string, tag = "1")]
    pub kind: String,
    #[prost(string, tag = "2")]
    pub name: String,
    /// 1 `api`, 2 `file`.
    #[prost(uint32, tag = "3")]
    pub origin: u32,
    #[prost(bytes = "vec", tag = "4")]
    pub body: Vec<u8>,
    #[prost(bytes = "vec", tag = "5")]
    pub body_sha256: Vec<u8>,
}

/// One list, by the hash and size of its uncompressed source text.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ViewList {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub kind: String,
    #[prost(string, tag = "3")]
    pub match_mode: String,
    #[prost(string, tag = "4")]
    pub format: String,
    #[prost(string, tag = "5")]
    pub mode: String,
    #[prost(bytes = "vec", tag = "6")]
    pub source_sha256: Vec<u8>,
    #[prost(uint64, tag = "7")]
    pub size: u64,
}

/// One device that has a key.
#[derive(Clone, PartialEq, Message)]
pub struct ViewDevice {
    #[prost(string, tag = "1")]
    pub device_id: String,
    #[prost(string, repeated, tag = "2")]
    pub groups: Vec<String>,
    #[prost(message, repeated, tag = "3")]
    pub keys: Vec<ViewKey>,
}

/// One key: exactly one of the label and the hash.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ViewKey {
    #[prost(bytes = "vec", tag = "1")]
    pub key_id: Vec<u8>,
    #[prost(string, tag = "2")]
    pub dot_label: String,
    #[prost(bytes = "vec", tag = "3")]
    pub doh_sha256: Vec<u8>,
}

/// What the view leaves out, counted by code.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Omitted {
    #[prost(string, tag = "1")]
    pub kind: String,
    #[prost(string, tag = "2")]
    pub code: String,
    #[prost(uint32, tag = "3")]
    pub count: u32,
    #[prost(string, repeated, tag = "4")]
    pub groups: Vec<String>,
}

/// The key that roaming events are sealed to (§6.7).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct EventsKey {
    #[prost(bytes = "vec", tag = "1")]
    pub key_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub x25519_public: Vec<u8>,
}

/// One engine of the safe-search table.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct SafeSearchEngine {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    pub target: String,
    #[prost(string, tag = "4")]
    pub moderate: String,
    #[prost(string, repeated, tag = "5")]
    pub domains: Vec<String>,
}

// ---- checks -----------------------------------------------------------------------------------

/// Why a signed object is not taken. It never closes the tunnel (§2.4 "Field rules").
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ObjectFault {
    /// The signature fails under this key and domain.
    #[error("bad signature")]
    BadSignature,
    /// It verifies and names another tenant or cluster.
    #[error("another tenant or cluster")]
    WrongIdentity,
    /// A layout or revision that this build does not know.
    #[error("unsupported format")]
    Unsupported,
    #[error("malformed: {0}")]
    Malformed(&'static str),
}

/// What a signature of `domain` is over: `domain || 0x00 || signed`.
#[must_use]
pub fn signing_input(domain: &str, signed: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(domain.len() + 1 + signed.len());
    m.extend_from_slice(domain.as_bytes());
    m.push(0);
    m.extend_from_slice(signed);
    m
}

/// Verifies `sig` over the received bytes, and only then decodes them.
fn open<T: Message + Default>(
    domain: &str,
    key: &CaKey,
    signed: &[u8],
    sig: &[u8],
) -> Result<T, ObjectFault> {
    if !key.verify(&signing_input(domain, signed), sig) {
        return Err(ObjectFault::BadSignature);
    }
    T::decode(signed).map_err(|_| ObjectFault::Malformed("does not decode"))
}

/// The tenant and cluster that an object must name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    pub tenant_id: Vec<u8>,
    pub cluster_id: Vec<u8>,
}

impl Owner {
    fn check(&self, tenant: &[u8], cluster: &[u8]) -> Result<(), ObjectFault> {
        if tenant == self.tenant_id && cluster == self.cluster_id {
            Ok(())
        } else {
            Err(ObjectFault::WrongIdentity)
        }
    }
}

const fn need(ok: bool, what: &'static str) -> Result<(), ObjectFault> {
    if ok {
        Ok(())
    } else {
        Err(ObjectFault::Malformed(what))
    }
}

/// REQ: CLD-922 (§6.4) — opens an Accepted statement.
pub fn open_accepted(
    m: &AcceptedStatement,
    key: &CaKey,
    owner: &Owner,
) -> Result<AcceptedSigned, ObjectFault> {
    let s: AcceptedSigned = open(ACCEPTED_DOMAIN, key, &m.signed, &m.sig)?;
    owner.check(&s.tenant_id, &s.cluster_id)?;
    need(s.generation > 0 && s.seq > 0, "version")?;
    need(s.view_sha256.len() == 32, "view_sha256")?;
    Ok(s)
}

/// REQ: CLD-922 (§6.4) — opens a switching-off statement.
pub fn open_sync_off(
    m: &CloudSyncOff,
    key: &CaKey,
    owner: &Owner,
) -> Result<CloudSyncSigned, ObjectFault> {
    let s: CloudSyncSigned = open(SYNC_DOMAIN, key, &m.signed, &m.sig)?;
    owner.check(&s.tenant_id, &s.cluster_id)?;
    need(s.generation > 0, "generation")?;
    Ok(s)
}

/// REQ: CLD-921 (§4.6) — opens one key statement: `sig` must verify under the new key that it
/// names. `old` is the key it says it replaces: with it, `old_sig` must verify too, and the hash
/// must be that key's. A first statement has neither.
pub fn open_key_statement(
    m: &KeyStatement,
    old: Option<(&CaKey, &[u8; 32])>,
    owner: &Owner,
) -> Result<ClusterKeySigned, ObjectFault> {
    // The verifying key is inside: possession is what this signature proves, not authority.
    let named = ClusterKeySigned::decode(m.signed.as_slice())
        .map_err(|_| ObjectFault::Malformed("does not decode"))?;
    // Ed25519 only: the fixed RFC 8410 prefix and 32 bytes.
    let ed25519 = named.new_spki.len() == 44 && named.new_spki.starts_with(ED25519_SPKI_PREFIX);
    need(ed25519, "new_spki")?;
    let new = CaKey::from_spki(&named.new_spki).map_err(|_| ObjectFault::Malformed("new_spki"))?;
    let s: ClusterKeySigned = open(CLUSTER_KEY_DOMAIN, &new, &m.signed, &m.sig)?;
    owner.check(&s.tenant_id, &s.cluster_id)?;
    match old {
        None => need(
            s.old_spki_sha256.is_empty() && m.old_sig.is_empty(),
            "a first statement names no old key",
        )?,
        Some((key, hash)) => {
            need(s.old_spki_sha256 == hash, "old_spki_sha256")?;
            if !key.verify(&signing_input(CLUSTER_KEY_DOMAIN, &m.signed), &m.old_sig) {
                return Err(ObjectFault::BadSignature);
            }
        }
    }
    Ok(s)
}

impl CloudView {
    /// The blob `cloud_view` as received; [`open_view`] checks it.
    #[must_use]
    pub fn from_blob(bytes: &[u8]) -> Option<Self> {
        Self::decode(bytes).ok()
    }
}

impl ClusterKeySigned {
    /// The bytes to sign and to send.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.encode_to_vec()
    }

    /// What a statement of this node's own says, read without its signatures.
    #[must_use]
    pub fn from_own(signed: &[u8]) -> Option<Self> {
        Self::decode(signed).ok()
    }
}

const ED25519_SPKI_PREFIX: &[u8] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The telemetry privacy level a view states: a missing or unknown value is the strictest, 3.
#[must_use]
pub const fn privacy_level(field: u32) -> u8 {
    match field {
        1 => 0,
        2 => 1,
        3 => 2,
        _ => 3,
    }
}

/// REQ: CLD-922 (§6.4 "Canonical bytes") — the bytes of a view that are signed and that
/// `view_sha256` is over.
#[must_use]
pub fn view_bytes(v: &CloudViewSigned) -> Vec<u8> {
    v.encode_to_vec()
}

/// REQ: CLD-922 (§6.4) — the bytes of one of this module's messages: a signed object's, or a blob's.
#[must_use]
pub fn object_bytes<T: Message>(m: &T) -> Vec<u8> {
    m.encode_to_vec()
}

/// REQ: CLD-922 (§6.4 "Canonical bytes") — RFC 8785: no spaces, members sorted by name. The bodies hold strings, whole numbers, booleans and
/// `null`, for which `serde_json` writes the canonical form itself.
#[must_use]
pub fn canonical_json(v: &serde_json::Value) -> Vec<u8> {
    use serde_json::Value;
    fn write(v: &Value, out: &mut String) {
        match v {
            Value::Object(m) => {
                let mut names: Vec<&String> = m.keys().collect();
                names.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
                out.push('{');
                for (i, n) in names.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&Value::from(n.as_str()).to_string());
                    out.push(':');
                    write(&m[n], out);
                }
                out.push('}');
            }
            Value::Array(a) => {
                out.push('[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write(x, out);
                }
                out.push(']');
            }
            other => out.push_str(&other.to_string()),
        }
    }
    let mut out = String::new();
    write(v, &mut out);
    out.into_bytes()
}

/// A DoT label or DoH key: exactly 26 characters of `a-z` and `2-7` (§6.6).
#[must_use]
pub fn is_device_key(s: &str) -> bool {
    s.len() == 26 && s.bytes().all(|c| matches!(c, b'a'..=b'z' | b'2'..=b'7'))
}

/// Strictly rising: sorted, and nothing twice.
fn rising<'a, T, K: Ord>(items: &'a [T], key: impl Fn(&'a T) -> K) -> bool {
    items.windows(2).all(|w| match w {
        [a, b] => key(a) < key(b),
        _ => true,
    })
}

/// REQ: CLD-922 (§6.4 "Canonical bytes", Appendix A) — opens a cloud view: the signature over the
/// bytes as received, the owner, and every range and order that the table gives. The entries'
/// bodies are checked only against their hash; what is in them is the policy's own check.
pub fn open_view(
    m: &CloudView,
    key: &CaKey,
    owner: &Owner,
) -> Result<CloudViewSigned, ObjectFault> {
    let v: CloudViewSigned = open(VIEW_DOMAIN, key, &m.signed, &m.sig)?;
    if v.format != VIEW_FORMAT {
        return Err(ObjectFault::Unsupported);
    }
    owner.check(&v.tenant_id, &v.cluster_id)?;
    // Before the contents: a later revision may hold kinds and fields that this build would call
    // malformed, or would leave out without a word.
    if v.revision > VIEW_REVISION {
        return Err(ObjectFault::Unsupported);
    }
    check_view(&v)?;
    Ok(v)
}

fn text(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max
}

#[doc(hidden)]
pub fn check_view(v: &CloudViewSigned) -> Result<(), ObjectFault> {
    need(
        v.generation > 0 && v.seq > 0 && v.revision > 0,
        "version or revision",
    )?;
    need(v.node_version.len() <= 64, "node_version")?;
    need(text(&v.timezone, 64), "timezone")?;
    need(matches!(v.presets_sha256.len(), 0 | 32), "presets_sha256")?;

    need(v.entries.len() <= 4096, "entries")?;
    need(
        rising(&v.entries, |e| (e.kind.as_bytes(), e.name.as_bytes())),
        "entries are not in order",
    )?;
    for e in &v.entries {
        let known = ["filter", "group", "rule", "schedule", "special"].contains(&e.kind.as_str());
        need(known && text(&e.name, 256), "entry")?;
        need(matches!(e.origin, 1 | 2), "origin")?;
        need(!e.body.is_empty() && e.body.len() <= 64 << 10, "body")?;
        let sum = ring::digest::digest(&ring::digest::SHA256, &e.body);
        need(e.body_sha256 == sum.as_ref(), "body_sha256")?;
    }

    // What home falls back on when nothing names it: a receiver must not fill in its own defaults.
    for (kind, name) in [
        ("filter", "filter"),
        ("group", "default"),
        ("special", "special"),
    ] {
        let held = v.entries.iter().any(|e| e.kind == kind && e.name == name);
        need(held, "an entry that every view has")?;
    }

    need(v.lists.len() <= 1024, "lists")?;
    need(
        rising(&v.lists, |l| l.name.as_bytes()),
        "lists are not in order",
    )?;
    for l in &v.lists {
        need(text(&l.name, 256), "list name")?;
        need(matches!(l.kind.as_str(), "block" | "allow"), "list kind")?;
        need(
            matches!(l.match_mode.as_str(), "subtree" | "exact"),
            "list match",
        )?;
        need(matches!(l.format.as_str(), "auto" | "rpz"), "list format")?;
        need(matches!(l.mode.as_str(), "enforce" | "shadow"), "list mode")?;
        need(l.source_sha256.len() == 32, "source_sha256")?;
        need(l.size <= MAX_LIST_BYTES, "list size")?;
    }

    need(v.devices.len() <= 1024, "devices")?;
    need(
        rising(&v.devices, |d| d.device_id.as_bytes()),
        "devices are not in order",
    )?;
    let mut keys = std::collections::HashSet::new();
    // A label or a DoH key belongs to one device, or a query would belong to two.
    let mut labels = std::collections::HashSet::new();
    let mut hashes = std::collections::HashSet::new();
    for d in &v.devices {
        need(device_id(&d.device_id), "device_id")?;
        need(
            d.groups.len() <= 64 && d.groups.iter().all(|g| text(g, 256)),
            "device groups",
        )?;
        need(
            (1..=MAX_KEYS_PER_DEVICE).contains(&d.keys.len()),
            "keys of a device",
        )?;
        need(rising(&d.keys, |k| &k.key_id), "keys are not in order")?;
        for k in &d.keys {
            need(is_id(&k.key_id, 16), "key_id")?;
            let one = match (k.dot_label.is_empty(), k.doh_sha256.is_empty()) {
                (false, true) => is_device_key(&k.dot_label),
                (true, false) => k.doh_sha256.len() == 32,
                _ => false,
            };
            need(one, "a key has one of a label and a hash")?;
            need(keys.insert(&k.key_id), "a key ID twice")?;
            need(
                k.dot_label.is_empty() || labels.insert(&k.dot_label),
                "a label twice",
            )?;
            need(
                k.doh_sha256.is_empty() || hashes.insert(&k.doh_sha256),
                "a DoH key twice",
            )?;
        }
    }
    need(keys.len() <= MAX_DEVICE_KEYS, "keys of the cluster")?;

    need(v.omitted.len() <= 256, "omitted")?;
    need(
        rising(&v.omitted, |o| (o.kind.as_bytes(), o.code.as_bytes())),
        "omitted is not in order",
    )?;
    for o in &v.omitted {
        need(
            text(&o.kind, 64) && is_code(&o.code) && o.count > 0 && o.groups.len() <= 64,
            "omitted entry",
        )?;
    }
    if let Some(k) = &v.events_key {
        need(
            is_id(&k.key_id, 8) && k.x25519_public.len() == 32,
            "events_key",
        )?;
    }
    need(v.safe_search.len() <= 64, "safe_search")?;
    need(
        rising(&v.safe_search, |e| e.id.as_bytes()),
        "safe_search is not in order",
    )?;
    for e in &v.safe_search {
        need(
            text(&e.id, 64)
                && e.name.len() <= 64
                && text(&e.target, 253)
                && e.moderate.len() <= 253
                && (1..=256).contains(&e.domains.len())
                && e.domains.iter().all(|d| text(d, 253)),
            "safe_search engine",
        )?;
    }
    Ok(())
}

/// `ci_` or `dev_` and 32 lowercase hexadecimal characters (DSC-919).
fn device_id(s: &str) -> bool {
    s.strip_prefix("ci_")
        .or_else(|| s.strip_prefix("dev_"))
        .is_some_and(|h| h.len() == 32 && h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
}

const fn must(ok: bool, what: &'static str) -> Result<(), Fault> {
    if ok {
        Ok(())
    } else {
        Err(Fault::Protocol(what))
    }
}

fn key_ids(ids: &[Vec<u8>]) -> bool {
    let mut seen = std::collections::HashSet::new();
    ids.len() <= MAX_DEVICE_KEYS && ids.iter().all(|i| is_id(i, 16) && seen.insert(i))
}

/// REQ: CLD-921 to CLD-924 (Appendix A) — the field rules of a control frame of these groups, and
/// (CLD-926) of `hosted-certs-v1`. A frame of another group is not judged here. The length of a signature is left to the signed
/// object's own answer: a signature of another length is one that fails.
pub fn check_cloud_frame(b: &Body) -> Result<(), Fault> {
    match b {
        Body::DeviceKeyRegistered(m) => {
            must(
                is_id(&m.request_id, 16),
                "request_id of DeviceKeyRegistered",
            )?;
            must(
                m.generation > 0 && m.seq > 0,
                "order of DeviceKeyRegistered",
            )?;
            must(
                m.entries.len() <= MAX_DEVICE_KEYS && (m.replace_all || !m.entries.is_empty()),
                "number of entries in DeviceKeyRegistered",
            )?;
            let (mut ids, mut labels) = (
                std::collections::HashSet::new(),
                std::collections::HashSet::new(),
            );
            for e in &m.entries {
                must(
                    is_id(&e.key_id, 16) && ids.insert(&e.key_id),
                    "key_id in DeviceKeyRegistered",
                )?;
                must(
                    e.dot_label.is_empty()
                        || (is_device_key(&e.dot_label) && labels.insert(&e.dot_label)),
                    "dot_label in DeviceKeyRegistered",
                )?;
            }
            Ok(())
        }
        Body::DeviceKeyRevoked(m) => {
            must(is_id(&m.request_id, 16), "request_id of DeviceKeyRevoked")?;
            must(m.generation > 0 && m.seq > 0, "order of DeviceKeyRevoked")?;
            must(
                !m.key_ids.is_empty() && key_ids(&m.key_ids),
                "key_ids of DeviceKeyRevoked",
            )
        }
        Body::DeviceKeyResult(m) => {
            must(is_id(&m.request_id, 16), "request_id of DeviceKeyResult")?;
            must(is_code(&m.result), "result of DeviceKeyResult")?;
            must(
                m.reason.is_empty() || (m.result == "keys_refused" && is_code(&m.reason)),
                "reason of DeviceKeyResult",
            )?;
            must(
                key_ids(&m.revoked_key_ids),
                "revoked_key_ids of DeviceKeyResult",
            )
        }
        Body::ListBlobRequest(m) => {
            must(is_id(&m.request_id, 16), "request_id of ListBlobRequest")?;
            must(m.generation > 0 && m.seq > 0, "view of ListBlobRequest")?;
            must(
                m.source_sha256.len() == 32,
                "source_sha256 of ListBlobRequest",
            )
        }
        Body::ListBlobResult(m) => {
            must(is_id(&m.request_id, 16), "request_id of ListBlobResult")?;
            must(
                m.source_sha256.len() == 32,
                "source_sha256 of ListBlobResult",
            )?;
            must(is_code(&m.result), "result of ListBlobResult")
        }
        Body::ClusterKey(m) => {
            must(is_id(&m.request_id, 16), "request_id of ClusterKey")?;
            must(
                (1..=MAX_KEY_STATEMENTS).contains(&m.statements.len())
                    && m.statements
                        .iter()
                        .all(|s| (1..=512).contains(&s.signed.len())),
                "statements of ClusterKey",
            )
        }
        Body::ClusterKeyResult(m) => {
            must(is_id(&m.request_id, 16), "request_id of ClusterKeyResult")?;
            must(is_code(&m.result), "result of ClusterKeyResult")?;
            must(
                matches!(m.pinned_spki_sha256.len(), 0 | 32),
                "pinned_spki_sha256 of ClusterKeyResult",
            )?;
            must(
                m.reason.is_empty() || (m.result == "key_refused" && is_code(&m.reason)),
                "reason of ClusterKeyResult",
            )
        }
        Body::CloudViewStatus(m) => {
            must(is_code(&m.result), "result of CloudViewStatus")?;
            let sha = if m.result == "view_none" { 0 } else { 32 };
            must(m.view_sha256.len() == sha, "view_sha256 of CloudViewStatus")?;
            must(
                m.reason.is_empty() || (m.result == "view_refused" && is_code(&m.reason)),
                "reason of CloudViewStatus",
            )?;
            must(
                m.limit.is_empty() || (m.reason == "view_limit" && is_code(&m.limit)),
                "limit of CloudViewStatus",
            )?;
            must(m.detail.len() <= 256, "detail of CloudViewStatus")?;
            must(
                m.judged_after == 0 || m.result == "view_received",
                "judged_after of CloudViewStatus",
            )?;
            must(
                key_ids(&m.revoked_key_ids),
                "revoked_key_ids of CloudViewStatus",
            )
        }
        Body::AcceptedStatement(m) => must(
            (1..=256).contains(&m.signed.len()),
            "signed of AcceptedStatement",
        ),
        Body::CloudSyncOff(m) => {
            must(is_id(&m.request_id, 16), "request_id of CloudSyncOff")?;
            must(
                (1..=256).contains(&m.signed.len()),
                "signed of CloudSyncOff",
            )
        }
        Body::CloudSyncOffResult(m) => {
            must(is_id(&m.request_id, 16), "request_id of CloudSyncOffResult")?;
            must(is_code(&m.result), "result of CloudSyncOffResult")
        }
        other => crate::hosted::check_hosted_frame(other),
    }
}
