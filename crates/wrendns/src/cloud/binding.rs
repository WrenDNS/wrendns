// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-902 (T36.5; spec/14 §4.4 "Storing, and what follows"; ADR-1120 points 3 and 5) — the
//! member's copy of the cluster's cloud state, `<data_dir>/cloud/binding.json`.
//!
//! OWNER DECISION 2026-11-28: the cluster's cloud binding is cluster state held by the primary,
//! outside the configuration manifest. "The cloud state is not configuration: it is held by the
//! primary, the only node that writes it, replicated to the full members over the cluster channel
//! outside the configuration manifest, and kept by each full member as a copy in its
//! `<data_dir>/cloud/`" (spec/14 §4.4). So this module only describes the state and the file; a
//! copy is written from a state the caller hands in (the primary's own commit, or what the primary
//! sent), never made up here. The tunnel CA pins are not part of it: they stay node-local in
//! `tunnel-ca.json`.

use serde::{Deserialize, Serialize};

/// The one format number of `binding.json` (ADR-1120 point 3: `{"format": 1, "epoch", "seq",
/// "state": {...}}`).
pub(crate) const FILE_FORMAT: u32 = 1;

/// The fields of the success answer's `binding` object that the node keeps (spec/14 §4.4 "The
/// success answer"; the pins go to `tunnel-ca.json`, not here).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LinkBinding {
    /// The tenant ID, 32 lowercase hexadecimal characters.
    pub tenant_id: String,
    pub slug: String,
    /// The tenant-name suffix (`wrendns.net` in production).
    pub suffix: String,
    /// `tunnel.<suffix>`.
    pub tunnel_host: String,
    /// The hosted issuer's URL.
    pub issuer_url: String,
}

impl LinkBinding {
    /// Check 2 of spec/14 §4.4 "What the node checks before it stores anything": the tenant ID,
    /// the slug (only its syntax, by [`slug_syntax_ok`], which holds the sentence of check 2 and
    /// ADR-1050 point 3, ADR-1064 point 2), the suffix, `tunnel_host` equal to `tunnel.<suffix>`
    /// (ASCII case-insensitive) and the issuer URL.
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if !hex_id(&self.tenant_id, 32) {
            return Err("malformed tenant ID");
        }
        if !slug_syntax_ok(&self.slug) {
            return Err("slug outside the slug rules");
        }
        if !host_name(&self.suffix) {
            return Err("malformed suffix");
        }
        let expected = format!("tunnel.{}", self.suffix);
        if !self.tunnel_host.eq_ignore_ascii_case(&expected) {
            return Err("tunnel host is not tunnel.<suffix>");
        }
        if !https_url(&self.issuer_url, 512) {
            return Err("issuer URL is not an https URL");
        }
        Ok(())
    }
}

/// The slug rules a node can check, "**the syntax only**" (spec/14 §4.4 check 2; ADR-1120 points 11
/// and 13 (b)): "`a` to `z`, `0` to `9` and hyphen, 6 to 32 bytes, no hyphen first or last, since a
/// slug is a DNS label (RFC 1035 §2.3.1), not ending in `-dev`, and "no `xn--`", which the node
/// reads strictly as no `xn--` anywhere in the slug, not only as a prefix [...] not ending in
/// `-dns`". Whether the slug exists, is free or is this cluster's own is the portal's and the
/// stored binding's: this function never decides it.
pub(crate) fn slug_syntax_ok(slug: &str) -> bool {
    (6..=32).contains(&slug.len())
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !slug.starts_with('-')
        && !slug.ends_with('-')
        && !slug.ends_with("-dev")
        && !slug.ends_with("-dns")
        && !slug.contains("xn--")
}

/// Lowercase hexadecimal of exactly `len` characters, not all zero (spec/14 §0: an identifier whose
/// bytes are all zero is malformed).
pub(crate) fn hex_id(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && s.bytes().any(|b| b != b'0')
}

/// A host name of at most 253 bytes made of letter-digit-hyphen labels (a label is 1 to 63 bytes
/// and does not start or end with a hyphen).
pub(crate) fn host_name(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}

/// An absolute `https` URL with a host name of at most `max` bytes in all.
pub(crate) fn https_url(u: &str, max: usize) -> bool {
    u.len() <= max
        && u.strip_prefix("https://").is_some_and(|r| {
            let authority = r.split(['/', '?', '#']).next().unwrap_or("");
            !authority.is_empty()
                && !authority.contains('@')
                && host_name(authority.rsplit_once(':').map_or(authority, |(h, _)| h))
                && !r.contains(char::is_whitespace)
        })
}

/// The built-in production base address of the portal (spec/14 §4.4 "The portal's address").
pub(crate) const BUILTIN_PORTAL_BASE: &str = "https://dns.wrendns.com/link/v1/";

/// A base address of the portal, the built-in one or a staging override, "held to exactly these
/// rules" (spec/14 §4.4 "The portal's address"; ADR-1120 point 13 (f)): "an absolute `https` URL
/// whose host is a host name, never an IP address literal (an IPv4 address or a bracketed IPv6
/// address is refused), with no user information, query or fragment, at most 256 bytes, whose path
/// ends with `/`".
pub(crate) fn portal_base_ok(u: &str) -> bool {
    if !(https_url(u, 256) && !u.contains(['?', '#']) && u.ends_with('/')) {
        return false;
    }
    let Some(rest) = u.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    // A bracketed IPv6 literal is refused outright. An IPv4 literal is four dotted numbers, which
    // is a valid letter-digit-hyphen name, so it is refused by its shape: the last label of a host
    // name is never all digits (RFC 3696 section 2).
    let host = authority.rsplit_once(':').map_or(authority, |(h, _)| h);
    !authority.contains(['[', ']'])
        && host.rsplit('.').next().is_some_and(|l| {
            // The WHATWG "ends in a number" rule: all digits, or `0x` and hex digits.
            let hex = l
                .strip_prefix("0x")
                .or_else(|| l.strip_prefix("0X"))
                .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
            !(l.bytes().all(|b| b.is_ascii_digit()) || hex)
        })
}

/// The latest answer to a removal the primary reported (spec/14 §4.5 `MemberRemovedResult`; §11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RemovalAnswer {
    RemovalApplied,
    RemovalHeld,
    RemovalRefused,
    RemovalUnknown,
    StoreUnavailable,
}

/// A removal the primary has sent, with the latest answer: "`removals`, each `{node_id,
/// latest_answer}`, where `latest_answer` is one of `spec/14` §9's `MemberRemovedResult` results or
/// empty while none has come (the request ID is not replicated)" (ADR-1120 point 13 (a)).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Removal {
    /// The removed member's node ID.
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_answer: Option<RemovalAnswer>,
}

/// The answer code of a `NodeNamesResult` (ADR-1120 point 10): `names_recorded` with one result per
/// entry, `names_refused`, `names_stale` or `store_unavailable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum NamesCode {
    NamesRecorded,
    NamesRefused,
    NamesStale,
    StoreUnavailable,
}

/// One entry's result in a `names_recorded` answer: spec/14 Appendix A `NodeNameResult` field 2
/// (`name_applied`, `name_invalid`, `name_reserved`, `name_taken`, `name_unknown` or
/// `name_removed` [ADR-1117 p70]; "an unknown code is shown as "unknown (<code>)"") and §11. A code
/// this build does not know is kept as it came, so a newer primary's file still parses (ADR-1120
/// p3, p13 (a)).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub(crate) enum NameEntryResult {
    Applied,
    Invalid,
    Reserved,
    Taken,
    Unknown,
    /// The register's entry is `denied` ("removed in the cloud"); terminal, not re-sent.
    Removed,
    /// Any other code, as received.
    Other(String),
}

impl From<String> for NameEntryResult {
    fn from(s: String) -> Self {
        match s.as_str() {
            "name_applied" => Self::Applied,
            "name_invalid" => Self::Invalid,
            "name_reserved" => Self::Reserved,
            "name_taken" => Self::Taken,
            "name_unknown" => Self::Unknown,
            "name_removed" => Self::Removed,
            _ => Self::Other(s),
        }
    }
}

impl From<NameEntryResult> for String {
    fn from(r: NameEntryResult) -> Self {
        match r {
            NameEntryResult::Applied => "name_applied".into(),
            NameEntryResult::Invalid => "name_invalid".into(),
            NameEntryResult::Reserved => "name_reserved".into(),
            NameEntryResult::Taken => "name_taken".into(),
            NameEntryResult::Unknown => "name_unknown".into(),
            NameEntryResult::Removed => "name_removed".into(),
            NameEntryResult::Other(c) => c,
        }
    }
}

impl std::fmt::Display for NameEntryResult {
    /// The panel's text: an unknown code is shown as "unknown (<code>)".
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Applied => f.write_str("name_applied"),
            Self::Invalid => f.write_str("name_invalid"),
            Self::Reserved => f.write_str("name_reserved"),
            Self::Taken => f.write_str("name_taken"),
            Self::Unknown => f.write_str("name_unknown"),
            Self::Removed => f.write_str("name_removed"),
            Self::Other(c) => write!(f, "unknown ({})", super::link::shown(c)),
        }
    }
}

/// The latest `NodeNamesResult`: its code and the result per node, for every member's panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct NamesResult {
    pub code: NamesCode,
    #[serde(default)]
    pub entries: Vec<(String, NameEntryResult)>,
}

/// The most entries a `NodeNames` set carries (ADR-1120 point 10).
pub(crate) const MAX_NAME_ENTRIES: usize = 64;

/// REQ: CLD-921 (spec/14 §4.6; ADR-1175 point 3) — one statement of a rotation of the cluster
/// signing key, as it goes into `ClusterKey`: each part in base64. It is public data, kept in the
/// cloud state so that a promoted primary has it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StoredKeyStatement {
    pub signed: String,
    pub sig: String,
    pub old_sig: String,
}

/// REQ: CLD-921 (spec/14 §4.6) — the cloud's latest answer about the cluster signing key, for every
/// member's panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ClusterKeyState {
    /// `ClusterKeyResult.result` as it came; a code this build does not know is kept.
    pub result: String,
    /// `ClusterKeyResult.reason`, if it had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The fingerprint of the key that the cloud holds as this cluster's pin, if it holds one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned: Option<String>,
}

/// REQ: CLD-923 (spec/14 §6.6) — the device keys at the broker: the order of the set last told, what
/// it was of, and the broker's answer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct KeySetState {
    pub generation: u64,
    /// The set's number. The revocation told with it has the one before.
    pub seq: u64,
    /// SHA-256 of what was told, to see a change.
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The cloud's own generation, from its last answer.
    #[serde(default)]
    pub held_generation: u64,
    /// Keys that the cloud left out of the set, because they were revoked once (after a restore from
    /// a backup): key IDs in hexadecimal.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_in_cloud: Vec<String>,
}

/// REQ: CLD-922 (spec/14 §6.4) — one cloud view as it was made: its place in the order and what it is
/// of. A version of the cluster is told with one content only, so a view that goes again has the
/// same bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ViewMark {
    pub generation: u64,
    pub epoch: u64,
    pub seq: u64,
    /// The time in the view, Unix seconds.
    pub created: u64,
    /// SHA-256 of the view without its order, time and owner, to see a change.
    pub digest: String,
    /// `view_sha256`: SHA-256 of the signed bytes.
    pub sha256: String,
    /// REQ: CLD-924 — how many lists it names. Such a view goes only to a cloud that takes their texts.
    /// `None`: not counted, as in what the build before stored; it goes to such a cloud only.
    #[serde(default)]
    pub lists: Option<usize>,
}

/// REQ: CLD-922 (spec/14 §6.4) — the cloud's latest word on the newest view.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ViewAnswer {
    /// `CloudViewStatus.result` and `reason` as they came; codes that this build does not know are
    /// kept.
    pub result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<String>,
    #[serde(default)]
    pub limit_value: u64,
    #[serde(default)]
    pub actual_value: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// For the panel only: nothing on the node waits for it.
    #[serde(default)]
    pub judged_after: u64,
    /// When it came, Unix seconds.
    pub at: u64,
}

/// REQ: CLD-922 (spec/14 §6.4) — "sync is off", until the cloud says that its copy is deleted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ViewOff {
    pub issued: u64,
    /// The request's ID in hexadecimal: the same for each time it goes.
    pub request_id: String,
    /// The cloud's answer that ends it: `sync_off_recorded` or `sync_off_stale`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
}

/// REQ: CLD-922 (spec/14 §6.4) — the cloud view of the cluster. It goes with the cloud state to every
/// member, so a new primary goes on from it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ViewState {
    /// Made when sync is turned on, and by "Start again".
    pub generation: u64,
    /// The highest generation that the cloud said it holds.
    #[serde(default)]
    pub held_generation: u64,
    /// The newest view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub newest: Option<ViewMark>,
    /// The cloud's word on [`Self::newest`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<ViewAnswer>,
    /// The view that roaming devices are answered from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub served: Option<ViewMark>,
    /// Sync is off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub off: Option<ViewOff>,
}

/// Why the Unlink marker is set (ADR-1120 point 5: "an Unlink marker with its reason, `unlink` or
/// "slug moved"").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum UnlinkReason {
    Unlink,
    SlugMoved,
}

/// The Unlink marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct UnlinkMarker {
    pub reason: UnlinkReason,
}

/// The cluster's cloud state, "**exactly** these fields: `tenant_id`; `slug`; `suffix`;
/// `tunnel_host`; `issuer_url`; `portal_base`, the portal's base address, present only when it is
/// not the built-in one (absent means the built-in address); `linked_at`, the link time;
/// `linked_by`, the node ID of the node that linked; `needs_new_key`, a list of node IDs;
/// `removals`, each `{node_id, latest_answer}` [...]; `names_seq` and `names_result`, the rising
/// `seq` of the newest `NodeNames` set and its latest `NodeNamesResult`; `unlink`, at most **one**
/// marker with its reason, `unlink` or `slug_moved`; and since ADR-1175 `key_statements` and
/// `cluster_key`, and since ADR-1177 `device_keys`; and the replication's fencing `epoch` and
/// rising `seq`. The cluster ID is **not** in it" (ADR-1120 point 13 (a); `epoch` and `seq` are
/// [`BindingFile`]'s).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CloudState {
    #[serde(flatten)]
    pub binding: LinkBinding,
    /// Present only when the base address is not the built-in one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portal_base: Option<String>,
    /// When it was linked, Unix seconds.
    pub linked_at: u64,
    /// The node that linked, by node ID.
    pub linked_by: String,
    #[serde(default)]
    pub needs_new_key: Vec<String>,
    #[serde(default)]
    pub removals: Vec<Removal>,
    /// The rising `seq` of the newest `NodeNames` set (0 when none was sent).
    #[serde(default)]
    pub names_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub names_result: Option<NamesResult>,
    /// At most one marker, with its reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlink: Option<UnlinkMarker>,
    /// REQ: CLD-921 — the statements of the last rotations, oldest first, at most
    /// [`wrendns_tunnel::cloud::MAX_KEY_STATEMENTS`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_statements: Vec<StoredKeyStatement>,
    /// REQ: CLD-921 — what the cloud last said about the cluster signing key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_key: Option<ClusterKeyState>,
    /// REQ: CLD-923 — what the broker was told about the device keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_keys: Option<KeySetState>,
    /// REQ: CLD-922 — the cloud view, once sync was on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<ViewState>,
}

impl CloudState {
    /// Refuses what the node refuses at linking.
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        self.binding.validate()?;
        if let Some(p) = &self.portal_base
            && !portal_base_ok(p)
        {
            return Err("malformed portal base address");
        }
        if self.portal_base.as_deref() == Some(BUILTIN_PORTAL_BASE) {
            return Err("portal_base is present only when it is not the built-in address");
        }
        if !hex_id(&self.linked_by, 16) {
            return Err("malformed linking node ID");
        }
        if self.needs_new_key.len() > 16 || !self.needs_new_key.iter().all(|n| hex_id(n, 16)) {
            return Err("malformed needs_new_key");
        }
        if !self.removals.iter().all(|r| hex_id(&r.node_id, 16)) {
            return Err("malformed removal node ID");
        }
        if let Some(n) = &self.names_result
            && (n.entries.len() > MAX_NAME_ENTRIES
                || !n.entries.iter().all(|(id, _)| hex_id(id, 16)))
        {
            return Err("malformed names_result");
        }
        if self.key_statements.len() > wrendns_tunnel::cloud::MAX_KEY_STATEMENTS
            || !self
                .key_statements
                .iter()
                .all(|s| super::cluster_key::decode(s).is_some())
        {
            return Err("malformed key_statements");
        }
        if let Some(k) = &self.cluster_key
            && (!(1..=64).contains(&k.result.len())
                || k.reason.as_ref().is_some_and(|r| r.len() > 64)
                || k.pinned.as_deref().is_some_and(|p| !hex_id(p, 64)))
        {
            return Err("malformed cluster_key");
        }
        if let Some(k) = &self.device_keys {
            let code = |c: &Option<String>| c.as_ref().is_none_or(|c| c.len() <= 64);
            let ids = &k.revoked_in_cloud;
            if k.generation == 0
                || k.seq < 2
                || !hex_id(&k.digest, 64)
                || !code(&k.result)
                || !code(&k.reason)
                || ids.len() > wrendns_tunnel::cloud::MAX_DEVICE_KEYS
                || !ids.iter().all(|i| hex_id(i, 32))
            {
                return Err("malformed device_keys");
            }
        }
        if let Some(v) = &self.view {
            let mark = |m: &Option<ViewMark>| {
                (m.as_ref()).is_none_or(|m| hex_id(&m.digest, 64) && hex_id(&m.sha256, 64))
            };
            let short = |c: &Option<String>, max| c.as_ref().is_none_or(|c| c.len() <= max);
            let answer = v.answer.as_ref().is_none_or(|a| {
                (1..=64).contains(&a.result.len())
                    && short(&a.reason, 64)
                    && short(&a.limit, 64)
                    && short(&a.detail, 256)
            });
            let off =
                (v.off.as_ref()).is_none_or(|o| hex_id(&o.request_id, 32) && short(&o.result, 64));
            if v.generation == 0 || !mark(&v.newest) || !mark(&v.served) || !answer || !off {
                return Err("malformed view");
            }
        }
        Ok(())
    }

    /// The base address this cluster links and calls with: the stored override, else the built-in
    /// one ("absent means the built-in address").
    pub(crate) fn portal_base(&self) -> &str {
        self.portal_base.as_deref().unwrap_or(BUILTIN_PORTAL_BASE)
    }
}

/// The file: the state with the fencing epoch and the `seq` that rises at each change, as the
/// primary sent them (ADR-1120 point 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BindingFile {
    pub format: u32,
    pub epoch: u64,
    pub seq: u64,
    pub state: CloudState,
}

impl BindingFile {
    /// A file for a state, at the (epoch, `seq`) the primary gave it.
    pub(crate) fn new(epoch: u64, seq: u64, state: CloudState) -> Self {
        Self {
            format: FILE_FORMAT,
            epoch,
            seq,
            state,
        }
    }

    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if self.format != FILE_FORMAT {
            return Err("unknown binding file format");
        }
        self.state.validate()
    }

    /// Whether this is newer than `other`: "a member keeps the highest (epoch, `seq`) it has
    /// received from its current primary" (ADR-1120 point 5). An older epoch never replaces a
    /// newer one whatever its `seq`; within one epoch a `seq` that is not higher never replaces.
    pub(crate) fn is_newer_than(&self, other: &Self) -> bool {
        (self.epoch, self.seq) > (other.epoch, other.seq)
    }
}

/// What storing a received copy did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BindingStore {
    /// It was newer (or there was none) and replaced the stored one.
    Stored,
    /// The stored copy is as new or newer: nothing was written.
    Stale,
}
