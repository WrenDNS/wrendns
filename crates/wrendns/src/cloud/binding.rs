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
    /// Check 2 of spec/14 §4.4 "What the node checks before it stores anything": "`tenant_id` is
    /// 32 lowercase hexadecimal characters, not all zero; `slug` passes the slug rules a node can
    /// check (ADR-1050 point 3: `a` to `z`, `0` to `9` and hyphen, 6 to 32 bytes, not ending in
    /// `-dev`, and "no `xn--`", which the node reads strictly as no `xn--` anywhere in the slug,
    /// not only as a prefix; ADR-1064 point 2: not ending in `-dns`); `suffix` is a host name of at
    /// most 253 bytes made of letter-digit-hyphen labels; `tunnel_host` equals `tunnel.<suffix>`,
    /// compared ASCII case-insensitively; `issuer_url` is an absolute `https` URL of at most 512
    /// bytes".
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if !hex_id(&self.tenant_id, 32) {
            return Err("malformed tenant ID");
        }
        let slug_ok = (6..=32).contains(&self.slug.len())
            && self
                .slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !self.slug.ends_with("-dev")
            && !self.slug.ends_with("-dns")
            && !self.slug.contains("xn--");
        if !slug_ok {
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

/// The base address of the portal chosen at Link (spec/14 §4.4 "The portal's address"): "an
/// absolute `https` URL with a host name and no user information, query or fragment, at most 256
/// bytes, whose path ends with `/`".
pub(crate) fn portal_base_ok(u: &str) -> bool {
    https_url(u, 256) && !u.contains(['?', '#']) && u.ends_with('/')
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

/// A removal the primary has sent, with the latest answer (none until one arrives).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Removal {
    /// The removed member's node ID.
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<RemovalAnswer>,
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

/// The cluster's cloud state (ADR-1120 point 5): "the tenant ID, slug, suffix, tunnel host, issuer
/// URL, the portal's base address, when and from which node it was linked, `needs_new_key`, the
/// removals the primary has sent with their latest answers, and an Unlink marker with its reason".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CloudState {
    #[serde(flatten)]
    pub binding: LinkBinding,
    /// The base address chosen at Link when it is not the built-in one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portal_base: Option<String>,
    /// When it was linked, Unix seconds.
    pub linked_unix: u64,
    /// The node that linked, by node ID.
    pub linked_by: String,
    #[serde(default)]
    pub needs_new_key: Vec<String>,
    #[serde(default)]
    pub removals: Vec<Removal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlink: Option<UnlinkMarker>,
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
        if !hex_id(&self.linked_by, 16) {
            return Err("malformed linking node ID");
        }
        if self.needs_new_key.len() > 16 || !self.needs_new_key.iter().all(|n| hex_id(n, 16)) {
            return Err("malformed needs_new_key");
        }
        if !self.removals.iter().all(|r| hex_id(&r.node_id, 16)) {
            return Err("malformed removal node ID");
        }
        Ok(())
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
