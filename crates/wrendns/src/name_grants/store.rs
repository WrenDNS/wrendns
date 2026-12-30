// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917, CLU-013, CLU-015 (ADR-1237 points 1 and 10) - the stored name grants.
//!
//! A grant is a row of the node-managed kind `name_grant`, by its companion's ID. The rows travel in the
//! manifest's node-managed blob beside the configuration, so a pin or a rollback never brings an old
//! address back, and an older member skips the kind. A row holds a public key, never a secret.
//!
//! When the companion was last heard, and the last counter it used, are notes in this node's `meta`:
//! a call that changes nothing costs the cluster nothing. A row has the counter of its last change, so
//! a new primary goes on from there: a call that is newer than that and was already used can only
//! have asked for what the row holds.

use std::net::IpAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};
use tracing::warn;
use wrendns_config::Config;
use wrendns_config::name_grant::{NameGrant, RecordSet, Service};
use wrendns_store::state::State;

/// The node-managed kind.
pub(crate) const KIND: &str = "name_grant";
const SEEN: &str = "name_grants.seen.";
/// The most findings that wait for an admin on one grant; the oldest go first.
const MAX_FINDINGS: usize = 8;
/// Ended keys that are still told that they ended.
const MAX_ENDED: usize = 4;

/// Why a grant's records are not answered although the companion set some.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Stopped {
    /// The companion signed off.
    SignedOff,
    /// It was silent for 7 days.
    Silent,
    /// It was silent, and another device has its address.
    AddressLost,
    /// Something else in the home has one of the names now.
    NameTaken,
}

impl Stopped {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::SignedOff => "signed_off",
            Self::Silent => "silent",
            Self::AddressLost => "address_lost",
            Self::NameTaken => "name_taken",
        }
    }
}

/// What a grant answers, as stored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Set {
    pub(crate) addresses: Vec<IpAddr>,
    #[serde(default, skip_serializing_if = "Ports::is_empty")]
    pub(crate) tcp: Ports,
    #[serde(default, skip_serializing_if = "Ports::is_empty")]
    pub(crate) udp: Ports,
    pub(crate) ttl: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Ports {
    #[serde(default)]
    pub(crate) ports: Vec<u16>,
    #[serde(default)]
    pub(crate) txt: Vec<String>,
}

impl Ports {
    fn is_empty(&self) -> bool {
        self.ports.is_empty() && self.txt.is_empty()
    }

    fn service(&self) -> Service {
        Service {
            ports: self.ports.clone(),
            txt: self.txt.clone(),
        }
    }
}

impl Set {
    pub(crate) fn records(&self) -> RecordSet {
        RecordSet {
            addresses: self.addresses.clone(),
            tcp: self.tcp.service(),
            udp: self.udp.service(),
            ttl: self.ttl,
        }
    }

    pub(crate) fn of(r: &RecordSet) -> Self {
        let ports = |s: &Service| Ports {
            ports: s.ports.clone(),
            txt: s.txt.clone(),
        };
        Self {
            addresses: r.addresses.clone(),
            tcp: ports(&r.tcp),
            udp: ports(&r.udp),
            ttl: r.ttl,
        }
    }
}

/// A set that waits for an admin, on a grant with *Ask me first*.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Waiting {
    pub(crate) set: Set,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mac: Option<String>,
    pub(crate) at: u64,
}

/// A new key that the companion sent and has not used yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct NextKey {
    pub(crate) key: String,
    pub(crate) at: u64,
}

/// Something that an admin should look at. It stays until one has.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Finding {
    /// `new_machine`, `key_changed`, `address_lost`, `name_taken` or `in_use`.
    pub(crate) kind: String,
    pub(crate) at: u64,
    pub(crate) text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Row {
    /// The companion's Ed25519 public key (base64url).
    pub(crate) key: String,
    /// The cluster's name in what the companion signs, as it was at the approval.
    pub(crate) issuer: String,
    pub(crate) label: String,
    pub(crate) name: String,
    pub(crate) created: u64,
    pub(crate) by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mac: Option<String>,
    /// The start of the companion that wrote last.
    #[serde(default)]
    pub(crate) instance: String,
    #[serde(default)]
    pub(crate) counter: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) set: Option<Set>,
    #[serde(default)]
    pub(crate) updated: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) stopped: Option<Stopped>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) ask_first: bool,
    /// It came back with a backup, and no admin has confirmed it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) on_hold: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) waiting: Option<Waiting>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) next_key: Option<NextKey>,
    /// An admin asked for a new key.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) want_key: bool,
    /// Keys that ended here, by their base64url form: their holder is told so.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) ended: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) findings: Vec<Finding>,
    /// REQ: API-917 (ADR-1237 point 17) - what the companion may read. Only what stands here: a row without
    /// it, also one that a build without reads wrote again, gives none. Texts, because a row whose word
    /// an older build didn't know would not read there, and its names would be free.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) reads: Vec<String>,
}

impl Row {
    pub(crate) fn may_read(&self, what: &str) -> bool {
        self.reads.iter().any(|r| r == what)
    }

    /// What is answered now.
    pub(crate) fn answered(&self) -> Option<&Set> {
        self.set.as_ref().filter(|_| self.stopped.is_none())
    }

    pub(crate) fn find(&mut self, kind: &str, at: u64, text: String) {
        self.findings.retain(|f| f.kind != kind || f.text != text);
        self.findings.push(Finding {
            kind: kind.to_owned(),
            at,
            text,
        });
        let over = self.findings.len().saturating_sub(MAX_FINDINGS);
        self.findings.drain(..over);
    }

    /// Ends the key in use, for `next`.
    pub(crate) fn end_key(&mut self, next: String) {
        self.ended.push(std::mem::replace(&mut self.key, next));
        let over = self.ended.len().saturating_sub(MAX_ENDED);
        self.ended.drain(..over);
    }

    pub(crate) fn body(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    fn grant(&self, id: &str) -> NameGrant {
        NameGrant {
            id: id.to_owned(),
            label: self.label.clone(),
            records: self.answered().map(Set::records),
            mac: self
                .mac
                .as_deref()
                .and_then(crate::name_grants::rules::parse_mac),
        }
    }
}

/// The stored grants by ID; a row that does not read is left out, and its name is free.
pub(crate) fn rows(state: &State) -> Result<Vec<(String, Row)>, String> {
    Ok(state
        .managed(KIND)
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter_map(|m| match serde_json::from_str(&m.body) {
            Ok(r) => Some((m.name, r)),
            Err(e) => {
                warn!(id = %m.name, "a stored name grant does not read: {e}");
                None
            }
        })
        .collect())
}

/// The grants this node keeps, for the configuration it builds.
pub(crate) fn grants_of(state: &State) -> Vec<NameGrant> {
    rows(state).map_or_else(
        |e| {
            warn!("the name grants are unavailable: {e}");
            Vec::new()
        },
        |all| all.iter().map(|(id, r)| r.grant(id)).collect(),
    )
}

/// The rows among a blob's entries.
pub(crate) fn rows_of_entries(entries: &[crate::node_managed::Entry]) -> Vec<(String, Row)> {
    entries
        .iter()
        .filter(|e| e.kind == KIND)
        .filter_map(|e| Some((e.name.clone(), serde_json::from_value(e.body.clone()).ok()?)))
        .collect()
}

/// The grants of a blob's entries, for a member's configuration.
pub(crate) fn grants_of_entries(entries: &[crate::node_managed::Entry]) -> Vec<NameGrant> {
    rows_of_entries(entries)
        .iter()
        .map(|(id, r)| r.grant(id))
        .collect()
}

/// REQ: CLU-013 - the grants in the `state.db` of `cfg`'s node; `None` when it has none to read.
pub(crate) fn grants_at(cfg: &Config) -> Option<Vec<NameGrant>> {
    let path = Path::new(cfg.node.data_dir.as_str()).join("state.db");
    path.is_file()
        .then(|| State::open(&path).ok())
        .flatten()
        .map(|s| grants_of(&s))
}

/// Writes and removes grants in one step.
pub(crate) fn save(
    state: &State,
    puts: &[(String, Row)],
    removes: &[String],
    now: u64,
    by: &str,
) -> Result<(), String> {
    let bodies: Vec<(&str, String)> = puts.iter().map(|(id, r)| (id.as_str(), r.body())).collect();
    let puts: Vec<(&str, &str, &str)> = bodies
        .iter()
        .map(|(id, b)| (KIND, *id, b.as_str()))
        .collect();
    let removes: Vec<(&str, &str)> = removes.iter().map(|id| (KIND, id.as_str())).collect();
    state
        .put_and_remove_managed(&puts, &removes, None, now, by, None)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// What this node (the primary) heard of a companion last.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Heard {
    /// Unix seconds.
    pub(crate) at: u64,
    /// The last counter it used.
    pub(crate) counter: u64,
}

pub(crate) fn heard(state: &State, id: &str) -> Option<Heard> {
    let text = state.meta_get(&format!("{SEEN}{id}")).ok()??;
    serde_json::from_str(&text).ok()
}

pub(crate) fn note_heard(state: &State, id: &str, h: Heard) -> Result<(), String> {
    let text = serde_json::to_string(&h).map_err(|e| e.to_string())?;
    state
        .meta_set(&format!("{SEEN}{id}"), Some(&text))
        .map_err(|e| e.to_string())
}

pub(crate) fn forget_heard(state: &State, id: &str) {
    if let Err(e) = state.meta_set(&format!("{SEEN}{id}"), None) {
        warn!(id, "an ended name grant leaves a note: {e}");
    }
}

/// Drops the notes of this node, when it does not take the writes: they would be old ones when it
/// becomes the primary again.
pub(crate) fn forget_all_heard(state: &State) {
    for key in state.meta_keys(SEEN).unwrap_or_default() {
        let _ = state.meta_set(&key, None);
    }
}

/// REQ: API-917, API-007 (ADR-1237 point 9) - a restored database: every grant is on hold until an admin
/// has confirmed it, because a grant that was removed after the backup is among them. Its time
/// starts again, or a backup of last month would stop every name at once.
///
/// # Errors
/// The grants can't be read or put on hold; the restore must then not go on.
pub(crate) fn mark_restored(db: &Path, now: u64) -> Result<usize, String> {
    let state = match State::open(db) {
        Ok(s) => s,
        // A database that no node can open answers no names either. Only one that has grants all the same
        // stops the restore.
        Err(e) => {
            let bytes = std::fs::read(db).map_err(|e| e.to_string())?;
            let kind = KIND.as_bytes();
            return if bytes.windows(kind.len()).any(|w| w == kind) {
                Err(e.to_string())
            } else {
                Ok(0)
            };
        }
    };
    let all: Vec<(String, Row)> = rows(&state)?
        .into_iter()
        .map(|(id, r)| {
            let r = Row {
                on_hold: true,
                // Neither counts any more: both were for the companion of that time.
                waiting: None,
                next_key: None,
                ..r
            };
            (id, r)
        })
        .collect();
    if all.is_empty() {
        return Ok(0);
    }
    save(&state, &all, &[], now, "restore")?;
    for (id, r) in &all {
        let counter = heard(&state, id).map_or(r.counter, |h| h.counter.max(r.counter));
        note_heard(&state, id, Heard { at: now, counter })?;
    }
    Ok(all.len())
}
