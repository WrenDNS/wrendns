// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917, CLU-013, CLU-015 (ADR-1237 points 1 and 10) - the stored name grants.
//!
//! A grant is a row of the node-managed kind `name_grant`, by its companion's ID. The rows travel in the
//! manifest's node-managed blob beside the configuration, so a pin or a rollback never brings an old
//! address back, and an older member skips the kind. A row holds a public key, never a secret.
//!
//! When the companion was last heard, and the last counter it used, are notes in this node's `meta`:
//! a call that changes nothing costs the cluster nothing. The row has both at its last change, and at
//! least every [`KEEP`], so a new primary goes on from there and silence isn't counted anew.
//!
//! A row that doesn't read (damaged, or of a later build) frees no name: the last good one is kept
//! beside it in `meta`, and is what is answered and published. No call changes such a grant.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};
use tracing::warn;
use wrendns_config::Config;
use wrendns_config::name_grant::{self, NameGrant, RecordSet, Service};
use wrendns_store::state::State;

use super::certificate::Certificate;
use super::separate::Pair;

/// The node-managed kind.
pub(crate) const KIND: &str = "name_grant";
const SEEN: &str = "name_grants.seen.";
/// The last row that read, as text.
const GOOD: &str = "name_grants.good.";
/// How often at least the rows say when their companions were heard. The limits that count from it are
/// 7 and 90 days, and it costs the cluster 4 small versions a day.
pub(crate) const KEEP: u64 = 6 * 3600;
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
    /// REQ: API-917 (ADR-1243) - the two addresses that wait; only on a grant that has a pair.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pair: Option<Pair>,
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
    /// `new_machine`, `key_changed`, `address_lost`, `name_taken`, `in_use` or `pair_lost`.
    pub(crate) kind: String,
    pub(crate) at: u64,
    pub(crate) text: String,
}

#[allow(clippy::struct_excessive_bools)] // independent marks of one grant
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
    /// When the companion was heard, at most [`KEEP`] ago while it calls.
    #[serde(default)]
    pub(crate) seen: u64,
    /// The MAC that the router or the DHCP server gave for the address while the companion was heard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) lease_mac: Option<String>,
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
    /// REQ: API-919 (ADR-1242) - *Can be found on the network*. A row without it isn't listed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) findable: bool,
    /// REQ: API-917 (ADR-1243) - the two addresses of a companion that is reached at another one than it calls
    /// from. A row that an older build wrote has none, so such a companion states its own address again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pair: Option<Pair>,
    /// REQ: API-918 (design `companion-certificates`, section 1) - the certificate: that the companion can use
    /// one, the right to it, its request and its chain. A row without it, also one that a build without
    /// certificates wrote again, gives no right, and neither does an object that doesn't read.
    #[serde(
        default,
        deserialize_with = "super::certificate::lenient",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) certificate: Option<Certificate>,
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

    /// What a node that becomes the primary at `now` knows of the companion: silence goes on from the row, and
    /// what is judged by minutes counts from now.
    pub(crate) fn heard_before(&self, now: u64) -> Heard {
        let at = if self.seen == 0 {
            self.created.max(self.updated)
        } else {
            self.seen
        };
        Heard {
            at: at.min(now),
            counter: self.counter,
            from: now,
        }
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
            name: self.name.clone(),
            label: self.label.clone(),
            records: self.answered().map(Set::records),
            mac: self
                .mac
                .as_deref()
                .and_then(crate::name_grants::rules::parse_mac),
            // One that came back with a backup may have been removed since: it isn't listed yet.
            findable: self.findable && !self.on_hold,
            calls_from: self.pair.as_ref().map(|p| p.from),
        }
    }
}

/// The stored grants.
#[derive(Debug, Default)]
pub(crate) struct Held {
    pub(crate) rows: Vec<(String, Row)>,
    /// The IDs whose rows don't read, each with its body.
    pub(crate) unreadable: Vec<(String, String)>,
}

pub(crate) fn held(state: &State) -> Result<Held, String> {
    let mut out = Held::default();
    for m in state.managed(KIND).map_err(|e| e.to_string())? {
        match serde_json::from_str(&m.body) {
            Ok(r) => out.rows.push((m.name, r)),
            Err(e) => {
                warn!(id = %m.name, "a stored name grant does not read: {e}");
                out.unreadable.push((m.name, m.body));
            }
        }
    }
    Ok(out)
}

/// The stored grants by ID that read; what becomes of the others is [`held`]'s.
pub(crate) fn rows(state: &State) -> Result<Vec<(String, Row)>, String> {
    held(state).map(|h| h.rows)
}

fn good(state: &State, id: &str) -> Option<Row> {
    serde_json::from_str(&state.meta_get(&format!("{GOOD}{id}")).ok()??).ok()
}

/// REQ: API-917 (ADR-1237 point 25) - keeps each row that reads beside the rows, and drops what was kept of grants
/// that are gone.
pub(crate) fn keep_good(state: &State, h: &Held) -> Result<(), String> {
    let mut kept: HashMap<String, String> = HashMap::new();
    for key in state.meta_keys(GOOD).map_err(|e| e.to_string())? {
        if let Some(text) = state.meta_get(&key).map_err(|e| e.to_string())? {
            kept.insert(key, text);
        }
    }
    let put = |key: &str, text: Option<&str>| state.meta_set(key, text).map_err(|e| e.to_string());
    for (id, r) in &h.rows {
        let (key, body) = (format!("{GOOD}{id}"), r.body());
        if kept.remove(&key).as_ref() != Some(&body) {
            put(&key, Some(&body))?;
        }
    }
    for (id, _) in &h.unreadable {
        kept.remove(&format!("{GOOD}{id}"));
    }
    kept.keys().try_for_each(|key| put(key, None))
}

/// What can be told of a row that doesn't read as a whole: its label, and its records unless it was stopped.
fn salvaged(id: &str, body: &serde_json::Value) -> Option<NameGrant> {
    let label = body.get("label")?.as_str()?;
    name_grant::check_label(label).ok()?;
    let stopped = body.get("stopped").is_some_and(|s| !s.is_null());
    let set = body
        .get("set")
        .and_then(|s| serde_json::from_value::<Set>(s.clone()).ok())
        .map(|s| s.records())
        .filter(|r| !stopped && r.problem(id).is_none());
    let mac = body.get("mac").and_then(serde_json::Value::as_str);
    Some(NameGrant {
        id: id.to_owned(),
        name: id.to_owned(),
        label: label.to_owned(),
        records: set,
        mac: mac.and_then(crate::name_grants::rules::parse_mac),
        findable: false,
        calls_from: body
            .pointer("/pair/from")
            .and_then(|f| f.as_str()?.parse().ok()),
    })
}

/// The grants this node keeps, for the configuration it builds.
pub(crate) fn grants_of(state: &State) -> Vec<NameGrant> {
    let h = held(state).unwrap_or_else(|e| {
        warn!("the name grants are unavailable: {e}");
        Held::default()
    });
    let lost = h.unreadable.iter().filter_map(|(id, body)| {
        good(state, id).map(|r| r.grant(id)).or_else(|| {
            serde_json::from_str(body)
                .ok()
                .and_then(|b| salvaged(id, &b))
        })
    });
    h.rows
        .iter()
        .map(|(id, r)| r.grant(id))
        .chain(lost)
        .collect()
}

/// The rows as they are published: the last good one for a row that doesn't read here.
pub(crate) fn export_rows(state: &State) -> Vec<(String, String, String)> {
    match state.managed(KIND) {
        Ok(all) => all
            .into_iter()
            .map(|m| {
                let body = match serde_json::from_str::<Row>(&m.body) {
                    Ok(_) => m.body,
                    Err(_) => good(state, &m.name).map_or(m.body, |r| r.body()),
                };
                (m.kind, m.name, body)
            })
            .collect(),
        Err(e) => {
            warn!("the name grants can't be read to publish: {e}");
            Vec::new()
        }
    }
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
    entries
        .iter()
        .filter(|e| e.kind == KIND)
        .filter_map(|e| {
            serde_json::from_value::<Row>(e.body.clone())
                .ok()
                .map(|r| r.grant(&e.name))
                .or_else(|| salvaged(&e.name, &e.body))
        })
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
    /// Since when this node listens as the primary: before that, silence says nothing here.
    #[serde(default)]
    pub(crate) from: u64,
}

impl Heard {
    /// How long the companion has been silent while this node listened.
    pub(crate) fn quiet_for(&self, now: u64) -> u64 {
        now.saturating_sub(self.at.max(self.from))
    }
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
    super::issued::mark_restored(&state, i64::try_from(now).unwrap_or(i64::MAX))?;
    let all: Vec<(String, Row)> = rows(&state)?
        .into_iter()
        .map(|(id, r)| {
            let r = Row {
                on_hold: true,
                seen: now,
                // Neither counts any more: both were for the companion of that time.
                waiting: None,
                next_key: None,
                // REQ: API-918 (section 3) - a right that was taken since, and a key that was revoked, would
                // come back with the rest.
                certificate: r.certificate.as_ref().map(|c| Certificate::asked(c.asked)),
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
        let h = Heard {
            at: now,
            counter,
            from: now,
        };
        note_heard(&state, id, h)?;
    }
    Ok(all.len())
}
