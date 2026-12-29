// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-925 (T44.0, GitHub issue 225; ADR-1126 points 7 and 9) - when a configured client's
//! name last changed, and what changed it.
//!
//! The record is kept per name, not per client: an edit of another field (groups, a matcher, the
//! kind, a location pin) leaves it as it was, and a rename gives the new name a new record. It is
//! settled in one place, after every configuration change is applied (a reload), by comparing the
//! names in force with the names on record: a name not on record changed now, and the path that
//! wrote it says who did (a hint it leaves just before it stores the write). A path that leaves no hint is
//! a configuration file read at reload (the name is in the files) or `unknown`. A name set before
//! this record existed reads `unknown` with no time; a restore marks every name `restore`.
//!
//! The record lives in `state.db` (`meta`, keys `client_name:<name>`) on the node that takes the
//! writes (the primary, or a standalone node), so it is never part of the configuration version or
//! a configuration export. It is carried to replicas in the manifest's `node-managed.json` blob
//! under the node-managed kind `client_name`, which an older build ignores (CLU-010); a replica
//! reads the applied blob and never writes its own notes. DNS never waits on it (CLU-004).

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use wrendns_store::state::State;

/// The node-managed kind of client name records (by configured device name).
pub(crate) const KIND: &str = "client_name";
/// The `meta` key prefix of a name's record.
const KEY_PREFIX: &str = "client_name:";
/// Monotonic counter bumped whenever any `client_name:*` record changes, so the publisher refreshes
/// the node-managed blob without touching `state.config_version()`.
const VERSION_KEY: &str = "client_name_version";
/// Set once every name in force when this record first ran was marked `unknown`.
const SEEDED: &str = "client_name_meta_seeded";
/// Left in the data directory by a restore; the next reconcile marks every name `restore`.
pub(crate) const RESTORE_MARKER: &str = "client-names.restored";

/// What last changed a client's name (DSC-925).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum NameOrigin {
    /// An administrator's interactive session (the UI).
    AdminSession,
    /// An operator's interactive session.
    Operator,
    /// An agent token (MCP `apply_plan` included).
    Agent,
    /// A user's API token.
    ApiToken,
    /// Basic credentials.
    Basic,
    /// A configuration import (Pi-hole).
    Import,
    /// A backup restore.
    Restore,
    /// A configuration file, read at start or reload.
    ConfigFile,
    /// Set before this record existed, or by a path that says nothing.
    Unknown,
}

impl NameOrigin {
    /// The word the API answers.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::AdminSession => "admin_session",
            Self::Operator => "operator",
            Self::Agent => "agent",
            Self::ApiToken => "api_token",
            Self::Basic => "basic",
            Self::Import => "import",
            Self::Restore => "restore",
            Self::ConfigFile => "config_file",
            Self::Unknown => "unknown",
        }
    }

    /// The origin from its word; anything else is `unknown`.
    pub(crate) fn parse(s: &str) -> Self {
        serde_json::from_value(serde_json::Value::String(s.to_owned())).unwrap_or(Self::Unknown)
    }

    /// The origin a write's caller can carry (the entry node's word for its caller, which a
    /// replica forwards): one of the five kinds of caller. Anything else, the node's own words
    /// (`import`, `restore`, `config_file`) included, is `unknown`.
    pub(crate) fn from_caller(s: &str) -> Self {
        match Self::parse(s) {
            o @ (Self::AdminSession
            | Self::Operator
            | Self::Agent
            | Self::ApiToken
            | Self::Basic) => o,
            _ => Self::Unknown,
        }
    }
}

/// One name's record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NameMeta {
    /// Unix seconds; `None` when not known (a name set before this record).
    pub(crate) changed_at: Option<u64>,
    pub(crate) origin: NameOrigin,
}

impl NameMeta {
    const UNKNOWN: Self = Self {
        changed_at: None,
        origin: NameOrigin::Unknown,
    };

    /// Decodes a replicated `client_name` entry body. An unknown origin string degrades to
    /// `NameOrigin::Unknown` while keeping `changedAt` (CLU-010); a malformed body is `None`
    /// (CLU-004).
    fn from_value(v: &serde_json::Value) -> Option<Self> {
        let obj = v.as_object()?;
        let origin = NameOrigin::parse(obj.get("origin")?.as_str()?);
        let changed_at = match obj.get("changedAt") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::Number(n)) => Some(n.as_u64()?),
            Some(_) => return None,
        };
        Some(Self { changed_at, origin })
    }
}

/// One name in force, and whether a configuration file defines it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InForce {
    pub(crate) name: String,
    pub(crate) from_file: bool,
}

/// Hints kept at most; the oldest goes first (a write whose reload failed leaves one behind).
const MAX_HINTS: usize = 1_024;

/// The write paths' hints: `(data directory, name, origin)`, oldest first. Keyed by the data
/// directory, so two nodes in one process (the tests) never read each other's.
static HINTS: Mutex<Vec<(String, String, NameOrigin)>> = Mutex::new(Vec::new());

/// Notes that the write about to be applied on the node with `data_dir` sets `name`, and what
/// made it. Left before the write is stored, so any reload after the write finds it; taken by the
/// first reconcile there that has `name` in force (a hint for a name already on record, an edit
/// of another field, changes nothing). A write that is not stored withdraws it ([`withdraw`]).
pub(crate) fn hint(data_dir: &str, name: &str, origin: NameOrigin) {
    let mut h = HINTS.lock().unwrap_or_else(PoisonError::into_inner);
    h.retain(|(d, n, _)| !(d == data_dir && n == name));
    if h.len() >= MAX_HINTS {
        h.remove(0);
    }
    h.push((data_dir.to_owned(), name.to_owned(), origin));
}

/// Withdraws the hint [`hint`] left for `name` with `origin` (its write was not stored).
pub(crate) fn withdraw(data_dir: &str, name: &str, origin: NameOrigin) {
    let mut h = HINTS.lock().unwrap_or_else(PoisonError::into_inner);
    h.retain(|(d, n, o)| !(d == data_dir && n == name && *o == origin));
}

/// Takes the hints left for `data_dir` for the names in force. A hint for a name not in force
/// (its write is not stored yet) stays for a later reconcile.
fn take_hints(data_dir: &str, names: &[InForce]) -> BTreeMap<String, NameOrigin> {
    let mut h = HINTS.lock().unwrap_or_else(PoisonError::into_inner);
    let mut out = BTreeMap::new();
    h.retain(|(d, n, o)| {
        if d == data_dir && names.iter().any(|x| &x.name == n) {
            out.insert(n.clone(), *o);
            false
        } else {
            true
        }
    });
    out
}

/// Monotonic version of the `client_name:*` records in `state.db` `meta`.
pub(crate) fn version(state: &State) -> u64 {
    state
        .meta_get(VERSION_KEY)
        .ok()
        .flatten()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

fn bump_version(state: &State) -> wrendns_store::state::Result<()> {
    let next = version(state).saturating_add(1).to_string();
    state.meta_set(VERSION_KEY, Some(&next))
}

/// Every name's record, by name.
pub(crate) fn all(state: &State) -> HashMap<String, NameMeta> {
    state
        .meta_prefix(KEY_PREFIX)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(k, v)| {
            let name = k.strip_prefix(KEY_PREFIX)?.to_owned();
            Some((name, serde_json::from_str(&v).unwrap_or(NameMeta::UNKNOWN)))
        })
        .collect()
}

/// REQ: DSC-925 (T44.9) - the primary's `client_name` records as `node_managed::encode` takes
/// them (never stored in `managed`, so `config_version` is never bumped by a reconcile).
pub(crate) fn export_rows(state: &State) -> Vec<(String, String, String)> {
    all(state)
        .into_iter()
        .filter_map(|(name, meta)| {
            let body = serde_json::to_string(&meta).ok()?;
            Some((KIND.to_owned(), name, body))
        })
        .collect()
}

/// REQ: DSC-925 (T44.9) - the `client_name` records carried by a node-managed blob's entries.
pub(crate) fn of_entries(entries: &[crate::node_managed::Entry]) -> HashMap<String, NameMeta> {
    entries
        .iter()
        .filter(|e| e.kind == KIND)
        .filter_map(|e| NameMeta::from_value(&e.body).map(|m| (e.name.clone(), m)))
        .collect()
}

/// REQ: DSC-925 (T44.9) - reads name metadata from this node's `state.db` when it takes writes
/// (standalone or primary), else from the node-managed blob it last applied (replica).
pub(crate) fn display(
    state: Option<&State>,
    cfg: &wrendns_config::Config,
    takes_writes: bool,
) -> HashMap<String, NameMeta> {
    if takes_writes {
        state.map(all).unwrap_or_default()
    } else {
        of_entries(&crate::node_managed::applied_entries(cfg))
    }
}

/// REQ: DSC-925 (T44.9) - seeds a promoted primary's `client_name:*` notes from the inherited
/// blob without touching `state.config_version()`. Leaves `SEEDED` unset when the blob has no
/// `client_name` entries (e.g. promoted from an older N-1 primary) so the first reconcile marks
/// inherited names `unknown` with no time.
pub(crate) fn seed_entries(
    state: &State,
    entries: &[crate::node_managed::Entry],
) -> wrendns_store::state::Result<()> {
    let incoming = of_entries(entries);
    if incoming.is_empty() {
        return Ok(());
    }
    let held = all(state);
    let mut changed = false;
    for (name, meta) in incoming {
        if !held.contains_key(&name) {
            put(state, &name, meta)?;
            changed = true;
        }
    }
    if state.meta_get(SEEDED)?.is_none() {
        state.meta_set(SEEDED, Some("1"))?;
    }
    if changed {
        bump_version(state)?;
    }
    Ok(())
}

/// REQ: DSC-925 (T44.9) - clears stale `client_name:*` notes and the seeding marker on a replica
/// so a later promotion seeds cleanly from the blob it inherits.
pub(crate) fn clear_stale(state: &State) {
    let mut changed = false;
    for (k, _) in state.meta_prefix(KEY_PREFIX).unwrap_or_default() {
        if state.meta_set(&k, None).is_ok() {
            changed = true;
        }
    }
    let _ = state.meta_set(SEEDED, None);
    if changed {
        let _ = bump_version(state);
    }
}

fn put(state: &State, name: &str, meta: NameMeta) -> wrendns_store::state::Result<()> {
    let v = serde_json::to_string(&meta).unwrap_or_default();
    state.meta_set(&format!("{KEY_PREFIX}{name}"), Some(&v))
}

/// Brings the records in line with the names in force (see the module's notes). `hints` are the
/// write paths' notes, `restored_at` the time of a restore that has not been reconciled yet.
pub(crate) fn reconcile_with(
    state: &State,
    names: &[InForce],
    hints: &BTreeMap<String, NameOrigin>,
    restored_at: Option<u64>,
    now: u64,
) -> wrendns_store::state::Result<()> {
    let seeded = state.meta_get(SEEDED)?.is_some();
    let mut held = all(state);
    let mut changed = false;
    if let Some(at) = restored_at {
        for n in names {
            let meta = NameMeta {
                changed_at: Some(at),
                origin: NameOrigin::Restore,
            };
            if held.remove(&n.name) != Some(meta) {
                put(state, &n.name, meta)?;
                changed = true;
            }
        }
    } else {
        for n in names {
            if held.remove(&n.name).is_some() {
                continue;
            }
            let meta = match hints.get(&n.name) {
                Some(o) => NameMeta {
                    changed_at: Some(now),
                    origin: *o,
                },
                // The first run: names already in force were set before this record.
                None if !seeded => NameMeta::UNKNOWN,
                None if n.from_file => NameMeta {
                    changed_at: Some(now),
                    origin: NameOrigin::ConfigFile,
                },
                None => NameMeta {
                    changed_at: Some(now),
                    origin: NameOrigin::Unknown,
                },
            };
            put(state, &n.name, meta)?;
            changed = true;
        }
    }
    // A name no longer in force loses its record.
    for gone in held.keys() {
        state.meta_set(&format!("{KEY_PREFIX}{gone}"), None)?;
        changed = true;
    }
    if !seeded {
        state.meta_set(SEEDED, Some("1"))?;
    }
    if changed {
        bump_version(state)?;
    }
    Ok(())
}

/// [`reconcile_with`] with the hints left since the last reconcile and a restore marker in
/// `data_dir` (removed once it is applied). Logs and carries on when the state cannot be written.
pub(crate) fn reconcile(state: &State, names: &[InForce], data_dir: &Path, now: u64) {
    let hints = take_hints(&data_dir.to_string_lossy(), names);
    let marker = data_dir.join(RESTORE_MARKER);
    let restored_at = std::fs::read_to_string(&marker)
        .ok()
        .map(|t| t.trim().parse::<u64>().unwrap_or(now));
    match reconcile_with(state, names, &hints, restored_at, now) {
        Ok(()) => {
            if restored_at.is_some()
                && let Err(e) = std::fs::remove_file(&marker)
            {
                tracing::warn!(error = %e, "the restore marker for device names could not be removed");
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "when device names changed could not be recorded");
        }
    }
}

/// [`reconcile`] for the configuration `cfg` now in force on this node: its devices, each marked
/// as a configuration file's when no stored API entry has the name. Does nothing on a replica
/// (which reads the primary's replicated blob instead) or before the state database is open.
pub(crate) fn reconcile_in(src: &crate::http::Sources, cfg: &wrendns_config::Config) {
    if src.cluster.as_ref().is_some_and(|c| !c.is_primary()) {
        return;
    }
    let Some(auth) = src.auth.get() else {
        return;
    };
    let state = auth.state();
    let managed: std::collections::HashSet<String> = state
        .managed(crate::managed::CLIENT)
        .map(|m| m.into_iter().map(|e| e.name).collect())
        .unwrap_or_default();
    let names: Vec<InForce> = cfg
        .client
        .iter()
        .map(|c| InForce {
            name: c.name.as_str().to_owned(),
            from_file: !managed.contains(c.name.as_str()),
        })
        .collect();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    reconcile(state, &names, Path::new(cfg.node.data_dir.as_str()), now);
}

/// Leaves the restore marker in a restored data directory (`at` in Unix seconds).
pub(crate) fn mark_restored(data_dir: &Path, at: u64) -> std::io::Result<()> {
    std::fs::write(data_dir.join(RESTORE_MARKER), at.to_string())
}

#[cfg(test)]
#[path = "client_names_tests.rs"]
mod tests;
