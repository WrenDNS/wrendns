// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-919, DSC-901 (T31.10a; ADR-1118 point 2) - the CMDB companion's display hint.
//!
//! The companion's only write to the node: for one registry device (by its opaque `id`), the
//! configuration item's `uid`, a confirmed name and a confirmed class. It is node-managed state,
//! the kind `cmdb_hint` keyed by the device's ID, stored by the node that takes the writes (a
//! standalone node or the primary) and carried to the members in the manifest's node-managed blob,
//! which an older member skips (CLU-010). At most one hint per registry device: a write replaces
//! the last, a hint for an ID no configured device holds is refused (404), and the node that takes
//! the writes drops the hints of devices that are gone at each write and each reload, so the table
//! never outgrows the registry.
//!
//! **Containment (DSC-901).** A hint value is read in exactly one place, [`display`], the
//! display-name order, which the device list (`GET /api/v1/clients`) calls to show the hint beside
//! the configured name. Nothing on the DNS path, in client matching, `identify`, filtering, groups,
//! policy or the inventory reads it, and the configured name always comes first: the hint never
//! names a device in DNS, matches a client or chooses a group
//! (`dsc_901_no_policy_code_reads_the_cmdb` checks this). A hint older than 7 days is shown marked
//! stale and is never removed by time.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::warn;
use wrendns_api::cmdb_hint_api::{
    CmdbHintInfo, CmdbHintInput, CmdbHintWrite, STALE_AFTER_SECS, check,
};
use wrendns_config::Config;
use wrendns_store::state::{ManagedError, State};

/// The node-managed kind of the hints (by device ID).
pub(crate) const KIND: &str = "cmdb_hint";
/// Who the version history names when the node drops the hints of devices that are gone.
const BY: &str = "wrendns (CMDB hints)";
/// The field a hint's name is hashed under at privacy level 1 and above (REQ: DSC-919; review of
/// T31.10a): apart from the owner's and the inventory's names, so one cannot test a guess at another.
const LABEL_FIELD: &str = "cmdb_hint";
/// A hint confirmed again unchanged (the same uid, name and class) within this long of the last
/// write is not stored again: no new version and no reload (review of T31.10a; ADR-1118 note
/// (m)(1)). Well inside the 7 days after which a hint is shown stale.
pub(crate) const REFRESH_AFTER_SECS: u64 = 86_400;

/// One stored hint (the row's body; the row's name is the device's registry ID).
///
/// Private to this module with its fields (review of T31.10a): no other file can read a hint's
/// value but through [`display`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Hint {
    uid: String,
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    class: Option<String>,
    /// When it was written (Unix seconds).
    at: u64,
}

impl Hint {
    /// A stored body, checked again as a write checks it: a row a newer build or a damaged blob
    /// wrote that this build would refuse is not shown.
    fn of_body(body: &Value) -> Option<Self> {
        let h: Self = serde_json::from_value(body.clone()).ok()?;
        let input = CmdbHintInput {
            uid: h.uid.clone(),
            name: h.name.clone(),
            class: h.class.clone(),
        };
        // The write's own check, and a name already in its cleaned form.
        let ok = check(&input).is_ok_and(|clean| clean == h.name);
        ok.then_some(h)
    }

    /// As the API shows it at privacy level `level`, `now` (Unix seconds).
    fn info(&self, level: u8, now: u64) -> CmdbHintInfo {
        CmdbHintInfo {
            uid: self.uid.clone(),
            name: if level == 0 {
                self.name.clone()
            } else {
                crate::api_backend::hashed_label(LABEL_FIELD, &self.name)
            },
            class: self.class.clone(),
            at: self.at,
            stale: now.saturating_sub(self.at) > STALE_AFTER_SECS,
            name_hidden: level > 0,
        }
    }
}

/// Where a device's shown name comes from, in the display-name order (DSC-919): the configured
/// name, else the CMDB hint's name, else the inventory's ranked name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NameFrom {
    Configured,
    Hint,
    Inventory,
}

/// REQ: DSC-919, DSC-901 (ADR-1118 point 2) - the display-name order: the configured name, else the
/// hint's name, else the inventory's ranked name. Display only: nothing that answers a query,
/// matches a client or chooses a group calls it.
fn display_name<'a>(
    configured: Option<&'a str>,
    hint: Option<&'a str>,
    inventory: Option<&'a str>,
) -> Option<(&'a str, NameFrom)> {
    let some = |s: Option<&'a str>| s.filter(|s| !s.trim().is_empty());
    some(configured)
        .map(|n| (n, NameFrom::Configured))
        .or_else(|| some(hint).map(|n| (n, NameFrom::Hint)))
        .or_else(|| some(inventory).map(|n| (n, NameFrom::Inventory)))
}

/// The registry IDs of `cfg`'s devices.
fn registry(cfg: &Config) -> HashSet<&str> {
    cfg.client
        .iter()
        .filter_map(|c| c.id.as_ref().map(wrendns_config::SafeString::as_str))
        .collect()
}

/// The stored hints by device ID (rows that do not read as a hint are skipped).
fn rows(state: &State) -> Vec<(String, Hint)> {
    match state.managed(KIND) {
        Ok(rows) => rows
            .into_iter()
            .filter_map(|m| {
                let v: Value = serde_json::from_str(&m.body).ok()?;
                Hint::of_body(&v).map(|h| (m.name, h))
            })
            .collect(),
        Err(e) => {
            warn!("the CMDB hints are unavailable: {e}");
            Vec::new()
        }
    }
}

/// The hints of a blob's entries, by device ID.
fn of_entries(entries: &[crate::node_managed::Entry]) -> Vec<(String, Hint)> {
    entries
        .iter()
        .filter(|e| e.kind == KIND)
        .filter_map(|e| Hint::of_body(&e.body).map(|h| (e.name.clone(), h)))
        .collect()
}

/// REQ: DSC-919, DSC-901 - **the one reader of hint values**: for each device of `cfg` that has
/// a hint, what the device list shows beside its configured name, by the device's configured
/// name. `takes_writes` says where the hints are: this node's rows (a standalone node or the
/// primary), else the node-managed blob it last applied (a member). Only devices of the registry
/// are given one. The display-name order decides how each is shown: a registry device always has
/// its configured name, so the hint is shown beside it, never in its place.
pub(crate) fn display(
    state: Option<&State>,
    cfg: &Config,
    takes_writes: bool,
    level: u8,
    now: u64,
) -> HashMap<String, CmdbHintInfo> {
    let hints = if takes_writes {
        state.map(rows).unwrap_or_default()
    } else {
        of_entries(&crate::node_managed::applied_entries(cfg))
    };
    if hints.is_empty() {
        return HashMap::new();
    }
    let by_id: HashMap<String, Hint> = hints.into_iter().collect();
    let mut out = HashMap::new();
    for c in &cfg.client {
        let Some(h) = c.id.as_ref().and_then(|id| by_id.get(id.as_str())) else {
            continue;
        };
        // The order: the configured name is shown; the hint goes beside it.
        if matches!(
            display_name(Some(c.name.as_str()), Some(&h.name), None),
            Some((_, NameFrom::Configured))
        ) {
            out.insert(c.name.to_string(), h.info(level, now));
        }
    }
    out
}

/// Why a hint write failed.
#[derive(Debug)]
pub(crate) enum WriteError {
    /// No configured device holds the ID.
    NotFound,
    Store(ManagedError),
}

/// What a write stored: the configuration version after it, the hint it replaced, the hint now,
/// and whether anything was stored (`false`: the same hint confirmed again within
/// [`REFRESH_AFTER_SECS`]; the version is the one in force).
pub(crate) struct Written {
    pub(crate) changed: bool,
    pub(crate) version: u64,
    pub(crate) before: Option<CmdbHintInfo>,
    pub(crate) after: CmdbHintInfo,
}

/// REQ: DSC-919 - stores `w` for the registry device `w.id` of `cfg` (the configuration a write is
/// judged against), replacing its hint, and in the same write drops the hints of devices that are
/// no longer in the registry. `w` is already checked (`cmdb_hint_api::check`).
pub(crate) fn write(
    state: &State,
    cfg: &Config,
    w: &CmdbHintWrite,
    level: u8,
    now: u64,
) -> Result<Written, WriteError> {
    let ids = registry(cfg);
    if !ids.contains(w.id.as_str()) {
        return Err(WriteError::NotFound);
    }
    let stored = state
        .managed(KIND)
        .map_err(|e| WriteError::Store(e.into()))?;
    let had = stored
        .iter()
        .find(|m| m.name == w.id)
        .and_then(|m| serde_json::from_str::<Value>(&m.body).ok())
        .and_then(|v| Hint::of_body(&v));
    let before = had.as_ref().map(|h| h.info(level, now));
    let removes: Vec<(&str, &str)> = stored
        .iter()
        .filter(|m| !ids.contains(m.name.as_str()))
        .map(|m| (KIND, m.name.as_str()))
        .collect();
    // The same hint again, recently written, with nothing to drop: nothing to store.
    if let Some(h) = &had
        && removes.is_empty()
        && h.uid == w.uid
        && h.name == w.name
        && h.class == w.class
        && now.saturating_sub(h.at) < REFRESH_AFTER_SECS
    {
        let version = state
            .config_version()
            .map_err(|e| WriteError::Store(e.into()))?;
        return Ok(Written {
            changed: false,
            version,
            before: before.clone(),
            after: h.info(level, now),
        });
    }
    let hint = Hint {
        uid: w.uid.clone(),
        name: w.name.clone(),
        class: w.class.clone(),
        at: now,
    };
    let body = serde_json::to_string(&hint).unwrap_or_default();
    let version = state
        .put_and_remove_managed(
            &[(KIND, w.id.as_str(), &body)],
            &removes,
            None,
            now,
            &w.by,
            None,
        )
        .map_err(WriteError::Store)?;
    Ok(Written {
        changed: true,
        version,
        before,
        after: hint.info(level, now),
    })
}

/// REQ: DSC-919 - drops the hints of devices no longer in `cfg`'s registry, on the node that takes
/// the writes (called after the configuration in force is built). Returns whether it wrote. A node
/// without `state.db`, or one that cannot write it, drops nothing and says why in the log (DNS is
/// unaffected).
pub(crate) fn prune(cfg: &Config) -> bool {
    let path = Path::new(cfg.node.data_dir.as_str()).join("state.db");
    if !path.is_file() {
        return false;
    }
    match State::open(&path) {
        Ok(state) => prune_in(&state, cfg),
        Err(e) => {
            warn!("the CMDB hints of removed devices can't be dropped now: {e}");
            false
        }
    }
}

/// [`prune`] on an open `state`.
pub(crate) fn prune_in(state: &State, cfg: &Config) -> bool {
    let ids = registry(cfg);
    let Ok(stored) = state.managed(KIND) else {
        return false;
    };
    let removes: Vec<(&str, &str)> = stored
        .iter()
        .filter(|m| !ids.contains(m.name.as_str()))
        .map(|m| (KIND, m.name.as_str()))
        .collect();
    if removes.is_empty() {
        return false;
    }
    match state.put_and_remove_managed(&[], &removes, None, now_secs(), BY, None) {
        Ok(_) => true,
        Err(e) => {
            warn!("the CMDB hints of removed devices can't be dropped now: {e}");
            false
        }
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
#[path = "cmdb_hint_tests.rs"]
mod tests;
