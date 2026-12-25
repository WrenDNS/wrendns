// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-919, API-909 (T42.1; ADR-1118 points 2 and 3, ADR-1123 point 12) - the opaque registry
//! ID of a configured device (`[[client]] id`).
//!
//! An ID is `ci_` or `dev_` and 32 lowercase hexadecimal characters, minted once by the node that
//! takes the writes (a standalone node or the primary) and never reissued: a rename, a MAC change
//! and a group change keep it, and so does the removal of `cmdb.db`, because nothing reads it back
//! from there after the first run.
//!
//! Where it is kept:
//! - a device made through the API carries it in its stored row (the write that makes the device
//!   mints it, and a rename or an edit carries it over);
//! - a device a configuration file defines with `id` carries it in the file;
//! - a device a file defines without `id` gets one from the node's name-to-ID map, the node-managed
//!   kind `client_id` (by the device's name, body `{"id": …}`), which travels to the members in the
//!   manifest's node-managed blob and is seeded by a promoted primary like the other node-managed
//!   kinds. A rename in the file is therefore a new device with a new ID, unless the `id` line the
//!   UI offers was copied into the entry first.
//!
//! The IDs are settled after the configuration about to be in force is built: a device with none
//! gets one ([`mint`]), and the configuration is built again with it. On the first run (the upgrade
//! that adds IDs), a device whose MAC matcher selects a device CI in an existing `cmdb.db` takes
//! that CI's id verbatim; every other device, and every device on a later run, gets a new `dev_`
//! value. Nothing here is on the DNS path (CLU-004).

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::Value;
use tracing::{info, warn};
use wrendns_config::{ClientConfig, Config, MatchKey, SafeString, is_device_id};
use wrendns_store::state::{Managed, ManagedError, State};

/// The node-managed kind of the name-to-ID map.
pub(crate) const KIND: &str = "client_id";
/// Set in `meta` once the first run settled every device: the CMDB's CI ids are read on that run
/// only.
const MINTED: &str = "client_ids_minted";
/// Who the version history names for the node's own writes of IDs.
const BY: &str = "wrendns (device IDs)";

/// A new `dev_` ID: 128 random bits, never derived from a MAC.
pub(crate) fn new_id() -> String {
    let n: u128 = rand::random();
    format!("dev_{n:032x}")
}

/// [`new_id`] as the configuration's string type.
pub(crate) fn new_safe_id() -> SafeString {
    // A `dev_` ID is plain ASCII: it is always a valid string.
    SafeString::new(new_id()).unwrap_or_default()
}

/// The ID a map row holds, if it has the ID's form.
fn id_of_body(body: &str) -> Option<String> {
    let v: Value = serde_json::from_str(body).ok()?;
    let id = v.get("id")?.as_str()?;
    is_device_id(id).then(|| id.to_owned())
}

/// The name-to-ID map in `state` (a row that does not hold an ID of the right form is skipped).
pub(crate) fn map_of(state: &State) -> Vec<(String, String)> {
    match state.managed(KIND) {
        Ok(rows) => rows
            .into_iter()
            .filter_map(|m| id_of_body(&m.body).map(|id| (m.name, id)))
            .collect(),
        Err(e) => {
            warn!("the device ID map is unavailable: {e}");
            Vec::new()
        }
    }
}

/// The names whose map row is marked `"own": true`: the entry of that name was last seen holding
/// the row's ID in its own `id` line (REQ: DSC-919, third review of T42.1). Members read only `id`
/// from a row, so the mark is ignored by them.
pub(crate) fn own_of(state: &State) -> Vec<String> {
    state
        .managed(KIND)
        .unwrap_or_default()
        .into_iter()
        .filter(|m| {
            serde_json::from_str::<Value>(&m.body)
                .is_ok_and(|v| v.get(OWN).and_then(Value::as_bool) == Some(true))
        })
        .map(|m| m.name)
        .collect()
}

/// The member of a map row that marks it as held by its entry's own `id` line ([`own_of`]).
const OWN: &str = "own";

/// A map row's body: the ID, and the mark when the entry holds it itself.
fn map_body(id: &str, own: bool) -> String {
    if own {
        serde_json::json!({ "id": id, OWN: true }).to_string()
    } else {
        serde_json::json!({ "id": id }).to_string()
    }
}

/// Gives each device of `cfg` that has no `id` the one `map` holds for its name, unless another
/// device already holds it (two devices never share an ID, so the configuration stays valid).
pub(crate) fn overlay(cfg: &mut Config, map: &[(String, String)]) {
    if map.is_empty() {
        return;
    }
    let mut used: HashSet<String> = cfg
        .client
        .iter()
        .filter_map(|c| c.id.as_ref().map(ToString::to_string))
        .collect();
    for c in cfg.client.iter_mut().filter(|c| c.id.is_none()) {
        let Some((_, id)) = map.iter().find(|(n, _)| n == c.name.as_str()) else {
            continue;
        };
        if used.contains(id) {
            continue;
        }
        if let Ok(s) = SafeString::new(id) {
            used.insert(id.clone());
            c.id = Some(s);
            // REQ: DSC-919 (second review of T42.1) - marked: this device does not hold the ID
            // itself, so [`plan`] keeps the map's entry for it.
            cfg.client_id_from_map.push(c.name.to_string());
        }
    }
}

/// The MACs a device is matched by, as `cmdb.db` keys them (`aa:bb:cc:dd:ee:ff`).
fn macs_of(c: &ClientConfig) -> Vec<String> {
    c.match_keys
        .iter()
        .filter_map(|k| match MatchKey::parse(k) {
            Ok(MatchKey::Mac(m)) if m != [0; 6] && m != [0xff; 6] => Some(
                m.iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(":"),
            ),
            _ => None,
        })
        .collect()
}

/// One write of [`plan`]: `(kind, name, body)`.
pub(crate) type Row = (String, String, String);

/// The device CI a MAC selects in the CMDB (the upgrade's read).
pub(crate) type CiLookup<'a> = &'a dyn Fn(&str) -> Option<String>;

/// What [`plan`] settles: the rows to write, the map rows to remove, the file devices left without
/// an ID because their map entry's ID is another device's (`(name, id)`), and whether `cfg` lacks
/// an ID the store already holds (it was built before another writer stored it: build again).
#[derive(Debug, Default)]
pub(crate) struct Plan {
    pub(crate) puts: Vec<Row>,
    pub(crate) removes: Vec<(String, String)>,
    pub(crate) held: Vec<(String, String)>,
    pub(crate) stale: bool,
}

impl Plan {
    fn is_empty(&self) -> bool {
        self.puts.is_empty() && self.removes.is_empty()
    }
}

/// The writes that give every device of `cfg` without an ID one, and keep the name-to-ID map to the
/// devices the files define.
///
/// Where a device comes from is what the merge recorded (`cfg.client_stored`), never a comparison
/// of a file's device with a stored row (REQ: DSC-919, second review of T42.1): a file's device
/// identical to the row it shadows is still the file's.
///
/// - A device in force from a stored row keeps its ID in that row: the row's own, else the one the build gave it from the map (a promoted primary's seeded
///   entries, or the blob's while older members held the IDs out), else, when `cmdb` is given (the
///   first run), the device CI one of its MACs selects, else a new `dev_` value. Its map row, if
///   any, is removed in the same write: the map holds only the files' devices, so a deleted
///   device's ID is never given to a later device of the same name.
/// - A device a file defines without `id` gets a map row, never a write to a stored row of the same
///   name that it shadows (REQ: DSC-919, review of T42.1): the map's ID for the name, else the
///   shadowed row's ID (so a device moved from the API into a file keeps it), else the CMDB's, else
///   a new one. When the map's ID for its name is another device's (an `id` line copied into the
///   wrong entry), the device is left without one and the map row is kept, so removing the
///   mistaken line gives it back (`held`).
/// - A device a file defines with the `id` its map row holds (the line the UI offers, copied into
///   the entry) holds the ID itself now: the map row is kept and marked as the entry's own (`own`,
///   REQ: DSC-919, third review of T42.1), so taking the line out again gives the device its ID
///   back from the row (the mark then goes), while a rename in the file that takes the line along
///   leaves the old name free: a later entry under the old name without `id`, whose marked row's
///   ID another device holds, is a new device with a new ID in that row. An unmarked row whose ID
///   another device holds stays as it is (the wrong paste above). A map row whose name no device
///   in force has is removed when a device holds its ID: the entry was renamed with its `id` line,
///   and the row could never be applied again (REQ: DSC-919, second review of T42.1).
///
/// An ID another device holds is never taken. `cfg` may be older than `api` and `map` (another
/// writer stored IDs meanwhile): an ID already stored for the device is then kept, not replaced.
pub(crate) fn plan(
    cfg: &Config,
    api: &[Managed],
    map: &[(String, String)],
    own: &[String],
    cmdb: Option<CiLookup<'_>>,
) -> Plan {
    let mut used: HashSet<String> = cfg
        .client
        .iter()
        .filter_map(|c| c.id.as_ref().map(ToString::to_string))
        .collect();
    let mut out = Plan::default();
    for c in &cfg.client {
        let name = c.name.as_str();
        let row = api.iter().find(|m| m.name == name);
        let stored = row.and_then(|m| serde_json::from_str::<ClientConfig>(&m.body).ok());
        let stored_id = stored
            .as_ref()
            .and_then(|r| r.id.as_ref())
            .map(ToString::to_string)
            .filter(|id| is_device_id(id));
        let map_id = map
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, id)| id.clone());
        let from_cmdb = |used: &HashSet<String>| {
            let look = cmdb?;
            macs_of(c)
                .iter()
                .filter_map(|m| look(m))
                .find(|id| id.starts_with("ci_") && is_device_id(id) && !used.contains(id))
        };
        let from_api = cfg.client_stored.iter().any(|n| n == name);
        if from_api && let Some(row) = row {
            let id = if let Some(id) = &c.id {
                id.to_string()
            } else {
                let id = stored_id
                    .clone()
                    .filter(|id| !used.contains(id))
                    .or_else(|| map_id.clone().filter(|id| !used.contains(id)))
                    .or_else(|| from_cmdb(&used))
                    .unwrap_or_else(new_id);
                if stored_id.as_deref() == Some(id.as_str()) {
                    out.stale = true;
                }
                used.insert(id.clone());
                id
            };
            if stored_id.as_deref() != Some(id.as_str()) {
                let Ok(Value::Object(mut body)) = serde_json::from_str::<Value>(&row.body) else {
                    continue;
                };
                body.insert("id".to_owned(), Value::String(id));
                out.puts.push((
                    crate::managed::CLIENT.to_owned(),
                    name.to_owned(),
                    Value::Object(body).to_string(),
                ));
            }
            if map_id.is_some() {
                out.removes.push((KIND.to_owned(), name.to_owned()));
            }
            continue;
        }
        let marked = own.iter().any(|n| n == name);
        if let Some(id) = &c.id {
            // REQ: DSC-919 (third review of T42.1) - the entry holds its map row's ID itself: the
            // row is marked, and kept. Given the ID back from the row (the line taken out again),
            // the mark goes.
            let in_line = !cfg.client_id_from_map.iter().any(|n| n == name);
            if map_id.as_deref() == Some(id.as_str()) && in_line != marked {
                out.puts
                    .push((KIND.to_owned(), name.to_owned(), map_body(id, in_line)));
            }
            continue;
        }
        if let Some(id) = &map_id
            && used.contains(id)
            && !marked
        {
            out.held.push((name.to_owned(), id.clone()));
            continue;
        }
        // REQ: DSC-919 (third review of T42.1) - a marked row whose ID another device holds: the
        // entry was renamed with its line, and this is a new device under the old name.
        let map_id = map_id.filter(|id| !used.contains(id));
        let id = map_id
            .clone()
            .or_else(|| stored_id.clone().filter(|id| !used.contains(id)))
            .or_else(|| from_cmdb(&used))
            .unwrap_or_else(new_id);
        used.insert(id.clone());
        if map_id.as_deref() == Some(id.as_str()) {
            out.stale = true;
        } else {
            out.puts
                .push((KIND.to_owned(), name.to_owned(), map_body(&id, false)));
        }
    }
    // REQ: DSC-919 (second review of T42.1) - a map row for a name no device in force has, whose ID
    // a device holds: renamed with its `id` line.
    for (name, id) in map {
        if !cfg.client.iter().any(|c| c.name.as_str() == name)
            && cfg
                .client
                .iter()
                .any(|c| c.id.as_ref().is_some_and(|x| x.as_str() == id))
        {
            out.removes.push((KIND.to_owned(), name.clone()));
        }
    }
    out
}

/// REQ: DSC-919 (review of T42.1) - set once the server process holds the data directory's lock:
/// only that process mints IDs. A command-line load (`wrendns audit list`, `auth setup-token`, ...)
/// applies the stored IDs and writes nothing, so it never races the server's own minting. Tests
/// mint as the server does.
static MINTS: AtomicBool = AtomicBool::new(cfg!(test));

/// Lets this process mint IDs (the server, once it holds the data directory's lock).
pub(crate) fn enable_minting() {
    MINTS.store(true, Ordering::Relaxed);
}

/// Whether this process mints IDs.
pub(crate) fn mints() -> bool {
    MINTS.load(Ordering::Relaxed)
}

/// Gives every device of `cfg` (the configuration about to be in force on this node, which takes
/// the writes) that has no ID one, in one stored write (one configuration version). Returns whether
/// the configuration must be built again: it wrote, or `cfg` lacks IDs the store already holds. A
/// node without `state.db` yet, or one that cannot write it, mints nothing and says why in the log
/// (DNS is unaffected).
pub(crate) fn mint(cfg: &Config) -> bool {
    mint_with(cfg, false)
}

/// [`mint`], creating `state.db` first when `create` and the node has none yet but has a device
/// without an ID: the server's start, once it holds the data directory (REQ: DSC-919, second
/// review of T42.1), so a fresh node has its IDs before it serves anything.
pub(crate) fn mint_with(cfg: &Config, create: bool) -> bool {
    let data_dir = Path::new(cfg.node.data_dir.as_str());
    let path = data_dir.join("state.db");
    if !path.is_file() {
        if !create || cfg.client.iter().all(|c| c.id.is_some()) {
            return false;
        }
        if let Err(e) = std::fs::create_dir_all(data_dir) {
            warn!("device IDs can't be given now: {}: {e}", data_dir.display());
            return false;
        }
    }
    let state = match State::open(&path) {
        Ok(s) => s,
        Err(e) => {
            warn!("device IDs can't be given now: {e}");
            return false;
        }
    };
    mint_in(&state, cfg, data_dir)
}

/// How often [`mint_in`] plans again after another writer changed the configuration meanwhile.
const ATTEMPTS: usize = 4;

/// [`mint`] on an open `state`; `data_dir` holds `cmdb.db`, if there is one.
///
/// REQ: DSC-919 (review of T42.1) - first writer wins: the rows and the map are read, the plan made
/// and the write refused unless the configuration version is still the one read, so two minters
/// never store two IDs for one device; the loser plans again on what the winner stored, and keeps
/// it.
pub(crate) fn mint_in(state: &State, cfg: &Config, data_dir: &Path) -> bool {
    let first = matches!(state.meta_get(MINTED), Ok(None));
    // REQ: DSC-919 (ADR-1118 point 3) - the CMDB's device CIs are read on the first run only.
    let lookup = if first {
        crate::cmdb::device_ids::lookup(data_dir)
    } else {
        None
    };
    let mut wrote = false;
    let mut settled = false;
    let mut held = Vec::new();
    for _ in 0..ATTEMPTS {
        let version = match state.config_version() {
            Ok(v) => v,
            Err(e) => {
                warn!("device IDs can't be given now: {e}");
                return false;
            }
        };
        // REQ: DSC-919 (ADR-1190) - what cannot be read may hold a device's ID.
        let (api, kept) = (state.managed(crate::managed::CLIENT), state.managed(KIND));
        let (Ok(api), Ok(_)) = (api, kept) else {
            warn!("device IDs can't be given now: the stored ones can't be read");
            return false;
        };
        let map = map_of(state);
        let own = own_of(state);
        let p = match &lookup {
            Some(look) => plan(cfg, &api, &map, &own, Some(look as CiLookup<'_>)),
            None => plan(cfg, &api, &map, &own, None),
        };
        held.clone_from(&p.held);
        if p.is_empty() {
            settled = true;
            // REQ: DSC-919 (second review of T42.1) - nothing to write, but `cfg` was built before
            // another writer stored IDs it lacks: the caller builds again.
            wrote = p.stale;
            break;
        }
        if store(state, &p, version) {
            wrote = true;
            settled = true;
            break;
        }
        if !matches!(
            state.config_version(),
            Ok(v) if v != version
        ) {
            // Not another writer: the store failed, and said why.
            return false;
        }
    }
    for (name, id) in &held {
        warn!(device = %name, id = %id, "a configured device has no registry ID: the ID this node keeps for it is written as another device's `id` in a config file (remove the mistaken line, or give this device its own `id`)");
    }
    if !settled {
        warn!(
            "device IDs can't be given now: the configuration kept changing; the next reload tries again"
        );
    }
    if first
        && settled
        && let Err(e) = state.meta_set(MINTED, Some("1"))
    {
        warn!("the first run of device IDs can't be recorded: {e}");
    }
    wrote
}

/// Stores `p` if the configuration version is still `version`; `false` on a conflict (another
/// writer stored first) or a failure (logged).
fn store(state: &State, p: &Plan, version: u64) -> bool {
    let puts: Vec<(&str, &str, &str)> = p
        .puts
        .iter()
        .map(|(k, n, b)| (k.as_str(), n.as_str(), b.as_str()))
        .collect();
    let removes: Vec<(&str, &str)> = p
        .removes
        .iter()
        .map(|(k, n)| (k.as_str(), n.as_str()))
        .collect();
    match state.put_and_remove_managed(&puts, &removes, Some(version), now_secs(), BY, None) {
        Ok(_) => {
            let from_cmdb = p
                .puts
                .iter()
                .filter(|(_, _, b)| id_of_any(b).is_some_and(|id| id.starts_with("ci_")))
                .count();
            info!(
                devices = p.puts.len(),
                from_cmdb, "configured devices were given their device IDs"
            );
            true
        }
        Err(ManagedError::VersionConflict { .. }) => false,
        Err(e) => {
            warn!("device IDs can't be stored now: {e}");
            false
        }
    }
}

/// The `id` of a stored body (a map row or a device row).
fn id_of_any(body: &str) -> Option<String> {
    id_of_body(body)
}

/// REQ: DSC-919 (T42.1) - the shared configuration as published while a member does not know the
/// IDs: every device without `id` (`client` refuses unknown fields on an older build). Returns the
/// IDs it took out, `(name, id)`: they travel in the node-managed blob meanwhile
/// ([`crate::node_managed::strip_ids`]), so a member that knows them still gives every device its
/// ID, a file's device with an `id` line included (review of T42.1).
pub(crate) fn strip_shared(shared: &mut Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(list) = shared.get_mut("client").and_then(Value::as_array_mut) {
        for c in list {
            if let Some(o) = c.as_object_mut()
                && let Some(id) = o.remove("id")
                && let (Some(id), Some(name)) = (id.as_str(), o.get("name").and_then(Value::as_str))
                && is_device_id(id)
            {
                out.push((name.to_owned(), id.to_owned()));
            }
        }
    }
    out
}

/// REQ: DSC-919, CLU-010 (T31.10a) - the shared configuration as published while a member does not
/// know `[[client]] owner`: every device without it (`client` refuses unknown fields on an older
/// build). The owner is shown only, so nothing else needs it meanwhile.
pub(crate) fn strip_owners(shared: &mut Value) {
    if let Some(list) = shared.get_mut("client").and_then(Value::as_array_mut) {
        for c in list {
            if let Some(o) = c.as_object_mut() {
                o.remove("owner");
            }
        }
    }
}

/// REQ: DSC-919, CLU-010 (T31.10a) - `blob` as published while a member does not know the owner:
/// no `client` row carries one (an older build refuses such a row when a promoted replica adopts
/// the rows); each owner moves into a `client_owner` entry of the same device, which an older build
/// skips and a newer replica promoted meanwhile puts back ([`crate::node_managed::fold_owners`]). A
/// blob that is not a document is returned as it was.
pub(crate) fn strip_owners_blob(blob: &[u8]) -> Vec<u8> {
    let Ok(mut doc) = serde_json::from_slice::<crate::node_managed::Doc>(blob) else {
        return blob.to_vec();
    };
    let mut held = Vec::new();
    for e in &mut doc.entries {
        if e.kind == crate::managed::CLIENT
            && let Some(o) = e.body.as_object_mut()
            && let Some(owner) = o.remove("owner")
            && owner.is_string()
        {
            held.push(crate::node_managed::Entry {
                kind: crate::node_managed::OWNER_HELD.to_owned(),
                name: e.name.clone(),
                body: serde_json::json!({ "owner": owner }),
            });
        }
    }
    doc.entries.extend(held);
    doc.entries
        .sort_by(|a, b| (&a.kind, &a.name).cmp(&(&b.kind, &b.name)));
    serde_json::to_vec(&doc).unwrap_or_else(|_| blob.to_vec())
}

/// The map rows of `entries` as `(name, id)`.
pub(crate) fn map_of_entries(entries: &[crate::node_managed::Entry]) -> Vec<(String, String)> {
    entries
        .iter()
        .filter(|e| e.kind == KIND)
        .filter_map(|e| {
            let id = e.body.get("id")?.as_str()?;
            is_device_id(id).then(|| (e.name.clone(), id.to_owned()))
        })
        .collect()
}

/// The names in `cfg` whose device's ID is the node's map entry (a file's device without `id`):
/// what the UI warns about before a rename, with the line to add to the file.
pub(crate) fn from_map(
    file: &Config,
    cfg: &Config,
    map: &BTreeMap<String, String>,
) -> HashSet<String> {
    cfg.client
        .iter()
        .filter(|c| {
            let in_file = file.client.iter().find(|f| f.name == c.name);
            in_file.is_some_and(|f| f.id.is_none())
                && c.id
                    .as_ref()
                    .is_some_and(|id| map.get(c.name.as_str()) == Some(&id.to_string()))
        })
        .map(|c| c.name.to_string())
        .collect()
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
#[path = "client_ids_tests.rs"]
mod tests;
