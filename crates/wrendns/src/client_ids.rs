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

use serde_json::Value;
use tracing::{info, warn};
use wrendns_config::{ClientConfig, Config, MatchKey, SafeString, is_device_id};
use wrendns_store::state::{Managed, State};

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
    SafeString::new(&new_id()).unwrap_or_default()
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

/// The writes that give every device of `cfg` without an ID one: the stored row of a device made
/// through the API (`api`, by name) gets the ID in its body, a file's device gets a map row. The ID
/// is the map's for the name when it has one (a promoted primary's inherited map, or the blob's
/// entries while older members held the IDs out of the shared configuration), else, when `cmdb` is
/// given (the first run), the device CI one of its MACs selects, else a new `dev_` value. An ID
/// another device holds is never taken.
pub(crate) fn plan(
    cfg: &Config,
    api: &[Managed],
    map: &[(String, String)],
    cmdb: Option<&dyn Fn(&str) -> Option<String>>,
) -> Vec<Row> {
    let mut used: HashSet<String> = cfg
        .client
        .iter()
        .filter_map(|c| c.id.as_ref().map(ToString::to_string))
        .collect();
    let mut rows = Vec::new();
    for c in cfg.client.iter().filter(|c| c.id.is_none()) {
        let name = c.name.as_str();
        let from_map = map
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, id)| id.clone())
            .filter(|id| !used.contains(id));
        let from_cmdb = || {
            let look = cmdb?;
            macs_of(c)
                .iter()
                .filter_map(|m| look(m))
                .find(|id| id.starts_with("ci_") && is_device_id(id) && !used.contains(id))
        };
        let id = from_map.or_else(from_cmdb).unwrap_or_else(new_id);
        used.insert(id.clone());
        if let Some(row) = api.iter().find(|m| m.name == name) {
            let Ok(Value::Object(mut body)) = serde_json::from_str::<Value>(&row.body) else {
                continue;
            };
            body.insert("id".to_owned(), Value::String(id));
            rows.push((
                crate::managed::CLIENT.to_owned(),
                name.to_owned(),
                Value::Object(body).to_string(),
            ));
        } else {
            rows.push((
                KIND.to_owned(),
                name.to_owned(),
                serde_json::json!({ "id": id }).to_string(),
            ));
        }
    }
    rows
}

/// Gives every device of `cfg` (the configuration about to be in force on this node, which takes
/// the writes) that has no ID one, in one stored write (one configuration version). Returns whether
/// it wrote anything: the caller then builds the configuration again. A node without `state.db`
/// yet, or one that cannot write it, mints nothing and says why in the log (DNS is unaffected).
pub(crate) fn mint(cfg: &Config) -> bool {
    let data_dir = Path::new(cfg.node.data_dir.as_str());
    let path = data_dir.join("state.db");
    if !path.is_file() {
        return false;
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

/// [`mint`] on an open `state`; `data_dir` holds `cmdb.db`, if there is one.
pub(crate) fn mint_in(state: &State, cfg: &Config, data_dir: &Path) -> bool {
    let first = matches!(state.meta_get(MINTED), Ok(None));
    if !first && cfg.client.iter().all(|c| c.id.is_some()) {
        return false;
    }
    let api = state.managed(crate::managed::CLIENT).unwrap_or_default();
    let map = map_of(state);
    let lookup = if first {
        match wrendns_store::cmdb::DeviceLookup::open(
            &data_dir.join(wrendns_store::cmdb::FILE_NAME),
        ) {
            Ok(l) => l,
            Err(e) => {
                warn!("the CMDB's device ids can't be read for the device IDs: {e}");
                None
            }
        }
    } else {
        None
    };
    let look = |mac: &str| -> Option<String> {
        let l = lookup.as_ref()?;
        match l.device_of_mac(mac) {
            Ok(id) => id,
            Err(e) => {
                warn!("the CMDB's device ids can't be read for the device IDs: {e}");
                None
            }
        }
    };
    let rows = plan(
        cfg,
        &api,
        &map,
        lookup
            .is_some()
            .then_some(&look as &dyn Fn(&str) -> Option<String>),
    );
    let mut wrote = false;
    if !rows.is_empty() {
        let refs: Vec<(&str, &str, &str)> = rows
            .iter()
            .map(|(k, n, b)| (k.as_str(), n.as_str(), b.as_str()))
            .collect();
        match state.put_managed_batch(&refs, None, now_secs(), BY) {
            Ok(_) => {
                let from_cmdb = rows
                    .iter()
                    .filter(|(_, _, b)| id_of_any(b).is_some_and(|id| id.starts_with("ci_")))
                    .count();
                info!(
                    devices = rows.len(),
                    from_cmdb, "configured devices were given their device IDs"
                );
                wrote = true;
            }
            Err(e) => {
                warn!("device IDs can't be stored now: {e}");
                return false;
            }
        }
    }
    if first && let Err(e) = state.meta_set(MINTED, Some("1")) {
        warn!("the first run of device IDs can't be recorded: {e}");
    }
    wrote
}

/// The `id` of a stored body (a map row or a device row).
fn id_of_any(body: &str) -> Option<String> {
    id_of_body(body)
}

/// REQ: DSC-919 (T42.1) - the shared configuration as published while a member does not know the
/// IDs: every device without `id` (`client` refuses unknown fields on an older build).
pub(crate) fn strip_shared(shared: &mut Value) {
    if let Some(list) = shared.get_mut("client").and_then(Value::as_array_mut) {
        for c in list {
            if let Some(o) = c.as_object_mut() {
                o.remove("id");
            }
        }
    }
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
