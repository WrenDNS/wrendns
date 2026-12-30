// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-919 (T42.1, ADR-1118 point 3) - the reads of the CMDB's device ids for the rest of the node:
//! on the upgrade that adds registry IDs, the device CI a configured device's MAC selects in an
//! existing `cmdb.db`, whose id the device takes verbatim (`crate::client_ids`), from the file opened
//! read-only and never created; and [`of_macs`], from the CMDB that runs here. Nothing here is on the
//! DNS path.

use std::collections::HashMap;
use std::path::Path;

use tracing::warn;
use wrendns_store::cmdb::{DeviceLookup, FILE_NAME};

/// The lookup of the device CI a MAC (`aa:bb:cc:dd:ee:ff`) selects in `<data_dir>/cmdb.db`, or
/// `None` when there is no such file (an installation that never turned the CMDB on) or it cannot
/// be read (logged).
pub(crate) fn lookup(data_dir: &Path) -> Option<impl Fn(&str) -> Option<String>> {
    let l = match DeviceLookup::open(&data_dir.join(FILE_NAME)) {
        Ok(l) => l?,
        Err(e) => {
            warn!("the CMDB's device ids can't be read for the device IDs: {e}");
            return None;
        }
    };
    Some(move |mac: &str| match l.device_of_mac(mac) {
        Ok(id) => id,
        Err(e) => {
            warn!("the CMDB's device ids can't be read for the device IDs: {e}");
            None
        }
    })
}

/// REQ: API-917 (ADR-1237 point 17) - the device CI of each of `macs` (`aa:bb:cc:dd:ee:ff`), while the CMDB runs on
/// this node; nothing when it is off or somewhere else.
pub(crate) fn of_macs(rt: &super::runtime::Runtime, macs: &[String]) -> HashMap<String, String> {
    let Some(db) = rt.db().filter(|_| !macs.is_empty()) else {
        return HashMap::new();
    };
    db.read(|ops| {
        let mut out = HashMap::new();
        for mac in macs {
            for id in ops.key_find("mac", mac)? {
                let Some(ci) = ops.ci_get(&id)? else { continue };
                let device = if ci.ty == "device" {
                    Some(ci)
                } else {
                    // An interface: the device that has it.
                    match ci.parent {
                        Some(p) => ops.ci_get(&p)?.filter(|c| c.ty == "device"),
                        None => None,
                    }
                };
                if let Some(d) = device {
                    out.insert(mac.clone(), d.id);
                    break;
                }
            }
        }
        Ok(out)
    })
    .unwrap_or_else(|e| {
        warn!("the CMDB's device ids can't be read for a companion: {e}");
        HashMap::new()
    })
}

/// A `cmdb.db` in `dir` whose device CI `device` owns the interface CI `nic` that holds `mac`
/// (a test's upgrade from a node that ran the CMDB). Returns the file, so a test elsewhere can point
/// the runtime at it without naming the store.
#[cfg(test)]
pub(crate) fn seed(dir: &Path, device: &str, nic: Option<&str>, mac: &str) -> std::path::PathBuf {
    use wrendns_store::cmdb::{CiRow, CmdbDb};
    let file = dir.join(FILE_NAME);
    let db = CmdbDb::open(&file).unwrap();
    db.write(|ops| {
        ops.ci_put(&CiRow {
            id: device.to_owned(),
            ty: "device".to_owned(),
            kind: None,
            name: None,
            parent: None,
            flags: 0,
            first_seen: 1,
        })?;
        let Some(nic) = nic else {
            return ops.key_add("mac", mac, device);
        };
        ops.ci_put(&CiRow {
            id: nic.to_owned(),
            ty: "interface".to_owned(),
            kind: Some("nic".to_owned()),
            name: Some(mac.to_owned()),
            parent: Some(device.to_owned()),
            flags: 0,
            first_seen: 1,
        })?;
        ops.key_add("mac", mac, nic)
    })
    .unwrap();
    file
}
