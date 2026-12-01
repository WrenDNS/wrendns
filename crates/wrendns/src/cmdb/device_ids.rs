// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-919 (T42.1, ADR-1118 point 3) - the one read of the CMDB's store outside this module's
//! engine: on the upgrade that adds registry IDs, the device CI a configured device's MAC selects
//! in an existing `cmdb.db`, whose id the device takes verbatim (`crate::client_ids`). The file is
//! opened read-only and never created; nothing here is on the DNS path.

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

/// A `cmdb.db` in `dir` whose device CI `device` owns the interface CI `nic` that holds `mac`
/// (a test's upgrade from a node that ran the CMDB).
#[cfg(test)]
pub(crate) fn seed(dir: &Path, device: &str, nic: Option<&str>, mac: &str) {
    use wrendns_store::cmdb::{CiRow, CmdbDb};
    let db = CmdbDb::open(&dir.join(FILE_NAME)).unwrap();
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
}
