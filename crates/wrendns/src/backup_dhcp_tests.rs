// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: OPS-008 (T51.3, `docs/design/dhcp.md` section 9.1) - a configuration backup never holds the
// DHCP lease store, the single-node record file, the first-start marker or the settle-deadline
// file. `backup.rs` copies an explicit allowlist, so these tests fail if one of the four is ever
// added to it.

use super::*;

/// The four DHCP files (and the restore note), by the names the store crate
/// uses. Spelled out here on purpose: a rename in the store crate must be a conscious change.
const DHCP_FILES: [&str; 5] = [
    "dhcp.db",
    "dhcp-record.json",
    "dhcp-first-start",
    "dhcp-settle.json",
    "dhcp-restore-note",
];

#[test]
fn ops_008_store_not_in_config_backup() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let conf = tmp.path().join("wrendns.toml");
    let dir = data.display().to_string().replace('\\', "/");
    fs::write(
        &conf,
        format!("[node]\nname = \"pi\"\ndata_dir = '{dir}'\n"),
    )
    .unwrap();
    // Something a backup does take, so the archive is not empty.
    fs::write(data.join("anomaly.json"), b"{\"v\":1}").unwrap();
    // A real lease store with a row, and the other three files.
    let (mut store, _) = wrendns_store::dhcp::DhcpStore::open(&data.join("dhcp.db"), 0).unwrap();
    store
        .write_mark(wrendns_dhcp::types::BootMs::new(1), None, None)
        .unwrap();
    drop(store);
    for name in &DHCP_FILES[1..] {
        fs::write(data.join(name), b"PLANTED-DHCP-STATE").unwrap();
    }
    for name in DHCP_FILES {
        assert!(data.join(name).exists(), "{name} is in the data directory");
    }

    let cfg = wrendns_config::Loader::new()
        .file(&conf)
        .load()
        .unwrap()
        .config;
    let out = tmp.path().join("b.ttbk");
    create(&[conf], &cfg, true, &out).unwrap();
    let m = show(&out).unwrap();
    let listed: Vec<&str> = m.entries.iter().map(|e| e.path.as_str()).collect();
    assert!(listed.contains(&"data/anomaly.json"), "{listed:?}");
    for name in DHCP_FILES {
        assert!(
            listed
                .iter()
                .all(|p| !p.contains(name) && !p.contains("dhcp")),
            "{name} is in the backup: {listed:?}"
        );
    }
    // The same through a restore: none of them comes back.
    let new = tmp.path().join("new");
    restore(&out, Some(&new.join("data")), Some(&new.join("etc")), false).unwrap();
    for name in DHCP_FILES {
        assert!(!new.join("data").join(name).exists(), "{name} was restored");
    }
}
