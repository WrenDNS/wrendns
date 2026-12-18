// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.11c) - `wrendns-cmdb --version`, `-V` and `version` print the version and exit
//! without touching the data directory (the release workflow runs `--version` on the runner, where
//! the default `/var/lib/wrendns-cmdb` cannot be created).

use std::process::Command;

#[test]
fn dsc_918_version_needs_no_data_directory() {
    for arg in ["--version", "-V", "version"] {
        let out = Command::new(env!("CARGO_BIN_EXE_wrendns-cmdb"))
            .arg(arg)
            .env("WRENDNS_CMDB_DATA_DIR", "/proc/wrendns-cmdb-cannot-exist")
            .output()
            .expect("run wrendns-cmdb");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{arg}: {:?} {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(text.starts_with("wrendns-cmdb "), "{arg}: {text}");
    }
}
