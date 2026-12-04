// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: OPS-008 (T51.3, `docs/design/dhcp.md` section 9.1) - a support package never holds the DHCP
// lease store, the single-node record file, the first-start marker or the settle-deadline file.
// The package reads a short list of files under the data directory; these tests fail if one of the
// four is ever added to it.

use super::*;
use wrendns_support::archive::read_tar_gz;

const DHCP_FILES: [&str; 5] = [
    "dhcp.db",
    "dhcp-record.json",
    "dhcp-first-start",
    "dhcp-settle.json",
    "dhcp-restore-note",
];

fn plant(dir: &std::path::Path) {
    for name in DHCP_FILES {
        std::fs::write(dir.join(name), "PLANTED-DHCP-STATE-4f2a9c").unwrap();
    }
    std::fs::write(dir.join("dhcp.db-wal"), "PLANTED-DHCP-STATE-4f2a9c").unwrap();
}

fn check(archive: &[u8], what: &str) {
    for e in read_tar_gz(archive).unwrap() {
        let text = String::from_utf8_lossy(&e.data);
        assert!(
            !e.path.contains("dhcp"),
            "{what}: {} is in the package",
            e.path
        );
        assert!(
            !text.contains("PLANTED-DHCP-STATE"),
            "{what}: {} holds a DHCP file's bytes",
            e.path
        );
    }
}

#[test]
fn ops_008_store_not_in_support_package() {
    let tmp = tempfile::tempdir().unwrap();
    plant(tmp.path());
    let dir = tmp.path().display().to_string().replace('\\', "/");
    let toml = format!("[node]\nname = \"home-pi\"\ndata_dir = '{dir}'\n");
    let cfg = wrendns_config::Loader::new()
        .toml_str("t.toml", &toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config;
    for level in ["strict", "standard", "none"] {
        let req = SupportPackageRequest {
            level: Some(level.to_owned()),
            reveal: Vec::new(),
            query_sample: 0,
            keep_map: false,
            cluster: false,
        };
        let (out, _) = offline(&cfg, &req).unwrap();
        check(&out.archive, &format!("offline {level}"));
    }

    // The live path, through a backend over the same directory. Hold the same mutex as
    // `support::tests` so two tests never race on the process-wide one-package-at-a-time guard.
    let _s = super::tests::serial();
    let src = crate::http::tests::sources();
    src.config.store(Arc::new(cfg));
    let b = ApiBackend { src: Arc::new(src) };
    for level in ["strict", "none"] {
        let req = SupportPackageRequest {
            level: Some(level.to_owned()),
            reveal: Vec::new(),
            query_sample: 0,
            keep_map: false,
            cluster: false,
        };
        let mut tries = 0;
        let out = loop {
            match build(&b, &req, false) {
                Ok(o) => break o,
                Err(_) if tries < 100 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                Err(e) => panic!("the package was not built: {e:?}"),
            }
        };
        check(&out.archive, &format!("live {level}"));
    }
}
