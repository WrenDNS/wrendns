// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-919, API-909 (third review of T42.1) - the real binary on a fresh data directory with
//! two configured devices: `wrendns run` gives both their registry IDs before anything is served
//! (the IDs are stored, and the log says so before the first listener's line), and a command-line
//! load on another fresh data directory stores none.

#![allow(clippy::expect_used)] // test helpers

use std::net::{TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// Distinct free ports: every listener is held until all are bound, so the kernel cannot hand
/// the same port out twice (it can when each is bound and dropped in turn).
fn free_ports<const N: usize>() -> [u16; N] {
    let held: Vec<TcpListener> = (0..N)
        .map(|_| TcpListener::bind("127.0.0.1:0").expect("bind"))
        .collect();
    std::array::from_fn(|i| held[i].local_addr().expect("addr").port())
}

/// A node's configuration in `dir`: two devices in the file, the API off.
fn config(dir: &Path) -> PathBuf {
    let [dns, metrics] = free_ports();
    let path = dir.join("t.toml");
    std::fs::write(
        &path,
        format!(
            r#"[node]
data_dir = "{}"

[[listen]]
proto = "udp"
addr = "127.0.0.1:{dns}"

[[upstream]]
name = "nowhere"
url = "udp://127.0.0.1:9"

[[upstream_group]]
name = "default"
members = ["nowhere"]

[[record]]
name = "nas.ids.test"
type = "A"
value = "192.168.1.10"

[[client]]
name = "tv"
match = ["192.0.2.30"]

[[client]]
name = "nas"
match = ["192.0.2.31"]

[telemetry.metrics]
listen = "127.0.0.1:{metrics}"

[api]
enabled = false
"#,
            dir.join("data").display()
        ),
    )
    .expect("write config");
    std::fs::write(dir.join("port"), dns.to_string()).expect("port");
    path
}

/// An A query for nas.ids.test; true when an answer comes back.
fn answers(port: u16) -> bool {
    let Ok(s) = UdpSocket::bind("127.0.0.1:0") else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_millis(300)));
    let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["nas", "ids", "test"] {
        q.push(u8::try_from(label.len()).unwrap_or(0));
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    if s.send_to(&q, ("127.0.0.1", port)).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    matches!(s.recv(&mut buf), Ok(n) if n > 12 && buf[0..2] == [0x12, 0x34] && buf[7] == 1)
}

/// The names that have a row of the node's name-to-ID map in `data/state.db` (none when there is
/// no database).
fn id_rows(dir: &Path) -> Vec<String> {
    let db = dir.join("data").join("state.db");
    if !db.is_file() {
        return Vec::new();
    }
    let conn =
        rusqlite::Connection::open_with_flags(&db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("open state.db");
    let mut stmt = conn
        .prepare("SELECT name FROM managed WHERE kind = 'client_id' ORDER BY name")
        .expect("query");
    stmt.query_map([], |r| r.get::<_, String>(0))
        .expect("rows")
        .collect::<Result<_, _>>()
        .expect("rows")
}

#[test]
fn dsc_919_the_server_gives_device_ids_before_it_listens() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = config(tmp.path());
    let dns: u16 = std::fs::read_to_string(tmp.path().join("port"))
        .expect("port")
        .parse()
        .expect("port");
    let node_log = std::fs::File::create(tmp.path().join("node.log")).expect("log file");
    let mut child = Command::new(env!("CARGO_BIN_EXE_wrendns"))
        .args(["run", "-c"])
        .arg(&cfg)
        .env("NO_COLOR", "1")
        .stdout(node_log.try_clone().expect("log file"))
        .stderr(node_log)
        .spawn()
        .expect("start");
    let log = || std::fs::read_to_string(tmp.path().join("node.log")).unwrap_or_default();
    let start = Instant::now();
    while !answers(dns) {
        if start.elapsed() > Duration::from_secs(30) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("never answered\n--- node log ---\n{}", log());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status();
    let _ = child.wait();
    let text = log();
    let minted = text
        .find("configured devices were given their device IDs")
        .unwrap_or_else(|| panic!("no IDs given\n--- node log ---\n{text}"));
    let first_listener = ["listening", "serving"]
        .iter()
        .filter_map(|l| text.find(l))
        .min()
        .unwrap_or_else(|| panic!("no listener line\n--- node log ---\n{text}"));
    assert!(
        minted < first_listener,
        "the IDs are given before the first listener starts\n--- node log ---\n{text}"
    );
    assert_eq!(
        id_rows(tmp.path()),
        vec!["nas".to_owned(), "tv".to_owned()],
        "\n--- node log ---\n{text}"
    );
}

#[test]
fn dsc_919_a_command_line_load_gives_no_device_ids() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = config(tmp.path());
    let out = Command::new(env!("CARGO_BIN_EXE_wrendns"))
        .args(["audit", "list", "-c"])
        .arg(&cfg)
        .output()
        .expect("run");
    assert!(
        id_rows(tmp.path()).is_empty(),
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
