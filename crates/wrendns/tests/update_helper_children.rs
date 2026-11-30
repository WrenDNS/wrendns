// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-903, NFR-003 (T43.2 AC 7 and 12; ADR-1125 points 15e, 15h) — the update helper's
//! two hidden children run as the real binary: `update-helper fetch` against a local server,
//! its frames decoded as the helper reads them, and its peak memory for a large body (it holds
//! the body once, ADR-1125 point 15h); `update-helper sweep-check` printing the count of its own
//! uid's live processes, and refusing to run as root.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test helpers, not runtime code

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

// REQ: OPS-903 (ADR-1125 point 18c) — the ids a root test drops to, shared with the unit tests.
#[path = "support/test_ids.rs"]
mod test_ids;

fn wrendns() -> Command {
    Command::new(env!("CARGO_BIN_EXE_wrendns"))
}

/// A local HTTP server: `/asset` answers `body`, anything else 404. `sent` turns true once a
/// whole body was written.
fn serve(body: Arc<Vec<u8>>) -> (String, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let sent = Arc::new(AtomicBool::new(false));
    let done = sent.clone();
    std::thread::spawn(move || {
        for s in listener.incoming() {
            let Ok(mut s) = s else { return };
            let body = body.clone();
            let done = done.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_owned();
                let (status, data): (&str, &[u8]) = if path == "/asset" {
                    ("200 OK", &body)
                } else {
                    ("404 Not Found", b"")
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    data.len()
                );
                if s.write_all(head.as_bytes()).is_ok()
                    && s.write_all(data).is_ok()
                    && !data.is_empty()
                {
                    done.store(true, Ordering::SeqCst);
                }
            });
        }
    });
    (addr, sent)
}

/// The child's answer, decoded as the helper's `read_frame` does: `Ok(body)`, or the tag and
/// the sentence of an error frame.
fn decode(out: &[u8]) -> Result<Vec<u8>, (u8, String)> {
    match out.first() {
        Some(b'K') => {
            let len = u64::from_be_bytes(out[1..9].try_into().unwrap());
            assert_eq!(
                out.len() as u64,
                9 + len,
                "the frame's length is the body's"
            );
            Ok(out[9..].to_vec())
        }
        Some(b'E') => {
            let len = usize::from(u16::from_be_bytes([out[1], out[2]]));
            assert_eq!(out.len(), 3 + len);
            Err((b'E', String::from_utf8_lossy(&out[3..]).into_owned()))
        }
        Some(t) => {
            assert_eq!(out.len(), 1);
            Err((*t, String::new()))
        }
        None => panic!("no answer"),
    }
}

fn fetch(url: &str, max: u64) -> Vec<u8> {
    let mut child = wrendns()
        .args(["update-helper", "fetch"])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{url}\n{max}\n20000\n").as_bytes())
        .unwrap();
    let mut out = Vec::new();
    child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    assert!(child.wait().unwrap().success());
    out
}

// REQ: OPS-903 (T43.2 AC 7; ADR-1125 point 15e) — the real `update-helper fetch`: the URL and
// bounds on its standard input, one frame on its standard output: the body, `too_large` above
// the bound, an error sentence for a missing file; a request that does not parse exits 2.
#[test]
fn ops_903_update_helper_fetch_answers_in_one_frame() {
    let body: Arc<Vec<u8>> = Arc::new((0..100_000u32).map(|i| (i % 251) as u8).collect());
    let (addr, _) = serve(body.clone());
    assert_eq!(
        decode(&fetch(&format!("{addr}/asset"), 1 << 20)).unwrap(),
        *body
    );
    assert_eq!(
        decode(&fetch(&format!("{addr}/asset"), 1000))
            .unwrap_err()
            .0,
        b'L'
    );
    let (tag, sentence) = decode(&fetch(&format!("{addr}/missing"), 1 << 20)).unwrap_err();
    assert_eq!(tag, b'E');
    assert_ne!(sentence, "");
    let mut child = wrendns()
        .args(["update-helper", "fetch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"a url only\n")
        .unwrap();
    let mut out = Vec::new();
    child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(2));
    assert_eq!(out, Vec::<u8>::new());
}

/// `VmHWM` of `pid` in bytes.
fn peak(pid: u32) -> u64 {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let kb: u64 = s
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
        .unwrap();
    kb * 1024
}

/// Runs the fetch child for `len` bytes and returns its peak memory once it has the whole body
/// and is writing its answer (its output is not read until then, so it is blocked on the pipe).
fn fetch_peak(len: usize) -> u64 {
    let body: Arc<Vec<u8>> = Arc::new(vec![0x5a; len]);
    let (addr, sent) = serve(body);
    let mut child = wrendns()
        .args(["update-helper", "fetch"])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{addr}/asset\n{}\n60000\n", 128 << 20).as_bytes())
        .unwrap();
    let started = Instant::now();
    while !sent.load(Ordering::SeqCst) {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the body was not fetched"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    // The child has the body; give it time to build and start writing its answer, whatever
    // copies it makes on the way.
    let mut last = 0;
    for _ in 0..40 {
        std::thread::sleep(Duration::from_millis(50));
        let now = peak(child.id());
        if now == last && now > 0 {
            break;
        }
        last = now;
    }
    std::thread::sleep(Duration::from_millis(300));
    let hwm = peak(child.id());
    let mut out = Vec::new();
    child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    assert!(child.wait().unwrap().success());
    assert_eq!(out.len(), 9 + len);
    hwm
}

// REQ: OPS-903 (ADR-1125 point 15h; the units' MemoryMax=128M) — the fetch child holds the body
// once: its peak memory for a 48 MiB body is less than one and a half times the body above its
// peak for a 1 MiB one. Before, it was more than twice: the answer frame copied the body, and a
// single growing buffer held the copies its doublings left (105 MB above for 48 MiB). The peak
// inside the real unit is the systemd runner's measurement.
#[test]
fn ops_903_the_fetch_child_holds_the_body_once() {
    // 1 MiB: larger than a pipe's buffer, so this child too is still alive, writing, when read.
    let small = fetch_peak(1 << 20);
    let len = 48 << 20;
    let big = fetch_peak(len);
    let extra = big.saturating_sub(small);
    eprintln!("fetch child peak: {small} bytes for 1 MiB, {big} bytes for {len} bytes");
    assert!(
        extra < (len + len / 2) as u64,
        "the fetch child's peak grew by {extra} bytes for a {len}-byte body"
    );
}

/// Runs the real `update-helper sweep-check`, as `uid` when given: its exit status and output.
fn sweep_check(uid: Option<u32>) -> (Option<i32>, String) {
    // Another uid cannot reach a build directory under the runner's home, so it runs a copy
    // placed where every user can execute it.
    let copy = uid.map(|_| {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("wrendns-sweep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let exe = dir.join("wrendns");
        std::fs::copy(env!("CARGO_BIN_EXE_wrendns"), &exe).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        (dir, exe)
    });
    let mut tries = 0;
    let out = loop {
        let mut c = match &copy {
            Some((_, exe)) => Command::new(exe),
            None => wrendns(),
        };
        c.args(["update-helper", "sweep-check"])
            .env_clear()
            .current_dir("/")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(u) = uid {
            use std::os::unix::process::CommandExt as _;
            c.uid(u).gid(u);
        }
        match c.output() {
            // A file just written can be busy for an instant (ETXTBSY) while another thread's
            // fork still holds a copy of its write descriptor.
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 40 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(25));
            }
            other => break other.unwrap(),
        }
    };
    if let Some((dir, _)) = &copy {
        let _ = std::fs::remove_dir_all(dir);
    }
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|v| v.split_whitespace().nth(1).map(|e| e == "0"))
        .unwrap()
}

// REQ: OPS-903 (T43.2 AC 12; ADR-1125 point 15a) — the real `update-helper sweep-check` as this
// test's own uid: as root it refuses (exit 2), as any other uid it prints a number.
#[test]
fn ops_903_update_helper_sweep_check_runs_as_its_caller() {
    let (code, out) = sweep_check(None);
    if is_root() {
        assert_eq!(code, Some(2), "as root it refuses: {out}");
    } else {
        assert_eq!(code, Some(0));
        assert!(out.trim().parse::<u64>().is_ok(), "{out}");
    }
}

// REQ: OPS-903 (T43.2 AC 12; ADR-1125 points 15a, 15l and 17i) — the real `update-helper
// sweep-check` as another uid prints the count of that uid's live processes other than itself.
// Changing uid needs root, so it is `#[ignore]`d and fails without root; the `native` CI job
// runs it as root with `--include-ignored`.
#[test]
#[ignore = "needs root: run as root with --ignored"]
fn ops_903_update_helper_sweep_check_counts_its_own_uid() {
    let check = sweep_check;
    assert!(is_root(), "this test needs root");
    assert_eq!(check(None).0, Some(2), "as root it refuses");
    // An id mapped in this user namespace and unused (ADR-1125 point 18c), this one when it is.
    let uid = test_ids::unused_ids(62_000 + std::process::id() % 1000, 1);
    assert_eq!(check(Some(uid)), (Some(0), "0\n".to_owned()));
    let mut sleeper = {
        use std::os::unix::process::CommandExt as _;
        Command::new("/bin/sleep")
            .arg("300")
            .uid(uid)
            .gid(uid)
            .spawn()
            .unwrap()
    };
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(check(Some(uid)), (Some(0), "1\n".to_owned()));
    sleeper.kill().unwrap();
    sleeper.wait().unwrap();
    assert_eq!(check(Some(uid)), (Some(0), "0\n".to_owned()));
}
