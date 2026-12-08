// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-903, NFR-003 (T43.2) — the trigger boundary against the serving code: the line
//! reader, the peer check, the verbs per socket, `ready` from the main process, `unsafe_user`,
//! the embedded units, and the carried findings of T43.1's last security check.

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::Value;

use super::fakes::{Fixture, GROUP, PASSWD, write};
use crate::updatehelper::serve::{Peer, READ_LIMIT, Socket, Then, peer_of, serve_conn};
use crate::updatehelper::state::{JobState, Journal, Phase};
use crate::updatehelper::units::{UNITS, render, values};
use crate::updatehelper::users::{Users, check_upd, parse_group, parse_passwd};
use crate::updatehelper::{Code, STATE_VERSION, UNITS_VERSION};

const NODE_UID: u32 = 990;
const OTHER_JOB: &str = "0123456789abcdef0123456789abcdef";

fn node_peer() -> Peer {
    Peer {
        uid: NODE_UID,
        pid: Some(4242),
    }
}

/// Every file of the helper's state and the binaries, to show a request changed nothing.
fn snapshot(fx: &Fixture) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut dirs = vec![fx.paths.state.clone(), fx.paths.bin.clone()];
    while let Some(d) = dirs.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                dirs.push(p);
            } else {
                out.push((p.clone(), std::fs::read(&p).unwrap_or_default()));
            }
        }
    }
    out.sort();
    out
}

/// Everything the peer reads before the end or a reset (a server that closes with unread bytes
/// resets the connection after its answer).
fn read_all(client: &mut UnixStream) -> String {
    let mut out = Vec::new();
    let _ = client.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

/// Sends `line` on `socket` from `peer` and returns the answer line (empty when the connection
/// was closed with no answer) and what the instance would do next.
fn ask(fx: &Fixture, socket: Socket, peer: Peer, line: &[u8]) -> (String, Then) {
    let (mut server, mut client) = UnixStream::pair().unwrap();
    client.write_all(line).unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let then = serve_conn(
        &fx.helper(),
        socket,
        &Ok(NODE_UID),
        peer,
        &mut server,
        READ_LIMIT,
    );
    drop(server);
    let mut answer = String::new();
    answer.push_str(&read_all(&mut client));
    (answer, then)
}

fn code_of(answer: &str) -> Option<String> {
    let v: Value = serde_json::from_str(answer.trim()).ok()?;
    v.get("code").and_then(Value::as_str).map(str::to_owned)
}

// REQ: OPS-903 (T43.2 AC 1) — against the serving code: a line over 512 bytes, invalid UTF-8,
// an unknown field, a field named `url`, `key`, `channel`, `asset`, `sha256` or `managed`, an
// unknown verb and an `expect` that does not parse are each `bad_request` and change nothing; a
// job verb on the main socket and `install` on the job socket are refused too.
#[test]
fn ops_903_serve_refuses_every_malformed_line() {
    let fx = Fixture::new();
    let before = snapshot(&fx);
    let long = format!(r#"{{"op":"status","pad":"{}"}}"#, "a".repeat(600));
    let main: Vec<Vec<u8>> = vec![
        long.into_bytes(),
        b"\xff\xfe{\"op\":\"status\"}\n".to_vec(),
        br#"{"op":"status","extra":1}"#.to_vec(),
        br#"{"op":"install","expect":"1.5.0","url":"https://x.example/"}"#.to_vec(),
        br#"{"op":"install","expect":"1.5.0","key":"k"}"#.to_vec(),
        br#"{"op":"install","expect":"1.5.0","channel":"edge"}"#.to_vec(),
        br#"{"op":"install","expect":"1.5.0","asset":"a"}"#.to_vec(),
        br#"{"op":"install","expect":"1.5.0","sha256":"00"}"#.to_vec(),
        br#"{"op":"install","expect":"1.5.0","managed":true}"#.to_vec(),
        br#"{"op":"reboot"}"#.to_vec(),
        br#"{"op":"install","expect":"1.5"}"#.to_vec(),
        br#"{"op":"install","expect":"latest"}"#.to_vec(),
        format!(r#"{{"op":"commit","job":"{OTHER_JOB}"}}"#).into_bytes(),
        format!(r#"{{"op":"ready","job":"{OTHER_JOB}"}}"#).into_bytes(),
        b"".to_vec(),
    ];
    for line in &main {
        let (answer, then) = ask(&fx, Socket::Main, node_peer(), line);
        assert_eq!(
            code_of(&answer).as_deref(),
            Some("bad_request"),
            "{}: {answer}",
            String::from_utf8_lossy(line)
        );
        assert_eq!(then, Then::Nothing);
    }
    for line in [
        br#"{"op":"install","expect":"1.5.0"}"#.to_vec(),
        br#"{"op":"status"}"#.to_vec(),
    ] {
        let (answer, _) = ask(&fx, Socket::Job, node_peer(), &line);
        assert_eq!(code_of(&answer).as_deref(), Some("bad_request"), "{answer}");
    }
    assert_eq!(snapshot(&fx), before, "a refused line changed the state");
    assert_eq!(fx.server.count(), 0);
}

// REQ: OPS-903 (T43.2 AC 1) — a job verb with a wrong job ID, while a job is open, is
// `bad_request` and changes nothing.
#[test]
fn ops_903_serve_refuses_a_job_verb_for_another_job() {
    let fx = Fixture::new();
    let job = fx.helper().install("1.5.0").unwrap().job;
    let before = snapshot(&fx);
    for verb in ["ready", "commit", "restore", "extend"] {
        let line = format!(r#"{{"op":"{verb}","job":"{OTHER_JOB}"}}"#);
        let (answer, then) = ask(&fx, Socket::Job, node_peer(), line.as_bytes());
        assert_eq!(code_of(&answer).as_deref(), Some("bad_request"), "{verb}");
        assert_eq!(then, Then::Nothing);
    }
    assert_eq!(snapshot(&fx), before);
    let j = fx.state().journal().unwrap().job.unwrap();
    assert_eq!(
        (j.id, j.state, j.ready),
        (job, JobState::WaitingReady, false)
    );
}

// REQ: OPS-903 (T43.2 AC 1) — a line not finished within 5 s is `bad_request`, also when the
// peer sends one byte at a time (the limit is for the whole line).
#[test]
fn ops_903_serve_refuses_a_line_not_finished_in_5_s() {
    let fx = Fixture::new();
    let before = snapshot(&fx);
    let (mut server, mut client) = UnixStream::pair().unwrap();
    let writer = std::thread::spawn(move || {
        for b in br#"{"op":"status""# {
            if client.write_all(&[*b]).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(400));
        }
        client
    });
    let started = Instant::now();
    let then = serve_conn(
        &fx.helper(),
        Socket::Main,
        &Ok(NODE_UID),
        node_peer(),
        &mut server,
        READ_LIMIT,
    );
    let took = started.elapsed();
    assert_eq!(then, Then::Nothing);
    assert!(
        took >= READ_LIMIT && took < READ_LIMIT + Duration::from_secs(2),
        "{took:?}"
    );
    drop(server);
    let mut client = writer.join().unwrap();
    let mut answer = String::new();
    answer.push_str(&read_all(&mut client));
    assert_eq!(code_of(&answer).as_deref(), Some("bad_request"), "{answer}");
    assert_eq!(snapshot(&fx), before);
    assert_eq!(READ_LIMIT, Duration::from_secs(5));
}

// REQ: OPS-903 (T43.2 AC 2, the part without systemd) — a peer of another uid, root included,
// is closed with no answer and nothing is done; with no node user known, every peer is.
#[test]
fn ops_903_serve_closes_other_uids_with_no_answer() {
    let fx = Fixture::new();
    let before = snapshot(&fx);
    for uid in [0, NODE_UID + 1, 989] {
        for socket in [Socket::Main, Socket::Job] {
            let (answer, then) = ask(
                &fx,
                socket,
                Peer { uid, pid: Some(1) },
                br#"{"op":"install","expect":"1.5.0"}"#,
            );
            assert_eq!(answer, "", "uid {uid}");
            assert_eq!(then, Then::Nothing);
        }
    }
    let (mut server, mut client) = UnixStream::pair().unwrap();
    client.write_all(br#"{"op":"status"}"#).unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let no_user: Result<u32, String> = Err("no wrendns user".into());
    serve_conn(
        &fx.helper(),
        Socket::Main,
        &no_user,
        node_peer(),
        &mut server,
        READ_LIMIT,
    );
    drop(server);
    let mut answer = String::new();
    answer.push_str(&read_all(&mut client));
    assert_eq!(answer, "");
    assert_eq!(snapshot(&fx), before);
    assert_eq!(fx.server.count(), 0);
}

// REQ: OPS-903 (ADR-1124 point 2) — the peer's credentials come from the kernel (`SO_PEERCRED`).
#[test]
fn ops_903_peer_credentials_come_from_the_kernel() {
    let (a, _b) = UnixStream::pair().unwrap();
    let p = peer_of(&a).unwrap();
    assert_eq!(p.uid, rustix::process::getuid().as_raw());
    assert_eq!(p.pid, Some(std::process::id()));
}

// REQ: OPS-903 (ADR-1124 point 2, T43.2 AC 4 in the serving code) — `ready` on the job socket
// ends the wait only from the unit's main process: a worker's pid, or no pid, is refused and
// does not end the start check; the main process's is taken.
#[test]
fn ops_903_serve_takes_ready_only_from_the_main_process() {
    let fx = Fixture::new();
    let job = fx.helper().install("1.5.0").unwrap().job;
    let main_pid = fx.systemd.unit.borrow().main_pid;
    let line = format!(r#"{{"op":"ready","job":"{job}"}}"#);
    for pid in [Some(main_pid + 7), None] {
        let (answer, _) = ask(
            &fx,
            Socket::Job,
            Peer { uid: NODE_UID, pid },
            line.as_bytes(),
        );
        assert_eq!(code_of(&answer).as_deref(), Some("bad_request"), "{pid:?}");
        assert!(!fx.state().journal().unwrap().job.unwrap().ready);
    }
    let (answer, then) = ask(
        &fx,
        Socket::Job,
        Peer {
            uid: NODE_UID,
            pid: Some(main_pid),
        },
        line.as_bytes(),
    );
    assert_eq!(answer.trim(), r#"{"ok":true}"#);
    assert_eq!(then, Then::Nothing);
    assert!(fx.state().journal().unwrap().job.unwrap().ready);
    assert_eq!(fx.helper().start_check(&job).unwrap(), JobState::Probation);
}

// REQ: OPS-903 (ADR-1124 points 1 and 2) — the main socket's `install` answers the job and asks
// for the start check; `status` answers the status; the job socket's verbs act on the job.
// REQ: OPS-903 (ADR-1125 point 15d) — the peer sees the end of the connection right after the
// answer, although the instance keeps systemd's descriptors 0 and 1 open to it (here a
// duplicate of the server's end) through the start check and the sweep; and a peer of another
// uid sees the end at once too.
#[test]
fn ops_903_the_connection_ends_with_the_answer() {
    let fx = Fixture::new();
    for (uid, answered) in [(NODE_UID, true), (0, false)] {
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let kept = server.try_clone().unwrap();
        client.write_all(b"{\"op\":\"status\"}\n").unwrap();
        let peer = Peer {
            uid,
            pid: Some(4242),
        };
        let _ = serve_conn(
            &fx.helper(),
            Socket::Main,
            &Ok(NODE_UID),
            peer,
            &mut server,
            READ_LIMIT,
        );
        drop(server);
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut out = Vec::new();
        let read = client.read_to_end(&mut out);
        assert!(
            read.is_ok(),
            "uid {uid}: no end of file while the instance holds the connection: {read:?}"
        );
        let text = String::from_utf8_lossy(&out);
        assert_eq!(text.contains("\"ok\":true"), answered, "uid {uid}: {text}");
        drop(kept);
    }
}

#[test]
fn ops_903_serve_routes_each_verb_to_its_socket() {
    let fx = Fixture::new();
    let (answer, then) = ask(&fx, Socket::Main, node_peer(), br#"{"op":"status"}"#);
    let v: Value = serde_json::from_str(answer.trim()).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(then, Then::Nothing);

    let (answer, then) = ask(
        &fx,
        Socket::Main,
        node_peer(),
        b"{\"op\":\"install\",\"expect\":\"1.5.0\"}\n",
    );
    let v: Value = serde_json::from_str(answer.trim()).unwrap();
    let job = v["job"].as_str().unwrap().to_owned();
    assert_eq!(then, Then::StartCheck(job.clone()));
    let pid = fx.systemd.unit.borrow().main_pid;
    fx.helper().ready(&job, pid).unwrap();
    assert_eq!(fx.helper().start_check(&job).unwrap(), JobState::Probation);

    let line = format!(r#"{{"op":"extend","job":"{job}"}}"#);
    let (answer, _) = ask(&fx, Socket::Job, node_peer(), line.as_bytes());
    assert!(answer.contains("until_secs"), "{answer}");
    let line = format!(r#"{{"op":"restore","job":"{job}"}}"#);
    let (answer, then) = ask(&fx, Socket::Job, node_peer(), line.as_bytes());
    assert!(answer.contains("waiting_ready"), "{answer}");
    assert_eq!(then, Then::StartCheck(job));
    assert_eq!(fx.exe(), fx.old);
}

fn users(passwd: &str, group: &str) -> Users {
    Users {
        passwd: parse_passwd(passwd),
        groups: parse_group(group),
    }
}

// REQ: OPS-903 (T43.2 AC 8; design 4.9) — `wrendns-upd` with uid 0, the node's uid, a login
// shell, in the group `wrendns` (by membership or as its primary group), missing, named twice,
// sharing another account's uid, with gid 0 or a home it could write is `unsafe_user`: an
// install is refused with no request, the binary unchanged and no restart.
#[test]
fn ops_903_unsafe_update_user_refuses_installs() {
    let safe = "wrendns-upd:x:989:989:WrenDNS updates:/nonexistent:/usr/sbin/nologin";
    let node = "wrendns:x:990:990:WrenDNS:/var/lib/wrendns:/usr/sbin/nologin";
    let root = "root:x:0:0:root:/root:/bin/bash";
    let cases: Vec<(&str, String, String)> = vec![
        (
            "uid 0",
            format!("{root}\n{node}\nwrendns-upd:x:0:989::/nonexistent:/usr/sbin/nologin\n"),
            GROUP.into(),
        ),
        (
            "node uid",
            format!("{root}\n{node}\nwrendns-upd:x:990:989::/nonexistent:/usr/sbin/nologin\n"),
            GROUP.into(),
        ),
        (
            "login shell",
            format!("{root}\n{node}\nwrendns-upd:x:989:989::/nonexistent:/bin/bash\n"),
            GROUP.into(),
        ),
        (
            "empty shell",
            format!("{root}\n{node}\nwrendns-upd:x:989:989::/nonexistent:\n"),
            GROUP.into(),
        ),
        (
            "member of wrendns",
            format!("{root}\n{node}\n{safe}\n"),
            "root:x:0:\nwrendns:x:990:wrendns-upd\nwrendns-upd:x:989:\n".into(),
        ),
        (
            "primary group wrendns",
            format!("{root}\n{node}\nwrendns-upd:x:989:990::/nonexistent:/usr/sbin/nologin\n"),
            GROUP.into(),
        ),
        (
            "gid 0",
            format!("{root}\n{node}\nwrendns-upd:x:989:0::/nonexistent:/usr/sbin/nologin\n"),
            GROUP.into(),
        ),
        ("missing", format!("{root}\n{node}\n"), GROUP.into()),
        (
            "twice",
            format!("{root}\n{node}\n{safe}\n{safe}\n"),
            GROUP.into(),
        ),
        (
            "shared uid",
            format!("{root}\n{node}\n{safe}\nother:x:989:500::/nonexistent:/bin/sh\n"),
            GROUP.into(),
        ),
        (
            "writable home",
            format!("{root}\n{node}\nwrendns-upd:x:989:989::/var/upd:/usr/sbin/nologin\n"),
            GROUP.into(),
        ),
    ];
    for (name, passwd, group) in cases {
        let fx = Fixture::new();
        write(&fx.paths.passwd, passwd.as_bytes(), 0o644);
        write(&fx.paths.group, group.as_bytes(), 0o644);
        if name == "writable home" {
            super::fakes::mkdir(&fx.root().join("var/upd"), 0o777);
        }
        let r = fx.refused("1.5.0", Code::UnsafeUser);
        assert!(r.sentence.contains("wrendns-upd"), "{name}: {r}");
        assert_eq!(fx.server.count(), 0, "{name}: a request was made");
        // Through the main socket too.
        fx.later();
        let (answer, then) = ask(
            &fx,
            Socket::Main,
            node_peer(),
            br#"{"op":"install","expect":"1.5.0"}"#,
        );
        assert_eq!(code_of(&answer).as_deref(), Some("unsafe_user"), "{name}");
        assert_eq!(then, Then::Nothing);
        assert_eq!(fx.exe(), fx.old);
    }
    // The fixture's own accounts are safe.
    let ok = check_upd(&users(PASSWD, GROUP), Path::new("/")).unwrap();
    assert_eq!((ok.uid, ok.gid), (989, 989));
    // An account file the trust walk refuses (group-writable) is `unsafe_user` too.
    let fx = Fixture::new();
    write(&fx.paths.passwd, PASSWD.as_bytes(), 0o664);
    fx.refused("1.5.0", Code::UnsafeUser);
}

// REQ: OPS-903 (T43.2 AC 9; ADR-1124 points 1, 5 and 9) — the embedded services: their
// `ExecStart=` is exactly `update-helper serve`, `serve-job` and `recover` with no other
// argument; the job and recovery services carry both `ConditionPathExists=`; each has exactly
// `CAP_SETUID CAP_SETGID CAP_KILL` and the hardening of design 4.9 (with `/run`, `/dev/shm`,
// `/dev/mqueue` and `/dev/hugepages` read-only, ADR-1125 point 26c), and no environment.
#[test]
fn ops_903_embedded_units_are_fixed() {
    let units = render(Path::new("/opt/wren/"));
    let get = |name: &str| {
        units
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, t)| t.clone())
            .unwrap()
    };
    assert_eq!(units.len(), 8);
    assert!(UNITS.iter().all(|(_, t)| t.contains("[Unit]")));
    for (name, text) in &units {
        assert!(!text.contains("@PREFIX@"), "{name}");
    }
    let services = [
        (
            "wrendns-update@.service",
            "/opt/wren/bin/wrendns update-helper serve",
            false,
        ),
        (
            "wrendns-update-job@.service",
            "/opt/wren/bin/wrendns.prev update-helper serve-job",
            true,
        ),
        (
            "wrendns-update-recover.service",
            "/opt/wren/bin/wrendns.prev update-helper recover",
            true,
        ),
    ];
    for (name, exec, conditions) in services {
        let t = get(name);
        assert_eq!(values(&t, "ExecStart"), vec![exec], "{name}");
        let conds = values(&t, "ConditionPathExists");
        if conditions {
            assert_eq!(
                conds,
                vec![
                    "/var/lib/wrendns-update/private/swapped",
                    "/opt/wren/bin/wrendns.prev"
                ],
                "{name}"
            );
        } else {
            assert!(conds.is_empty(), "{name}");
        }
        assert_eq!(
            values(&t, "CapabilityBoundingSet"),
            vec!["CAP_SETUID CAP_SETGID CAP_KILL"],
            "{name}"
        );
        assert!(values(&t, "AmbientCapabilities").is_empty(), "{name}");
        // Root by systemd's default, never by a `User=` line (ADR-1125 point 26a).
        assert_no_user_line(name, &t);
        for (k, v) in [
            ("NoNewPrivileges", "yes"),
            ("ProtectSystem", "strict"),
            ("ReadWritePaths", "/opt/wren/bin"),
            // REQ: OPS-903 (T43.2 AC 10; ADR-1125 point 26c) — nothing writable under `/run`
            // or in the host's shared `/dev` file systems.
            (
                "ReadOnlyPaths",
                "/run -/dev/shm -/dev/mqueue -/dev/hugepages",
            ),
            ("StateDirectory", "wrendns-update"),
            ("ProtectHome", "yes"),
            ("PrivateTmp", "yes"),
            ("PrivateDevices", "yes"),
            ("ProtectProc", "invisible"),
            ("MemoryDenyWriteExecute", "yes"),
            ("RestrictAddressFamilies", "AF_UNIX AF_INET AF_INET6"),
            ("MemoryMax", "128M"),
            ("TasksMax", "16"),
            ("UMask", "0077"),
            ("StandardError", "journal"),
            // REQ: OPS-903 (ADR-1125 point 15j) — the last line of defence stated, not a default:
            // whatever is left in the unit's cgroup is killed when the instance stops.
            ("KillMode", "control-group"),
        ] {
            assert_eq!(values(&t, k), vec![v], "{name} {k}");
        }
        assert_eq!(
            values(&t, "SystemCallFilter"),
            vec![
                "@system-service",
                "~@mount @module @reboot @swap @raw-io @clock @debug @cpu-emulation @obsolete"
            ],
            "{name}"
        );
        assert!(
            values(&t, "Environment").is_empty(),
            "{name}: the helper reads no env"
        );
        assert!(values(&t, "EnvironmentFile").is_empty(), "{name}");
    }
    for name in ["wrendns-update@.service", "wrendns-update-job@.service"] {
        let t = get(name);
        assert_eq!(values(&t, "StandardInput"), vec!["socket"]);
        assert_eq!(values(&t, "StandardOutput"), vec!["socket"]);
        assert_eq!(values(&t, "RuntimeMaxSec"), vec!["30min"]);
    }
    assert_eq!(
        values(&get("wrendns-update-recover.service"), "TimeoutStartSec"),
        vec!["30min"]
    );
}

// REQ: OPS-903 (T43.2 AC 9; ADR-1125 point 26a) — the three services run as root without a
// `User=` or `Group=` line, `root` included: with `User=` set, `NoNewPrivileges=yes` and a
// seccomp filter, systemd 255 and 257 start the service without `CAP_SETUID` in its permitted and
// effective sets (`0x60`, not `0xe0`), so the fetch child, the test child and the sweep could not
// drop to `wrendns-upd` and every install from the UI would fail. Root is systemd's default
// without them. Units version 2 is the first text without them (design 7.3: a node with older
// units refuses a release that needs these, `units_outdated`, until root runs `update-helper
// install`, which writes them and restarts what runs); version 3 adds the restart of a tripped
// socket (ADR-1125 point 30), whose service runs as root the same way.
#[test]
fn ops_903_units_run_as_root_without_user() {
    assert_eq!(UNITS_VERSION, 3);
    for (name, text) in UNITS {
        assert!(
            text.contains("(units version 3)"),
            "{name} does not name the units version"
        );
    }
    for name in [
        "wrendns-update@.service",
        "wrendns-update-job@.service",
        "wrendns-update-recover.service",
        "wrendns-update-restart.service",
    ] {
        let (_, text) = UNITS.iter().find(|(n, _)| *n == name).unwrap();
        assert_no_user_line(name, text);
    }
}

/// A service's text has no `User=`, `Group=`, `DynamicUser=` or `SupplementaryGroups=` line, and
/// a failure gives the reason for the key it found.
fn assert_no_user_line(name: &str, text: &str) {
    for (k, why) in [
        ("User", LOSES_SETUID),
        ("DynamicUser", LOSES_SETUID),
        ("Group", NOT_DEFAULT),
        ("SupplementaryGroups", NOT_DEFAULT),
    ] {
        assert!(values(text, k).is_empty(), "{name}: {k}= is back; {why}");
    }
}

/// Why `User=` and `DynamicUser=` stay out of the services.
const LOSES_SETUID: &str = "with it (root too), NoNewPrivileges=yes and a seccomp filter, systemd \
    starts the helper without CAP_SETUID and no child can drop to wrendns-upd (ADR-1125 point 26a)";
/// Why `Group=` and `SupplementaryGroups=` stay out of the services.
const NOT_DEFAULT: &str = "root's identity comes only from systemd's default (uid 0, gid 0, no \
    supplementary group beyond what PID 1 has), not from a line in the unit (ADR-1125 point 26a)";

// REQ: OPS-903 (T43.2 AC 9; ADR-1124 point 1) — the timer's schedule, the sockets' ownership
// and limits, and the CLI takes no argument after the three commands.
#[test]
fn ops_903_embedded_timer_and_sockets_are_fixed() {
    use clap::Parser as _;
    let units = render(Path::new("/usr/local"));
    let get = |name: &str| {
        units
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, t)| t.clone())
            .unwrap()
    };
    let none: Vec<&str> = Vec::new();
    let timer = get("wrendns-update-recover.timer");
    assert_eq!(values(&timer, "OnBootSec"), vec!["30s"]);
    assert_eq!(values(&timer, "OnCalendar"), vec!["minutely"]);
    assert_eq!(values(&timer, "AccuracySec"), vec!["1s"]);
    assert_eq!(values(&timer, "OnUnitInactiveSec"), none);
    assert_eq!(values(&timer, "OnUnitActiveSec"), none);
    assert_eq!(
        values(&timer, "Unit"),
        vec!["wrendns-update-recover.service"]
    );
    for (name, path) in [
        ("wrendns-update.socket", "/run/wrendns-update.sock"),
        ("wrendns-update-job.socket", "/run/wrendns-update-job.sock"),
    ] {
        let t = get(name);
        for (k, v) in [
            ("ListenStream", path),
            ("SocketUser", "root"),
            ("SocketGroup", "wrendns"),
            ("SocketMode", "0660"),
            ("Accept", "yes"),
            ("MaxConnections", "4"),
            // REQ: OPS-903 (T43.2 AC 3; ADR-1125 point 26b) — every connection counts, those
            // refused at `MaxConnections` too: the 2,100 of the flood case are under half of
            // 6,000 however fast systemd takes them, and a storm averages at most 100 root
            // instances a second, 4 at once, before the socket stops.
            ("TriggerLimitIntervalSec", "60s"),
            ("TriggerLimitBurst", "6000"),
            // REQ: OPS-903, NFR-003 (T43.2 AC 3; ADR-1125 point 26f) — systemd's own default from
            // 255, stated: any 60 s holds at most 31 x 150 = 4,650 connections, under 6,000, so a
            // storm from the node cannot stop a socket (before 255 the keys are ignored).
            ("PollLimitIntervalSec", "2s"),
            ("PollLimitBurst", "150"),
        ] {
            assert_eq!(values(&t, k), vec![v], "{name} {k}");
        }
    }
    // REQ: OPS-903 (ADR-1125 point 15e) — the two hidden children the helper starts take no
    // argument either; their real runs are in `tests/update_helper_children.rs`.
    for cmd in [
        "serve",
        "serve-job",
        "recover",
        "fetch",
        "sweep-check",
        "restart-sockets",
    ] {
        assert!(crate::Cli::try_parse_from(["wrendns", "update-helper", cmd]).is_ok());
        assert!(
            crate::Cli::try_parse_from(["wrendns", "update-helper", cmd, "--x"]).is_err(),
            "{cmd} takes an argument"
        );
        assert!(crate::Cli::try_parse_from(["wrendns", "update-helper", cmd, "x"]).is_err());
    }
}

// REQ: OPS-904, OPS-903 (carried from T43.1's last security check, (a) and (b)) — a restore stuck
// in its swap has an escape: root's `--close-probation` ends it as the binary stands, restarting
// nothing, with no promise that the recovery unit finishes it. The previous binary back on disk
// closes `restored`; the release still in place (with `wrendns.prev` the "from") closes
// `failed`; neither closes `failed` and leaves the binary alone.
#[test]
fn ops_004_close_probation_ends_a_restore_stuck_in_its_swap() {
    let other = b"#!/bin/sh\necho replaced by hand\n".to_vec();
    for case in ["from", "to", "neither"] {
        let fx = Fixture::new();
        let job = fx.helper().install("1.5.0").unwrap().job;
        let pid = fx.systemd.unit.borrow().main_pid;
        fx.helper().ready(&job, pid).unwrap();
        fx.helper().start_check(&job).unwrap();
        // A restore that died in its swap (as one whose swap keeps failing leaves it).
        let st = fx.state();
        let mut j = st.journal().unwrap().job.unwrap();
        j.state = JobState::Installing;
        j.phase = Phase::Restore;
        j.code = Some(Code::ServiceFailed);
        st.write_journal(&Journal {
            version: STATE_VERSION,
            job: Some(j),
        })
        .unwrap();
        match case {
            "from" => write(&fx.paths.exe(), &fx.old, 0o755),
            "neither" => write(&fx.paths.exe(), &other, 0o755),
            _ => {}
        }
        let on_disk = fx.exe();
        let restarts = fx.systemd.restarts.get();
        fx.helper()
            .cli_close_probation()
            .unwrap_or_else(|r| panic!("{case}: {r}"));
        let j = fx.state().journal().unwrap().job.unwrap();
        let want = if case == "from" {
            JobState::Restored
        } else {
            JobState::Failed
        };
        assert_eq!(
            (j.state, j.code),
            (want, Some(Code::ClosedByOperator)),
            "{case}"
        );
        assert!(
            !j.sentence.contains("within a minute"),
            "{case}: {}",
            j.sentence
        );
        assert_eq!(fx.exe(), on_disk, "{case}: the binary changed");
        assert_eq!(fx.systemd.restarts.get(), restarts, "{case}: a restart");
        assert!(!fx.paths.swapped().exists(), "{case}");
        if case == "from" {
            assert!(
                j.sentence.contains("systemctl restart wrendns"),
                "{}",
                j.sentence
            );
        }
    }
}

// REQ: OPS-903 (carried (b)) — the recovery unit's restore-phase branches: a restore that died
// with the previous binary already back is restarted and start-checked; one that died before
// putting it back puts it back; one whose binaries are neither is `restore_mismatch`.
#[test]
fn ops_903_recovery_finishes_a_restore_stuck_in_its_swap() {
    for case in ["from", "to", "neither"] {
        let fx = Fixture::new();
        let job = fx.helper().install("1.5.0").unwrap().job;
        let pid = fx.systemd.unit.borrow().main_pid;
        fx.helper().ready(&job, pid).unwrap();
        fx.helper().start_check(&job).unwrap();
        let st = fx.state();
        let mut j = st.journal().unwrap().job.unwrap();
        j.state = JobState::Installing;
        j.phase = Phase::Restore;
        st.write_journal(&Journal {
            version: STATE_VERSION,
            job: Some(j),
        })
        .unwrap();
        match case {
            "from" => write(&fx.paths.exe(), &fx.old, 0o755),
            "neither" => write(&fx.paths.exe(), b"#!/bin/sh\necho other\n", 0o755),
            _ => {}
        }
        let out = fx.helper().recover_once();
        if case == "neither" {
            assert_eq!(out.unwrap_err().code, Code::RestoreMismatch);
            continue;
        }
        assert_eq!(out.unwrap().0, Some(JobState::WaitingReady), "{case}");
        assert_eq!(fx.exe(), fx.old, "{case}");
    }
}

// REQ: OPS-903 (carried (c); ADR-1125 point 15) — the unit's view unreadable just before the
// restart: a restart that changed nothing (the main process started before the restart) still
// fails the start check, and one that started the service again passes it.
#[test]
fn ops_903_an_unreadable_view_before_the_restart_does_not_hide_a_quiet_restart() {
    for quiet in [true, false] {
        let fx = Fixture::new();
        let now_ms = fx.clock.0.borrow().boottime_ms;
        fx.systemd.set(|u| u.start_mono = (now_ms - 500) * 1000);
        fx.systemd.quiet_restart.set(quiet);
        fx.systemd.fail_before.set(1);
        let job = fx.helper().install("1.5.0").unwrap().job;
        let j = fx.state().journal().unwrap().job.unwrap();
        let r = j.restart.unwrap();
        assert_eq!(
            (r.before, r.before_ms),
            (None, Some(now_ms)),
            "quiet {quiet}"
        );
        let pid = fx.systemd.unit.borrow().main_pid;
        fx.helper().ready(&job, pid).unwrap();
        let state = fx.helper().start_check(&job).unwrap();
        let j = fx.state().journal().unwrap().job.unwrap();
        if quiet {
            assert_ne!(state, JobState::Probation);
            assert_eq!((j.phase, j.code), (Phase::Restore, Some(Code::StartFailed)));
            assert_eq!(fx.exe(), fx.old);
        } else {
            assert_eq!(state, JobState::Probation);
            assert_eq!(fx.exe(), super::fakes::Release::new("1.5.0").binary);
        }
    }
}

// REQ: OPS-903 (design 4.9) — a sweep that cannot stop the fetch's processes refuses the
// install (`fetch_failed`) before the test run, the binary unchanged and no restart.
#[test]
fn ops_903_a_failed_sweep_refuses_the_install() {
    struct Stuck<'a>(&'a super::fakes::Fetcher);
    impl crate::updatehelper::Fetch for Stuck<'_> {
        fn get(
            &self,
            url: &str,
            max: u64,
            limit: Duration,
        ) -> Result<Vec<u8>, crate::updatehelper::FetchError> {
            self.0.get(url, max, limit)
        }
        fn sweep(&self) -> Result<(), String> {
            Err("1 process(es) of the update user survived 2 s of kills".into())
        }
    }
    let fx = Fixture::new();
    let stuck = Stuck(&fx.fetcher);
    let mut h = fx.helper();
    h.fetch = &stuck;
    let r = h.install("1.5.0").unwrap_err();
    assert_eq!(r.code, Code::FetchFailed, "{r}");
    assert_eq!(fx.exe(), fx.old);
    assert_eq!(fx.systemd.restarts.get(), 0);
    assert!(!fx.paths.staged().exists());
}
