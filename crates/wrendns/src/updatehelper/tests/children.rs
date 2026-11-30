// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-903, NFR-003 (T43.2 AC 7 and 12, the parts that run without systemd) — the fetch and
//! test children as an unprivileged user, their process groups killed, and the sweep by user ID.
//! These need root (to drop to another uid) and skip otherwise; the build container runs them
//! as root. Each uses its own unused uid, so they do not see each other's processes. The case
//! inside the real unit with `ProtectProc=invisible` is the systemd runner's (`e2e.sh`).

use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::fakes::{Fixture, Release};
use crate::updatehelper::child::{
    ChildFetch, ChildRun, Counter, KILL_PATHS, SWEEP_LIMIT, live_processes, sweep,
};
use crate::updatehelper::users::Account;
use crate::updatehelper::{Code, Fetch as _, FetchError, TEST_RUN_LIMIT, TestRun as _};

fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

/// An unused uid for one test.
fn test_uid(offset: u32) -> u32 {
    61_000 + (std::process::id() % 500) * 8 + offset
}

fn account(uid: u32) -> Account {
    Account { uid, gid: uid }
}

/// A directory the test's uid can read and enter, and write to.
fn shared_dir() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    d
}

fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, format!("#!/bin/sh\nPATH=/usr/bin:/bin\n{body}")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

/// A counter like `update-helper sweep-check`, with shell built-ins only (no process of its
/// own uid besides itself): the live processes of its uid.
fn counter(dir: &Path, uid: u32) -> Counter {
    let body = format!(
        r#"n=0
for d in /proc/[0-9]*; do
  p=${{d#/proc/}}
  [ "$p" = "$$" ] && continue
  st=; u=
  while IFS= read -r l; do
    case "$l" in
      State:*) set -- ${{l#State:}}; st=$1;;
      Uid:*) set -- ${{l#Uid:}}; u=$1;;
    esac
  done < "$d/status" 2>/dev/null
  [ "$u" = "{uid}" ] || continue
  case "$st" in Z*|X*) continue;; esac
  n=$((n+1))
done
echo $n
"#
    );
    Counter {
        program: script(dir, "count.sh", &body),
        args: Vec::new(),
    }
}

/// What a child reports about itself: its ids, working directory, process group, the URL it
/// read on standard input, its argv, its initial environment and its descriptors.
const REPORT: &str = r#"T=@DIR@/report.$$
read url
tr '\0' '\n' < /proc/$$/environ > $T.env
( ls -l /proc/$$/fd > $T.fd )
{
  echo "uid=$(id -u)"
  echo "gid=$(id -g)"
  echo "groups=$(id -G)"
  echo "cwd=$(pwd)"
  echo "pgid=$(cut -d' ' -f5 /proc/$$/stat)"
  echo "pid=$$"
  echo "url=$url"
  echo "cmdline=$(tr '\0' ' ' < /proc/$$/cmdline)"
  echo "env=$(wc -c < $T.env)"
  sed 's/^/fd: /' $T.fd
} > $T
"#;

/// The report sent as a fetch child's answer frame.
const FRAME: &str = r#"body=$(cat $T)
n=${#body}
printf K
for s in 56 48 40 32 24 16 8 0; do printf "\\$(printf %03o $(( (n >> s) & 255 )))"; done
printf %s "$body"
"#;

fn field<'a>(report: &'a str, key: &str) -> &'a str {
    report
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{key}=")))
        .unwrap_or_else(|| panic!("no {key} in {report}"))
}

/// The descriptors the child had (`fd -> target`), less the shell's own script file.
fn fds(report: &str, script: &Path) -> Vec<(u32, String)> {
    let script = script.display().to_string();
    report
        .lines()
        .filter_map(|l| l.strip_prefix("fd: "))
        .filter_map(|l| {
            let (left, target) = l.split_once(" -> ")?;
            let fd = left.split_whitespace().last()?.parse().ok()?;
            Some((fd, target.to_owned()))
        })
        .filter(|(_, t)| *t != script)
        .collect()
}

fn check_report(report: &str, uid: u32, script: &Path, stdin: &str) {
    assert_eq!(field(report, "uid"), uid.to_string(), "{report}");
    assert_eq!(field(report, "gid"), uid.to_string());
    assert_eq!(
        field(report, "groups"),
        uid.to_string(),
        "supplementary groups"
    );
    assert_eq!(field(report, "cwd"), "/");
    assert_eq!(
        field(report, "pgid"),
        field(report, "pid"),
        "own process group"
    );
    assert_eq!(field(report, "env"), "0", "the environment is empty");
    assert!(!field(report, "cmdline").contains("https"), "{report}");
    let fds = fds(report, script);
    let nums: Vec<u32> = fds.iter().map(|(n, _)| *n).collect();
    assert_eq!(nums, vec![0, 1, 2], "{report}");
    assert!(fds[0].1.starts_with(stdin), "{report}");
    assert!(fds[1].1.starts_with("pipe:"), "{report}");
    assert_eq!(fds[2].1, "/dev/null", "{report}");
}

// REQ: OPS-903 (T43.2 AC 7) — the fetch child runs as the update user with no supplementary
// group, the URL only on its standard input (not in argv or environment), an empty
// environment, `/` as working directory, its own process group, and no descriptor beyond its
// two pipes and `/dev/null`.
#[test]
fn ops_903_fetch_child_runs_as_the_update_user() {
    if !is_root() {
        eprintln!("skipped: needs root to drop to another uid");
        return;
    }
    let uid = test_uid(0);
    let dir = shared_dir();
    let d = dir.path().display().to_string();
    let prog = script(
        dir.path(),
        "fetch.sh",
        &(REPORT.replace("@DIR@", &d) + FRAME),
    );
    let mut f = ChildFetch::new(prog.clone(), Ok(account(uid)));
    f.counter = counter(dir.path(), uid);
    let url = "https://releases.example.net/stable/releases.json";
    let body = f.get(url, 64 * 1024, Duration::from_secs(10)).unwrap();
    let report = String::from_utf8(body).unwrap();
    assert_eq!(field(&report, "url"), url);
    check_report(&report, uid, &prog, "pipe:");
    f.sweep().unwrap();
    // A body above the caller's bound is refused whatever the child says.
    assert_eq!(
        f.get(url, 16, Duration::from_secs(10)).unwrap_err(),
        FetchError::TooLarge
    );
    f.sweep().unwrap();
}

// REQ: OPS-903 (T43.2 AC 7) — the test child too: the update user, no supplementary group,
// standard input on `/dev/null`, an empty environment, `/`, its own process group.
#[test]
fn ops_903_test_child_runs_as_the_update_user() {
    if !is_root() {
        eprintln!("skipped: needs root to drop to another uid");
        return;
    }
    let uid = test_uid(1);
    let dir = shared_dir();
    let d = dir.path().display().to_string();
    let prog = script(
        dir.path(),
        "run.sh",
        &(REPORT.replace("@DIR@", &d) + "cat $T\n"),
    );
    let run = ChildRun {
        account: Ok(account(uid)),
    };
    let report = run.version(&prog, Duration::from_secs(10)).unwrap();
    check_report(&report, uid, &prog, "/dev/null");
}

// REQ: OPS-903 (T43.2 AC 7) — a test child that sleeps is killed with its whole group after
// 10 s and the install is refused `wont_run`, the binary unchanged.
#[test]
fn ops_903_a_sleeping_test_child_is_killed_after_10_s() {
    if !is_root() {
        eprintln!("skipped: needs root to drop to another uid");
        return;
    }
    let uid = test_uid(2);
    let fx = Fixture::new();
    let mut r = Release::new("1.5.0");
    r.binary = b"#!/bin/sh\n/bin/sleep 300 &\nexec /bin/sleep 300\n".to_vec();
    fx.publish(&r);
    let run = ChildRun {
        account: Ok(account(uid)),
    };
    let mut h = fx.helper();
    h.test_run = &run;
    assert_eq!(h.limits.test_run, TEST_RUN_LIMIT);
    assert_eq!(TEST_RUN_LIMIT, Duration::from_secs(10));
    let started = Instant::now();
    let refusal = h.install("1.5.0").unwrap_err();
    let took = started.elapsed();
    assert_eq!(refusal.code, Code::WontRun, "{refusal}");
    assert!(
        took >= TEST_RUN_LIMIT && took < TEST_RUN_LIMIT + Duration::from_secs(5),
        "{took:?}"
    );
    assert_eq!(fx.exe(), fx.old);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        live_processes(Path::new("/proc"), uid, 0).unwrap(),
        0,
        "the test child's group is still alive"
    );
}

// REQ: OPS-903 (T43.2 AC 7) — a fetch child that forks a process into a new session and
// stalls: past its limit its group is killed, the sweep kills the detached process by user ID,
// and no process of the update user is alive when the test child starts.
#[test]
fn ops_903_a_detached_fetch_process_is_swept_before_the_test_child() {
    if !is_root() {
        eprintln!("skipped: needs root to drop to another uid");
        return;
    }
    let uid = test_uid(3);
    let dir = shared_dir();
    let d = dir.path().display().to_string();
    let prog = script(
        dir.path(),
        "stall.sh",
        &format!("setsid sleep 300 &\necho $! > {d}/detached\nexec sleep 300\n"),
    );
    let mut f = ChildFetch::new(prog, Ok(account(uid)));
    f.counter = counter(dir.path(), uid);
    let started = Instant::now();
    assert_eq!(
        f.get("https://x.example/r.json", 1024, Duration::from_secs(1))
            .unwrap_err(),
        FetchError::TimedOut
    );
    assert!(started.elapsed() < Duration::from_secs(4));
    let detached: u32 = std::fs::read_to_string(dir.path().join("detached"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        live_processes(Path::new("/proc"), uid, 0).unwrap(),
        1,
        "only the detached process outlives the group kill"
    );
    assert!(Path::new(&format!("/proc/{detached}")).exists());
    f.sweep().unwrap();
    assert_eq!(live_processes(Path::new("/proc"), uid, 0).unwrap(), 0);
    // What the test child sees when it starts: no other process of its user.
    let count = counter(dir.path(), uid);
    let run = ChildRun {
        account: Ok(account(uid)),
    };
    let seen = run
        .version(&count.program, Duration::from_secs(10))
        .unwrap();
    assert_eq!(seen.trim(), "0");
}

// REQ: OPS-903 (T43.2 AC 12; design 13 point 2) — a process dropped to the update user runs
// `kill -KILL -- -1`, which kills a detached process of that user, and the next sweep finds none
// at once. A process of another uid is not touched.
#[test]
fn ops_903_the_kill_by_user_id_reaches_a_detached_process() {
    if !is_root() {
        eprintln!("skipped: needs root to drop to another uid");
        return;
    }
    let uid = test_uid(4);
    let bystander_uid = test_uid(5);
    let dir = shared_dir();
    let spawn = |u: u32| {
        let mut c = std::process::Command::new("/usr/bin/setsid");
        c.args(["/bin/sleep", "300"]).uid(u).gid(u);
        let mut child = c.spawn().unwrap();
        let pid = child.id();
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        pid
    };
    let detached = spawn(uid);
    let bystander = spawn(bystander_uid);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(live_processes(Path::new("/proc"), uid, 0).unwrap(), 1);
    let kills: Vec<&Path> = KILL_PATHS.iter().map(Path::new).collect();
    sweep(account(uid), &kills, &counter(dir.path(), uid), SWEEP_LIMIT).unwrap();
    assert_eq!(live_processes(Path::new("/proc"), uid, 0).unwrap(), 0);
    let _ = detached;
    let started = Instant::now();
    sweep(account(uid), &kills, &counter(dir.path(), uid), SWEEP_LIMIT).unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the next call found one"
    );
    assert_eq!(
        live_processes(Path::new("/proc"), bystander_uid, 0).unwrap(),
        1,
        "another uid's process was killed"
    );
    let _ = rustix::process::kill_process(
        rustix::process::Pid::from_raw(i32::try_from(bystander).unwrap()).unwrap(),
        rustix::process::Signal::KILL,
    );
    // No `kill` utility: the sweep refuses.
    let none = [Path::new("/nonexistent/kill")];
    assert!(sweep(account(uid), &none, &counter(dir.path(), uid), SWEEP_LIMIT).is_err());
}

// REQ: OPS-903 (ADR-1125 point 15) — the count the sweep relies on: live processes of one uid,
// zombies and the caller excluded.
#[test]
fn ops_903_live_processes_counts_one_uid() {
    if !is_root() {
        eprintln!("skipped: needs root to drop to another uid");
        return;
    }
    let uid = test_uid(6);
    let mut child = std::process::Command::new("/bin/sleep")
        .arg("300")
        .uid(uid)
        .gid(uid)
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(live_processes(Path::new("/proc"), uid, 0).unwrap(), 1);
    assert_eq!(
        live_processes(Path::new("/proc"), uid, child.id()).unwrap(),
        0
    );
    child.kill().unwrap();
    std::thread::sleep(Duration::from_millis(100));
    // Killed and not yet reaped: a zombie, which is not alive.
    assert_eq!(live_processes(Path::new("/proc"), uid, 0).unwrap(), 0);
    child.wait().unwrap();
}
