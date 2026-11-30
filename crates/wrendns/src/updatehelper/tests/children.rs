// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-903, NFR-003 (T43.2 AC 7 and 12, the parts that run without systemd) — the fetch and
//! test children as an unprivileged user, their process groups killed, and the sweep by user ID.
//! The tests that drop to another uid need root: they are `#[ignore]`d, so a run that is not
//! root shows them as ignored instead of passing them unrun, and fail when run without root.
//! The build container and the `native` CI job run them as root with `--ignored`. Each uses its
//! own unused uid, mapped in this user namespace (`tests/support/test_ids.rs`), so they do not
//! see each other's processes. The case inside the real unit with
//! `ProtectProc=invisible` is the systemd runner's (`e2e.sh`).

use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::fakes::{ASSET, Fixture, Release};
use crate::updatehelper::child::{
    ChildFetch, ChildRun, Counter, KILL_PATHS, Piece, SWEEP_LIMIT, cgroup_procs_of, end_instance,
    fetch_child, live_processes, read_frame, read_frame_with, sweep, wait_group_with, write_frame,
};
use crate::updatehelper::install::Staging;
use crate::updatehelper::serve::seal_inherited_descriptors;
use crate::updatehelper::users::Account;
use crate::updatehelper::{
    Code, Fetch as _, FetchError, Refusal, Sink, StreamError, TEST_RUN_LIMIT, TestRun as _,
};

/// The tests that read a child's descriptors, and the one that leaves a descriptor inheritable
/// for a moment, run one at a time.
static FDS: Mutex<()> = Mutex::new(());

fn fds_lock() -> std::sync::MutexGuard<'static, ()> {
    FDS.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The tests that drop to another uid fail, rather than pass unrun, without root.
fn require_root() {
    assert!(
        rustix::process::geteuid().is_root(),
        "this test drops to another uid and needs root: run it as root with --ignored"
    );
}

/// The ids the tests in this module use: 16 consecutive ids chosen once per process, each
/// mapped for the user and the group in this user namespace and unused (`test_ids.rs`; ADR-1125
/// point 18c), at `61_000 + (pid % 500) * 16` when those qualify.
const TEST_IDS: u32 = 16;

/// An unused uid (and gid) for one test: `offset` below [`TEST_IDS`], one per test.
fn test_uid(offset: u32) -> u32 {
    static BASE: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    assert!(offset < TEST_IDS, "test_uid({offset}) is outside the block");
    *BASE.get_or_init(|| {
        super::test_ids::unused_ids(61_000 + (std::process::id() % 500) * TEST_IDS, TEST_IDS)
    }) + offset
}

fn account(uid: u32) -> Account {
    Account { uid, gid: uid }
}

/// This process's own ids, for tests that start a child without changing user (and never
/// sweep: a sweep as one's own uid would kill the test runner).
fn me() -> Account {
    Account {
        uid: rustix::process::getuid().as_raw(),
        gid: rustix::process::getgid().as_raw(),
    }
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

/// The body of a counter like `update-helper sweep-check`, with shell built-ins only (no
/// process of its own uid besides itself): the live processes of its uid.
fn counter_body(uid: u32) -> String {
    format!(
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
    )
}

fn counter(dir: &Path, uid: u32) -> Counter {
    Counter {
        program: script(dir, "count.sh", &counter_body(uid)),
        args: Vec::new(),
    }
}

/// A [`ChildFetch`] of `program` as `uid`, with the counter script and no cgroup check (the
/// test runner's cgroup holds its other processes).
fn child_fetch(program: PathBuf, uid: u32, dir: &Path) -> ChildFetch {
    let mut f = ChildFetch::new(program, Ok(account(uid)));
    f.counter = counter(dir, uid);
    f.cgroup = None;
    f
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
#[ignore = "needs root: run as root with --ignored"]
fn ops_903_fetch_child_runs_as_the_update_user() {
    require_root();
    let _fds = fds_lock();
    let uid = test_uid(0);
    let dir = shared_dir();
    let d = dir.path().display().to_string();
    let prog = script(
        dir.path(),
        "fetch.sh",
        &(REPORT.replace("@DIR@", &d) + FRAME),
    );
    let f = child_fetch(prog.clone(), uid, dir.path());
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
#[ignore = "needs root: run as root with --ignored"]
fn ops_903_test_child_runs_as_the_update_user() {
    require_root();
    let _fds = fds_lock();
    let uid = test_uid(1);
    let dir = shared_dir();
    let d = dir.path().display().to_string();
    let prog = script(
        dir.path(),
        "run.sh",
        &(REPORT.replace("@DIR@", &d) + "cat $T\n"),
    );
    let run = ChildRun::new(Ok(account(uid)));
    let report = run.version(&prog, Duration::from_secs(10)).unwrap();
    check_report(&report, uid, &prog, "/dev/null");
}

// REQ: OPS-903, NFR-003 (ADR-1125 points 15k and 17i) — `serve` and `serve-job` run
// `serve::main`, which seals the inherited descriptors before anything else and stops when it
// cannot: deleting the call, or moving it after the first step that reads the connection or
// can start a child, fails here (the sealing itself is shown by the test below, which calls
// the same function). The root CI step runs this module with `--include-ignored`.
#[test]
fn ops_903_serve_main_seals_before_anything_else() {
    let src = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/updatehelper/serve.rs"),
    )
    .unwrap();
    let body = src
        .split("pub(crate) fn main(socket: Socket) -> u8 {")
        .nth(1)
        .expect("serve::main");
    let body = &body[..body.find("\n}\n").expect("the end of serve::main")];
    let seal = body
        .find("if let Err(e) = seal_inherited_descriptors() {")
        .expect("serve::main seals the inherited descriptors");
    assert!(
        body[seal..].find("return 1;") < body[seal..].find("bin_dir()"),
        "a failed sealing does not stop serve::main"
    );
    for later in [
        "bin_dir()",
        "stdin()",
        "ChildFetch::new",
        "ChildRun::new",
        "serve_conn(",
    ] {
        let at = body.find(later).unwrap_or_else(|| panic!("{later}"));
        assert!(seal < at, "{later} comes before the sealing");
    }
}

// REQ: OPS-903, NFR-003 (design 4.9; ADR-1125 point 15k) — systemd passes an `Accept=yes`
// connection as descriptor 3 too, inheritable. With such a descriptor in this process, a child
// inherits it (shown first, so the test can see a leak); after `serve`'s sealing, the fetch
// child, the test child, the sweep's `kill` and its counter each have only descriptors 0 to 2.
#[test]
#[ignore = "needs root: run as root with --ignored"]
fn ops_903_no_child_inherits_a_descriptor_systemd_passed() {
    require_root();
    let _fds = fds_lock();
    let uid = test_uid(8);
    let dir = shared_dir();
    let d = dir.path().display().to_string();
    let report = REPORT.replace("@DIR@", &d);
    let fetch = script(dir.path(), "fetch.sh", &(report.clone() + FRAME));
    let run_prog = script(dir.path(), "run.sh", &(report.clone() + "cat $T\n"));
    let kill_prog = script(
        dir.path(),
        "kill.sh",
        &format!(
            "{report}exec {} \"$@\"\n",
            KILL_PATHS
                .iter()
                .find(|p| Path::new(p).is_file())
                .expect("a kill utility")
        ),
    );
    let count_prog = script(
        dir.path(),
        "count-report.sh",
        &(report + &counter_body(uid)),
    );
    let mut f = child_fetch(fetch.clone(), uid, dir.path());
    f.kill_paths = vec![kill_prog.clone()];
    f.counter = Counter {
        program: count_prog.clone(),
        args: Vec::new(),
    };
    let run = ChildRun::new(Ok(account(uid)));
    let url = "https://releases.example.net/stable/releases.json";

    // A connection as systemd passes it: one end of a socket pair, close-on-exec cleared.
    let (conn, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
    rustix::io::fcntl_setfd(&conn, rustix::io::FdFlags::empty()).unwrap();
    let conn_fd = std::os::fd::AsRawFd::as_raw_fd(&conn);
    let leaked =
        String::from_utf8(f.get(url, 64 * 1024, Duration::from_secs(10)).unwrap()).unwrap();
    assert!(
        fds(&leaked, &fetch)
            .iter()
            .any(|(n, _)| i64::from(*n) == i64::from(conn_fd)),
        "the passed descriptor reaches a child before the sealing: {leaked}"
    );
    f.sweep().unwrap();
    for e in std::fs::read_dir(dir.path()).unwrap().flatten() {
        if e.file_name().to_string_lossy().starts_with("report.") {
            std::fs::remove_file(e.path()).unwrap();
        }
    }

    seal_inherited_descriptors().unwrap();
    let body = String::from_utf8(f.get(url, 64 * 1024, Duration::from_secs(10)).unwrap()).unwrap();
    assert_eq!(fds(&body, &fetch).len(), 3, "the fetch child: {body}");
    f.sweep().unwrap();
    let out = run.version(&run_prog, Duration::from_secs(10)).unwrap();
    assert_eq!(fds(&out, &run_prog).len(), 3, "the test child: {out}");
    drop(conn);
    // Every child that ran after the sealing wrote a report: the fetch child, `kill`, the
    // counter and the test child.
    let mut seen = std::collections::BTreeSet::new();
    for e in std::fs::read_dir(dir.path()).unwrap().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.starts_with("report.") || name.contains(".env") || name.contains(".fd") {
            continue;
        }
        let text = std::fs::read_to_string(e.path()).unwrap();
        let cmd = field(&text, "cmdline").to_owned();
        let prog = [&fetch, &run_prog, &kill_prog, &count_prog]
            .into_iter()
            .find(|p| cmd.contains(&*p.display().to_string()))
            .unwrap_or_else(|| panic!("whose report is this: {text}"));
        let nums: Vec<u32> = fds(&text, prog).iter().map(|(n, _)| *n).collect();
        assert_eq!(nums, vec![0, 1, 2], "{}: {text}", prog.display());
        seen.insert(prog.clone());
    }
    assert_eq!(seen.len(), 4, "{seen:?}");
}

// REQ: OPS-903 (T43.2 AC 7) — a test child that sleeps is killed with its whole group after
// 10 s and the install is refused `wont_run`, the binary unchanged.
#[test]
#[ignore = "needs root: run as root with --ignored"]
fn ops_903_a_sleeping_test_child_is_killed_after_10_s() {
    require_root();
    let uid = test_uid(2);
    let fx = Fixture::new();
    let mut r = Release::new("1.5.0");
    r.binary = b"#!/bin/sh\n/bin/sleep 300 &\nexec /bin/sleep 300\n".to_vec();
    fx.publish(&r);
    let run = ChildRun::new(Ok(account(uid)));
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
#[ignore = "needs root: run as root with --ignored"]
fn ops_903_a_detached_fetch_process_is_swept_before_the_test_child() {
    require_root();
    let uid = test_uid(3);
    let dir = shared_dir();
    let d = dir.path().display().to_string();
    let prog = script(
        dir.path(),
        "stall.sh",
        &format!("setsid sleep 300 &\necho $! > {d}/detached\nexec sleep 300\n"),
    );
    let f = child_fetch(prog, uid, dir.path());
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
    let run = ChildRun::new(Ok(account(uid)));
    let seen = run
        .version(&count.program, Duration::from_secs(10))
        .unwrap();
    assert_eq!(seen.trim(), "0");
}

// REQ: OPS-903 (design 4.9; ADR-1125 point 15j) — when the instance ends after a test child
// ran, the sweep runs although the sweep before the test child had already run: a detached
// process the test child left is killed.
#[test]
#[ignore = "needs root: run as root with --ignored"]
fn ops_903_the_instance_end_sweeps_what_the_test_child_left() {
    require_root();
    let uid = test_uid(9);
    let dir = shared_dir();
    let quick = script(
        dir.path(),
        "quick.sh",
        "read url\nprintf 'K\\0\\0\\0\\0\\0\\0\\0\\0'\n",
    );
    let f = child_fetch(quick, uid, dir.path());
    assert_eq!(
        f.get("https://x.example/r.json", 1024, Duration::from_secs(5))
            .unwrap(),
        b""
    );
    // The sweep before the test child.
    f.sweep().unwrap();
    let leaver = script(
        dir.path(),
        "leave.sh",
        "setsid sleep 300 </dev/null >/dev/null 2>&1 &\necho 1.5.0\n",
    );
    let run = ChildRun::new(Ok(account(uid)));
    run.version(&leaver, Duration::from_secs(10)).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(live_processes(Path::new("/proc"), uid, 0).unwrap(), 1);
    end_instance(&f, &run).unwrap();
    assert_eq!(
        live_processes(Path::new("/proc"), uid, 0).unwrap(),
        0,
        "the instance ended with the test child's process alive"
    );
}

// REQ: OPS-903 (T43.2 AC 12; design 13 point 2) — a process dropped to the update user runs
// `kill -KILL -- -1`, which kills a detached process of that user, and the next sweep finds none
// at once. A process of another uid is not touched.
#[test]
#[ignore = "needs root: run as root with --ignored"]
fn ops_903_the_kill_by_user_id_reaches_a_detached_process() {
    require_root();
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
    let count = counter(dir.path(), uid);
    sweep(account(uid), &kills, &count, None, SWEEP_LIMIT).unwrap();
    assert_eq!(live_processes(Path::new("/proc"), uid, 0).unwrap(), 0);
    let _ = detached;
    let started = Instant::now();
    sweep(account(uid), &kills, &count, None, SWEEP_LIMIT).unwrap();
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
    assert!(sweep(account(uid), &none, &count, None, SWEEP_LIMIT).is_err());
}

// REQ: OPS-903 (ADR-1125 point 15j) — root's own proof: after the kill, only the helper may be
// left in its unit's cgroup (`cgroup.procs`, which the swept uid cannot change). Another process
// there refuses the sweep although the swept uid's own count says none; an unreadable cgroup
// refuses every sweep.
#[test]
#[ignore = "needs root: run as root with --ignored"]
fn ops_903_the_sweep_requires_only_the_helper_in_its_cgroup() {
    require_root();
    let uid = test_uid(10);
    let dir = shared_dir();
    let kills: Vec<&Path> = KILL_PATHS.iter().map(Path::new).collect();
    let count = counter(dir.path(), uid);
    let procs = dir.path().join("cgroup.procs");
    std::fs::write(&procs, format!("{}\n", std::process::id())).unwrap();
    sweep(account(uid), &kills, &count, Some(&procs), SWEEP_LIMIT).unwrap();
    std::fs::write(&procs, format!("{}\n1\n", std::process::id())).unwrap();
    let e = sweep(
        account(uid),
        &kills,
        &count,
        Some(&procs),
        Duration::from_millis(200),
    )
    .unwrap_err();
    assert!(
        e.contains("1 other process(es) in the helper's cgroup"),
        "{e}"
    );
    let mut f = child_fetch(PathBuf::from("/bin/true"), uid, dir.path());
    f.cgroup = Some(Err("no cgroup v2 path".into()));
    // Nothing ran yet: nothing to sweep.
    f.sweep().unwrap();
    let _ = f.get("https://x.example/r.json", 16, Duration::from_secs(5));
    assert!(f.sweep().unwrap_err().contains("cgroup"));
}

// REQ: OPS-903 (ADR-1125 point 15e) — the helper's default children are this binary's hidden
// commands, exactly as `tests/update_helper_children.rs` runs them: `update-helper fetch` and
// `update-helper sweep-check`, and its own cgroup is the one it checks.
#[test]
fn ops_903_the_default_children_are_the_hidden_commands() {
    let f = ChildFetch::new(PathBuf::from("/opt/wren/bin/wrendns"), Err("none".into()));
    assert_eq!(f.program, PathBuf::from("/opt/wren/bin/wrendns"));
    assert_eq!(f.args, ["update-helper", "fetch"]);
    assert_eq!(f.counter.program, f.program);
    assert_eq!(f.counter.args, ["update-helper", "sweep-check"]);
    assert_eq!(f.kill_paths, KILL_PATHS.map(PathBuf::from));
    assert!(f.cgroup.is_some(), "production always checks its cgroup");
}

// REQ: OPS-903 (ADR-1125 point 15j) — the cgroup file root reads, from a cgroup v2 path.
#[test]
fn ops_903_the_cgroup_path_is_plain() {
    assert_eq!(
        cgroup_procs_of("/system.slice/wrendns-update@0-1-2.service").unwrap(),
        PathBuf::from("/sys/fs/cgroup/system.slice/wrendns-update@0-1-2.service/cgroup.procs")
    );
    assert_eq!(
        cgroup_procs_of("/").unwrap(),
        PathBuf::from("/sys/fs/cgroup/cgroup.procs")
    );
    for bad in ["system.slice/x", "/a/../b", "/a/./b", ""] {
        assert!(cgroup_procs_of(bad).is_err(), "{bad}");
    }
}

// REQ: OPS-903 (ADR-1125 point 18c) — the ids the root tests drop to are mapped in this user
// namespace for both the user and the group, and unused. With the 65536 ids a container's user
// namespace maps, a preferred block above them (as `61_000 + (pid % 500) * 16` is for a pid of
// 22414: `setgid` to it fails with `EINVAL`, CI 2026-11-30) is replaced by one inside, not
// listed and not live; a namespace that maps only root (`unshare --map-root-user`) has none, and
// the sentence says so.
#[test]
fn ops_903_the_test_ids_are_mapped_and_unused() {
    use super::test_ids::choose;
    let none = std::collections::BTreeSet::new();
    // No user namespace in the way: the preferred block.
    let all = "0 0 4294967295\n";
    assert_eq!(
        choose(Some(all), Some(all), &none, 61_000, 16, 7),
        Ok(61_000)
    );
    assert_eq!(choose(None, None, &none, 61_000, 16, 7), Ok(61_000));
    // A container's 65536 ids: a preferred block that runs past them is replaced.
    let container = "         0     100000      65536\n";
    let preferred = 61_000 + (22_414 % 500) * 16;
    let base = choose(
        Some(container),
        Some(container),
        &none,
        preferred,
        16,
        22_414,
    )
    .unwrap();
    assert!(base >= 1000 && base + 16 <= 65_535, "{base}");
    // Listed or live ids are never chosen, nor 0 or 65535.
    let taken: std::collections::BTreeSet<u64> = (1000..65_000).collect();
    let base = choose(Some(container), Some(container), &taken, preferred, 16, 3).unwrap();
    assert!((65_000..=65_519).contains(&base), "{base}");
    // The user and the group maps must both hold the block.
    let users = "0 100000 65536\n70000 300000 1000\n";
    let groups = "0 100000 65536\n";
    let base = choose(Some(users), Some(groups), &none, 70_100, 16, 1).unwrap();
    assert!(base + 16 <= 65_535, "{base}");
    // Only root mapped: no block, and the sentence says so.
    let root = "0 0 1\n";
    let e = choose(Some(root), Some(root), &none, preferred, 16, 1).unwrap_err();
    assert!(
        e.contains("no block of 16 unused id(s) is mapped for both the user and the group")
            && e.contains("uid_map: 0 0 1")
            && e.contains("cannot run here"),
        "{e}"
    );
    // A small map with room for one id but not sixteen.
    let small = "0 0 1\n5000 5000 8\n";
    assert!(choose(Some(small), Some(small), &none, 62_000, 16, 1).is_err());
    assert_eq!(
        choose(Some(small), Some(small), &none, 62_000, 1, 1).map(|b| (5000..5008).contains(&b)),
        Ok(true)
    );
}

// REQ: OPS-903 (ADR-1125 point 15) — the count the sweep relies on: live processes of one uid,
// zombies and the caller excluded.
#[test]
#[ignore = "needs root: run as root with --ignored"]
fn ops_903_live_processes_counts_one_uid() {
    require_root();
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

// REQ: OPS-903 (ADR-1125 point 15i) — a child's group is killed while its leader is still
// unreaped (a zombie holds the group's number), never after: once reaped, the number may be
// another process group's. The kill sees the leader in `/proc` as a zombie, both after a normal
// exit and past the limit.
#[test]
fn ops_903_a_group_is_killed_before_its_leader_is_reaped() {
    for (cmd, limit) in [
        ("exit 0", Duration::from_secs(10)),
        ("exec sleep 30", Duration::from_millis(300)),
    ] {
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", cmd])
            .process_group(0)
            .spawn()
            .unwrap();
        let seen = std::cell::RefCell::new(Vec::new());
        let out = wait_group_with(&mut child, limit, |pgid| {
            let stat = std::fs::read_to_string(format!("/proc/{}/stat", pgid.as_raw_nonzero()))
                .unwrap_or_default();
            // `pid (comm) S ...`: the state after the command's closing parenthesis.
            let state = stat
                .rsplit_once(')')
                .and_then(|(_, rest)| rest.split_whitespace().next().map(str::to_owned));
            seen.borrow_mut().push(state);
            let _ = rustix::process::kill_process_group(pgid, rustix::process::Signal::KILL);
        });
        let seen = seen.into_inner();
        assert_eq!(seen.len(), 1, "{cmd}: one kill");
        if limit == Duration::from_secs(10) {
            assert!(matches!(out, Some(Ok(s)) if s.success()), "{cmd}: {out:?}");
            assert_eq!(
                seen[0].as_deref(),
                Some("Z"),
                "{cmd}: the leader was reaped before its group was killed"
            );
        } else {
            assert!(out.is_none(), "{cmd}: past the limit");
            assert!(
                seen[0].is_some(),
                "{cmd}: the leader was reaped before the kill"
            );
        }
        assert!(child.try_wait().is_ok());
    }
}

// REQ: OPS-903 (ADR-1125 points 15e and 15h) — the fetch child's frames as `write_frame` writes
// them are what `read_frame` reads: a body, `too_large`, a time-out and an error sentence (cut to
// 300 bytes); a length above the caller's bound is `TooLarge` before any byte; a body cut short,
// an empty answer and an unknown tag fail.
#[test]
fn ops_903_fetch_frames_round_trip() {
    let body: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let frame = |out: Result<&[&[u8]], &FetchError>| {
        let mut w = Vec::new();
        write_frame(&mut w, out).unwrap();
        w
    };
    // The body in parts, as the fetch child holds it: one length, the parts in order.
    let ok = frame(Ok(&[&body[..70_000], &body[70_000..]]));
    assert_eq!(ok.len(), 1 + 8 + body.len(), "the body is written once");
    assert_eq!(read_frame(&mut ok.as_slice(), 1 << 20).unwrap(), body);
    assert_eq!(
        read_frame(&mut ok.as_slice(), 1000).unwrap_err(),
        FetchError::TooLarge
    );
    assert_eq!(
        read_frame(&mut &ok[..ok.len() - 1], 1 << 20).unwrap_err(),
        FetchError::Failed("the fetch child's answer is cut short".into())
    );
    // The pieces: the length first, then at most 64 KiB at a time.
    let mut pieces = Vec::new();
    read_frame_with(&mut ok.as_slice(), 1 << 20, &mut |p| {
        pieces.push(match p {
            Piece::Length(n) => n,
            Piece::Bytes(b) => {
                assert!(b.len() <= 64 * 1024);
                b.len() as u64
            }
        });
        true
    })
    .unwrap();
    assert_eq!(pieces[0], body.len() as u64);
    assert_eq!(pieces[1..].iter().sum::<u64>(), body.len() as u64);
    for e in [FetchError::TooLarge, FetchError::TimedOut] {
        let f = frame(Err(&e));
        assert_eq!(read_frame(&mut f.as_slice(), 10).unwrap_err(), e);
    }
    let long = "é".repeat(400);
    let f = frame(Err(&FetchError::Failed(long)));
    let FetchError::Failed(m) = read_frame(&mut f.as_slice(), 10).unwrap_err() else {
        panic!("not a failure");
    };
    assert!(m.len() <= 300 && m.chars().all(|c| c == 'é'), "{m}");
    assert!(matches!(
        read_frame(&mut [].as_slice(), 10).unwrap_err(),
        FetchError::Failed(_)
    ));
    assert_eq!(
        read_frame(&mut b"Z".as_slice(), 10).unwrap_err(),
        FetchError::Failed("the fetch child's answer is not understood".into())
    );
}

// REQ: OPS-903 (T43.2 AC 7; ADR-1125 point 15e) — the fetch child's own code (`fetch_child`,
// which `update-helper fetch` runs on its standard streams) against the local release server:
// the URL and bounds read from its input, the answer decoded by root's `read_frame`: the body,
// a body above the bound (`TooLarge`), a missing file (an error sentence), and a request that
// does not parse (exit 2, no frame).
#[test]
fn ops_903_the_fetch_child_answers_in_frames_root_reads() {
    let fx = Fixture::new();
    let base = fx.server.addr.clone();
    let ask = |url: &str, max: u64| {
        let mut out = Vec::new();
        let code = fetch_child(&mut format!("{url}\n{max}\n10000\n").as_bytes(), &mut out);
        assert_eq!(code, 0);
        read_frame(&mut out.as_slice(), max)
    };
    let asset = Release::new("1.5.0").binary;
    assert_eq!(
        ask(&format!("{base}/stable/{ASSET}"), 1 << 20).unwrap(),
        asset
    );
    assert_eq!(
        ask(&format!("{base}/stable/{ASSET}"), 4).unwrap_err(),
        FetchError::TooLarge
    );
    assert!(matches!(
        ask(&format!("{base}/stable/missing"), 1 << 20).unwrap_err(),
        FetchError::Failed(_)
    ));
    let mut out = Vec::new();
    assert_eq!(fetch_child(&mut b"only a url\n".as_slice(), &mut out), 2);
    assert_eq!(out, Vec::<u8>::new());
}

/// A sink that records what it was handed.
#[derive(Default)]
struct Pieces(Vec<Piece>);

impl Sink for Pieces {
    fn length(&mut self, len: u64) -> Result<(), Refusal> {
        self.0.push(Piece::Length(len));
        Ok(())
    }

    fn write(&mut self, piece: &[u8]) -> Result<(), Refusal> {
        self.0.push(Piece::Bytes(piece.to_vec()));
        Ok(())
    }
}

/// A sink that refuses at the length.
struct Refuses;

impl Sink for Refuses {
    fn length(&mut self, _: u64) -> Result<(), Refusal> {
        Err(Refusal::new(Code::NoSpace, "no room"))
    }

    fn write(&mut self, _: &[u8]) -> Result<(), Refusal> {
        Ok(())
    }
}

// REQ: OPS-903 (design 4.6 step 2; ADR-1125 point 15h) — root takes a fetch child's body piece
// by piece as it arrives, never whole: the length first, then pieces of at most 64 KiB. A sink
// that refuses stops the fetch with its refusal and the child is killed. (The child runs as this
// test's own user and nothing is swept.)
#[test]
fn ops_903_root_takes_the_fetch_child_body_in_pieces() {
    let _fds = fds_lock();
    let dir = shared_dir();
    let body: Vec<u8> = (0..300_000u32).map(|i| (i % 253) as u8).collect();
    let mut frame = Vec::new();
    write_frame(&mut frame, Ok(&[&body])).unwrap();
    let frame_path = dir.path().join("frame");
    std::fs::write(&frame_path, &frame).unwrap();
    let prog = script(
        dir.path(),
        "frame.sh",
        &format!("read url\ncat {}\n", frame_path.display()),
    );
    let mut f = ChildFetch::new(prog, Ok(me()));
    f.cgroup = None;
    let mut sink = Pieces::default();
    f.get_into(
        "https://x.example/a",
        1 << 20,
        Duration::from_secs(10),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.0.first(), Some(&Piece::Length(body.len() as u64)));
    let mut got = Vec::new();
    for p in &sink.0[1..] {
        let Piece::Bytes(b) = p else {
            panic!("a second length")
        };
        assert!(b.len() <= 64 * 1024, "a piece of {} bytes", b.len());
        got.extend_from_slice(b);
    }
    assert!(sink.0.len() > 4, "the body came whole");
    assert_eq!(got, body);

    let started = Instant::now();
    match f.get_into(
        "https://x.example/a",
        1 << 20,
        Duration::from_secs(10),
        &mut Refuses,
    ) {
        Err(StreamError::Sink(r)) => assert_eq!(r.code, Code::NoSpace),
        other => panic!("{other:?}"),
    }
    assert!(started.elapsed() < Duration::from_secs(5));
}

// REQ: OPS-903 (design 4.6 step 2; ADR-1125 point 15h) — the staging sink: `no_space` at the
// length, before any file; more bytes than the length, or fewer, fail; a hash other than the
// signed one is `bad_hash`; a whole, signed body leaves `.wrendns.new` mode `0755`.
#[test]
fn ops_903_the_asset_is_staged_as_it_arrives() {
    let fx = Fixture::new();
    let bin = fx.helper().bin_dir().unwrap();
    let body = b"#!/bin/sh\necho staged\n".to_vec();
    let want = crate::updatehelper::sha256_hex(&body);

    let mut s = Staging::new(&bin, |_| u64::MAX);
    assert_eq!(s.length(body.len() as u64).unwrap_err().code, Code::NoSpace);
    assert!(!fx.paths.staged().exists());

    let mut s = Staging::new(&bin, |len| len);
    s.length(4).unwrap();
    assert_eq!(s.write(&body).unwrap_err().code, Code::FetchFailed);

    let mut s = Staging::new(&bin, |len| len);
    s.length(body.len() as u64).unwrap();
    s.write(&body[..5]).unwrap();
    assert_eq!(s.finish(&want).unwrap_err().code, Code::FetchFailed);

    let mut s = Staging::new(&bin, |len| len);
    s.length(body.len() as u64).unwrap();
    s.write(&body).unwrap();
    assert_eq!(s.finish(&"0".repeat(64)).unwrap_err().code, Code::BadHash);

    let mut s = Staging::new(&bin, |len| len);
    s.length(body.len() as u64).unwrap();
    for c in body.chunks(3) {
        s.write(c).unwrap();
    }
    assert_eq!(s.finish(&want.to_ascii_uppercase()).unwrap(), want);
    assert_eq!(std::fs::read(fx.paths.staged()).unwrap(), body);
    let mode = std::fs::metadata(fx.paths.staged())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o755);
}

// REQ: OPS-903 (T43.2 AC 7; design 4.6 step 2) — a whole install through a fetch child as the
// update user: the index, its signature and the asset each come back in a frame, the asset is
// staged as it arrives, the sweep runs, and the release is in place.
#[test]
#[ignore = "needs root: run as root with --ignored"]
fn ops_903_an_install_through_the_fetch_child() {
    require_root();
    let uid = test_uid(7);
    let fx = Fixture::new();
    let dir = shared_dir();
    let files = fx.server.files.lock().unwrap().clone();
    let put = |name: &str, path: &str| {
        let mut frame = Vec::new();
        write_frame(&mut frame, Ok(&[&files[path]])).unwrap();
        std::fs::write(dir.path().join(name), frame).unwrap();
    };
    put("index", "/stable/releases.json");
    put("sig", "/stable/releases.json.minisig");
    put("asset", &format!("/stable/{ASSET}"));
    let d = dir.path().display();
    let prog = script(
        dir.path(),
        "fetch.sh",
        &format!(
            "read url\ncase \"$url\" in\n  *.minisig) cat {d}/sig;;\n  */releases.json) cat {d}/index;;\n  *) cat {d}/asset;;\nesac\n"
        ),
    );
    let f = child_fetch(prog, uid, dir.path());
    let mut h = fx.helper();
    h.fetch = &f;
    h.install("1.5.0").unwrap();
    assert_eq!(fx.exe(), Release::new("1.5.0").binary);
    assert_eq!(live_processes(Path::new("/proc"), uid, 0).unwrap(), 0);
}
