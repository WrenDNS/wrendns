// SPDX-License-Identifier: AGPL-3.0-or-later
//! The privilege split (REQ: OPS-903, NFR-003; ADR-1124 point 5, design 4.9 and 12): the network
//! work and the test run of a downloaded binary run in children under `wrendns-upd`, never as
//! root.
//!
//! Each child: supplementary groups dropped, then the gid, then the uid (`std::process::Command`
//! with `uid` and `gid` from root calls `setgroups(0)`, `setgid` and `setuid` in that order); a
//! process group of its own; standard streams on pipes or `/dev/null`; every other descriptor
//! close-on-exec (the standard library opens every descriptor so); an empty environment; `/` as
//! working directory; a time limit after which its whole group is killed (`rustix`'s
//! `kill_process_group`, with `CAP_KILL` in the units). The fetch child is this binary
//! (`update-helper fetch`), which gets the URL on its standard input, never in its argv or
//! environment, and returns the raw bytes in one frame on its standard output, within the
//! caller's bound; root checks them before it parses or keeps anything.
//!
//! **The sweep.** Before the test child starts, and when the instance ends, every remaining
//! process of `wrendns-upd` is killed by user ID, never by a uid-0 look at `/proc` (the units'
//! `ProtectProc=invisible` hides those processes from a uid-0 helper): a process dropped to
//! `wrendns-upd` runs the system `kill -KILL -- -1` from a fixed absolute path (the binary forbids
//! `unsafe`, and the safe calls signal one process or one group). `kill(-1)` from an unprivileged
//! caller returns success whenever any other process exists (the kernel does not count the ones it
//! may not signal as a failure), so its exit status cannot say that none was left: after each
//! call another process dropped to `wrendns-upd` (`update-helper sweep-check`) counts the live
//! processes of its own uid, which `ProtectProc=invisible` leaves visible to that uid, and the
//! pair repeats until the count is zero, at most [`SWEEP_LIMIT`]; one that survives, or no `kill`
//! utility, refuses the install (ADR-1125 point 15).

use std::cell::{Cell, RefCell};
use std::io::{Read as _, Write as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use super::users::Account;
use super::{Fetch, FetchError, TestRun};

/// REQ: OPS-903 (design 4.9) — where the `kill` utility may be, never found through `PATH`.
pub(crate) const KILL_PATHS: [&str; 2] = ["/usr/bin/kill", "/bin/kill"];
/// REQ: OPS-903 (design 4.9) — how long the sweep repeats before a survivor refuses the install.
pub(crate) const SWEEP_LIMIT: Duration = Duration::from_secs(2);
/// REQ: OPS-903 (ADR-1125 point 10) — how long a child's output may stay open after it exited.
const OUTPUT_WAIT: Duration = Duration::from_secs(5);
/// REQ: OPS-903 (ADR-1125 point 10) — the most of a test run's output read.
const RUN_OUTPUT_MAX: u64 = 4096;
/// The longest request the fetch child reads on its standard input (a URL and two numbers).
const FETCH_REQUEST_MAX: u64 = 4096;
/// The longest error sentence a fetch child may return.
const FETCH_ERROR_MAX: usize = 300;

/// The fetch child's answer frames: a tag byte, then for `BODY` an 8-byte big-endian length
/// and the bytes, for `ERROR` a 2-byte length and a sentence.
const BODY: u8 = b'K';
const TOO_LARGE: u8 = b'L';
const TIMED_OUT: u8 = b'T';
const ERROR: u8 = b'E';

/// The account the children run as: `wrendns-upd` checked (`users.rs`), or the reason it may
/// not be used (every child then refuses to start).
pub(crate) type AccountCheck = Result<Account, String>;

/// A command with the children's common settings.
fn base_command(program: &Path, account: Option<Account>) -> Command {
    let mut c = Command::new(program);
    c.env_clear()
        .current_dir("/")
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(a) = account {
        c.gid(a.gid).uid(a.uid);
    }
    c
}

fn pid_of(child: &Child) -> Option<rustix::process::Pid> {
    i32::try_from(child.id())
        .ok()
        .and_then(rustix::process::Pid::from_raw)
}

/// REQ: OPS-903 (ADR-1124 point 5) — kills the process group `pgid` (the child's own, as it
/// leads it); a group already gone is not an error.
pub(crate) fn kill_group(pgid: rustix::process::Pid) {
    let _ = rustix::process::kill_process_group(pgid, rustix::process::Signal::KILL);
}

/// Waits for `child` at most `limit`; past it the child's whole group is killed and `None`
/// returned. The group is killed after a normal exit too (anything it left in its group).
fn wait_group(
    child: &mut Child,
    limit: Duration,
) -> Option<std::io::Result<std::process::ExitStatus>> {
    let pgid = pid_of(child);
    let out = super::systemd::wait_within_with(child, limit, |c| {
        if let Some(g) = pid_of(c) {
            kill_group(g);
        }
    });
    if let Some(g) = pgid {
        kill_group(g);
    }
    out
}

/// The program and arguments that count the live processes of its own uid
/// (`update-helper sweep-check`; a script in tests).
#[derive(Debug, Clone)]
pub(crate) struct Counter {
    pub(crate) program: PathBuf,
    pub(crate) args: Vec<String>,
}

/// Runs `program args` as `account` and returns what it printed (at most 4 KiB) when it
/// exited with success.
fn run_as(account: Account, program: &Path, args: &[&str]) -> Result<String, String> {
    let mut c = base_command(program, Some(account));
    c.args(args).env("LC_ALL", "C").stdout(Stdio::piped());
    let mut child = c
        .spawn()
        .map_err(|e| format!("{} does not start: {e}", program.display()))?;
    let mut stdout = child.stdout.take();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        if let Some(s) = stdout.as_mut() {
            let _ = s.take(4096).read_to_end(&mut out);
        }
        let _ = tx.send(out);
    });
    let status = wait_group(&mut child, SWEEP_LIMIT)
        .ok_or_else(|| format!("{} did not finish", program.display()))?
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("{} failed ({status})", program.display()));
    }
    let out = rx.recv_timeout(OUTPUT_WAIT).unwrap_or_default();
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// REQ: OPS-903 (design 4.9; ADR-1125 point 15) — every process of `account`'s uid killed by
/// user ID: a process dropped to the account runs `kill -KILL -- -1` (which signals every
/// process that uid may signal, and not itself) from the first of `kill_paths` that exists;
/// then `counter`, as the same account, counts the live processes of that uid it can see
/// (besides itself); the pair repeats until the count is zero, or fails past `limit`.
pub(crate) fn sweep(
    account: Account,
    kill_paths: &[&Path],
    counter: &Counter,
    limit: Duration,
) -> Result<(), String> {
    let kill = kill_paths
        .iter()
        .find(|p| p.is_absolute() && p.is_file())
        .ok_or("no kill utility at /usr/bin/kill or /bin/kill")?;
    let args: Vec<&str> = counter.args.iter().map(String::as_str).collect();
    let started = Instant::now();
    loop {
        run_as(account, kill, &["-KILL", "--", "-1"])?;
        let left = run_as(account, &counter.program, &args)?;
        let left: u64 = left
            .trim()
            .parse()
            .map_err(|_| "the process count is not a number".to_owned())?;
        if left == 0 {
            return Ok(());
        }
        if started.elapsed() >= limit {
            return Err(format!(
                "{left} process(es) of the update user survived {} s of kills",
                limit.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// REQ: OPS-903 (ADR-1125 point 15) — the live processes (not zombies) of `uid` under `proc`,
/// `except` the caller.
pub(crate) fn live_processes(proc: &Path, uid: u32, except: u32) -> std::io::Result<u64> {
    let mut n = 0;
    for entry in std::fs::read_dir(proc)? {
        let Ok(entry) = entry else { continue };
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == except {
            continue;
        }
        // A process that ended between the listing and the read is gone.
        let Ok(status) = std::fs::read_to_string(entry.path().join("status")) else {
            continue;
        };
        let field = |k: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(k))
                .and_then(|v| v.split_whitespace().next().map(str::to_owned))
        };
        let real_uid = field("Uid:").and_then(|v| v.parse::<u32>().ok());
        let state = field("State:").unwrap_or_default();
        if real_uid == Some(uid) && !matches!(state.as_str(), "Z" | "X") {
            n += 1;
        }
    }
    Ok(n)
}

/// REQ: OPS-903 (ADR-1125 point 15) — `wrendns update-helper sweep-check`, run by the helper as
/// `wrendns-upd`: prints how many other live processes of its own uid it sees.
pub(crate) fn sweep_check_main() -> u8 {
    let uid = rustix::process::getuid().as_raw();
    if uid == 0 {
        return 2;
    }
    match live_processes(Path::new("/proc"), uid, std::process::id()) {
        Ok(n) => {
            let mut so = std::io::stdout().lock();
            if writeln!(so, "{n}").and_then(|()| so.flush()).is_err() {
                return 1;
            }
            0
        }
        Err(_) => 1,
    }
}

/// REQ: OPS-903 (ADR-1124 point 5) — the fetch in a child of this binary as `wrendns-upd`.
#[derive(Debug)]
pub(crate) struct ChildFetch {
    /// The binary the child runs (`$PREFIX/bin/wrendns`, the image this process runs).
    pub(crate) program: PathBuf,
    /// The arguments after it (`update-helper fetch`).
    pub(crate) args: Vec<String>,
    pub(crate) account: AccountCheck,
    pub(crate) kill_paths: Vec<PathBuf>,
    /// What counts the update user's processes after each kill.
    pub(crate) counter: Counter,
    /// The process groups of the children started, killed again before the sweep.
    groups: RefCell<Vec<rustix::process::Pid>>,
    /// A child was started since the last sweep.
    dirty: Cell<bool>,
}

impl ChildFetch {
    pub(crate) fn new(program: PathBuf, account: AccountCheck) -> Self {
        Self {
            counter: Counter {
                program: program.clone(),
                args: vec!["update-helper".into(), "sweep-check".into()],
            },
            program,
            args: vec!["update-helper".into(), "fetch".into()],
            account,
            kill_paths: KILL_PATHS.iter().map(PathBuf::from).collect(),
            groups: RefCell::new(Vec::new()),
            dirty: Cell::new(false),
        }
    }

    fn account(&self) -> Result<Account, String> {
        self.account.clone()
    }
}

/// Reads one answer frame of a fetch child, at most `max` body bytes.
fn read_frame(r: &mut impl std::io::Read, max: u64) -> Result<Vec<u8>, FetchError> {
    let mut tag = [0u8; 1];
    r.read_exact(&mut tag)
        .map_err(|_| FetchError::Failed("the fetch child gave no answer".into()))?;
    match tag[0] {
        BODY => {
            let mut len = [0u8; 8];
            r.read_exact(&mut len)
                .map_err(|_| FetchError::Failed("the fetch child's answer is cut short".into()))?;
            let len = u64::from_be_bytes(len);
            if len > max {
                return Err(FetchError::TooLarge);
            }
            let mut body = Vec::new();
            r.take(len)
                .read_to_end(&mut body)
                .map_err(|e| FetchError::Failed(e.to_string()))?;
            if body.len() as u64 != len {
                return Err(FetchError::Failed(
                    "the fetch child's answer is cut short".into(),
                ));
            }
            Ok(body)
        }
        TOO_LARGE => Err(FetchError::TooLarge),
        TIMED_OUT => Err(FetchError::TimedOut),
        ERROR => {
            let mut len = [0u8; 2];
            r.read_exact(&mut len)
                .map_err(|_| FetchError::Failed("the fetch failed".into()))?;
            let len = usize::from(u16::from_be_bytes(len)).min(FETCH_ERROR_MAX);
            let mut msg = vec![0u8; len];
            r.read_exact(&mut msg)
                .map_err(|_| FetchError::Failed("the fetch failed".into()))?;
            Err(FetchError::Failed(
                String::from_utf8_lossy(&msg).into_owned(),
            ))
        }
        _ => Err(FetchError::Failed(
            "the fetch child's answer is not understood".into(),
        )),
    }
}

impl Fetch for ChildFetch {
    fn get(&self, url: &str, max: u64, limit: Duration) -> Result<Vec<u8>, FetchError> {
        let account = self.account().map_err(FetchError::Failed)?;
        let started = Instant::now();
        let mut c = base_command(&self.program, Some(account));
        c.args(&self.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        let mut child = c
            .spawn()
            .map_err(|e| FetchError::Failed(format!("the fetch child does not start: {e}")))?;
        self.dirty.set(true);
        if let Some(g) = pid_of(&child) {
            self.groups.borrow_mut().push(g);
        }
        // REQ: OPS-903 (ADR-1124 point 5) — the URL on a pipe, never in argv or environment.
        if let Some(mut stdin) = child.stdin.take() {
            let req = format!("{url}\n{max}\n{}\n", limit.as_millis());
            let _ = stdin.write_all(req.as_bytes());
        }
        let mut stdout = child.stdout.take();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let out = stdout.as_mut().map_or_else(
                || Err(FetchError::Failed("no output".into())),
                |s| read_frame(s, max),
            );
            let _ = tx.send(out);
        });
        let Some(status) = wait_group(&mut child, limit) else {
            return Err(FetchError::TimedOut);
        };
        status.map_err(|e| FetchError::Failed(e.to_string()))?;
        let left = limit.saturating_sub(started.elapsed()).min(OUTPUT_WAIT);
        rx.recv_timeout(left).map_err(|_| FetchError::TimedOut)?
    }

    fn sweep(&self) -> Result<(), String> {
        if !self.dirty.get() {
            return Ok(());
        }
        for g in self.groups.borrow_mut().drain(..) {
            kill_group(g);
        }
        let paths: Vec<&Path> = self.kill_paths.iter().map(PathBuf::as_path).collect();
        sweep(self.account()?, &paths, &self.counter, SWEEP_LIMIT)?;
        self.dirty.set(false);
        Ok(())
    }
}

/// REQ: OPS-903 (ADR-1124 points 5 and 6) — the test run of a staged binary as `wrendns-upd`,
/// in a process group of its own, killed with its group past the limit.
#[derive(Debug)]
pub(crate) struct ChildRun {
    pub(crate) account: AccountCheck,
}

impl TestRun for ChildRun {
    fn version(&self, path: &Path, limit: Duration) -> Result<String, String> {
        let account = self.account.clone()?;
        let spawn = || {
            let mut c = base_command(path, Some(account));
            c.arg("--version").stdout(Stdio::piped());
            c.spawn()
        };
        // A file just written can be busy for an instant (ETXTBSY), as in `DirectRun`.
        let mut tries = 0;
        let mut child = loop {
            match spawn() {
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 20 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(25));
                }
                other => break other.map_err(|e| format!("does not start: {e}"))?,
            }
        };
        let mut stdout = child.stdout.take();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut out = Vec::new();
            if let Some(s) = stdout.as_mut() {
                let _ = s.take(RUN_OUTPUT_MAX).read_to_end(&mut out);
            }
            let _ = tx.send(out);
        });
        let started = Instant::now();
        let late = || format!("did not finish within {} s", limit.as_secs());
        let status = wait_group(&mut child, limit)
            .ok_or_else(late)?
            .map_err(|e| e.to_string())?;
        let out = rx
            .recv_timeout(limit.saturating_sub(started.elapsed()))
            .map_err(|_| late())?;
        if !status.success() {
            return Err(format!("exited with {status}"));
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }
}

/// REQ: OPS-903 (ADR-1124 point 5) — `wrendns update-helper fetch`, the fetch child: reads the
/// URL, the size bound and the time limit from its standard input, fetches, and writes one
/// frame to its standard output. Started only by the helper, as `wrendns-upd`.
pub(crate) fn fetch_child_main() -> u8 {
    let mut req = Vec::new();
    if std::io::stdin()
        .take(FETCH_REQUEST_MAX)
        .read_to_end(&mut req)
        .is_err()
    {
        return 2;
    }
    let text = String::from_utf8_lossy(&req);
    let mut lines = text.lines();
    let (Some(url), Some(max), Some(limit)) = (lines.next(), lines.next(), lines.next()) else {
        return 2;
    };
    let (Ok(max), Ok(limit)) = (max.parse::<u64>(), limit.parse::<u64>()) else {
        return 2;
    };
    let out = super::InProcess.get(url, max, Duration::from_millis(limit));
    let mut frame = Vec::new();
    match out {
        Ok(body) => {
            frame.push(BODY);
            frame.extend_from_slice(&(body.len() as u64).to_be_bytes());
            frame.extend_from_slice(&body);
        }
        Err(FetchError::TooLarge) => frame.push(TOO_LARGE),
        Err(FetchError::TimedOut) => frame.push(TIMED_OUT),
        Err(FetchError::Failed(m)) => {
            let mut end = m.len().min(FETCH_ERROR_MAX);
            while !m.is_char_boundary(end) {
                end -= 1;
            }
            let b = &m.as_bytes()[..end];
            frame.push(ERROR);
            frame.extend_from_slice(&u16::try_from(b.len()).unwrap_or(0).to_be_bytes());
            frame.extend_from_slice(b);
        }
    }
    let mut so = std::io::stdout().lock();
    if so.write_all(&frame).and_then(|()| so.flush()).is_err() {
        return 1;
    }
    0
}
