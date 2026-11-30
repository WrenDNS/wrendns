// SPDX-License-Identifier: AGPL-3.0-or-later
//! The privilege split (REQ: OPS-903, NFR-003; ADR-1124 point 5, design 4.9 and 12): the network
//! work and the test run of a downloaded binary run in children under `wrendns-upd`, never as
//! root.
//!
//! Each child: supplementary groups dropped, then the gid, then the uid (`std::process::Command`
//! with `uid` and `gid` from root calls `setgroups(0)`, `setgid` and `setuid` in that order); a
//! process group of its own; standard streams on pipes or `/dev/null`; every other descriptor
//! close-on-exec (the standard library opens every descriptor so, and `serve` marks the ones
//! systemd passed, `serve.rs`); an empty environment; `/` as working directory; a time limit
//! after which its whole group is killed (`rustix`'s `kill_process_group`, with `CAP_KILL` in the
//! units). A group is killed only while its leader is still unreaped (a zombie keeps its number),
//! never after, so a number the kernel may have given to another process is never signalled
//! (ADR-1125 point 15i). The fetch child is this binary (`update-helper fetch`), which gets the
//! URL on its standard input, never in its argv or environment, and returns the raw bytes in one
//! frame on its standard output, within the caller's bound; root takes the body piece by piece
//! as it arrives (the asset is written to `.wrendns.new` while hashed, design 4.6 step 2) and
//! checks it before it parses or keeps anything.
//!
//! **The sweep.** Before the test child starts, and when the instance ends after any child ran,
//! every remaining process of `wrendns-upd` is killed by user ID, never by a uid-0 look at
//! `/proc` (the units' `ProtectProc=invisible` hides those processes from a uid-0 helper): a
//! process dropped to `wrendns-upd` runs the system `kill -KILL -- -1` from a fixed absolute path
//! (the binary forbids `unsafe`, and the safe calls signal one process or one group). `kill(-1)`
//! from an unprivileged caller returns success whenever any other process exists (the kernel does
//! not count the ones it may not signal as a failure), so its exit status cannot say that none was
//! left: after each call another process dropped to `wrendns-upd` (`update-helper sweep-check`)
//! counts the live processes of its own uid, and root reads its own unit's `cgroup.procs`, which
//! no process of the swept uid can change and `ProtectProc` does not hide, and requires that only
//! the helper itself is left in it; the pair repeats until both say none, at most
//! [`SWEEP_LIMIT`]; one that survives, no `kill` utility, or a cgroup that cannot be read refuses
//! the install (ADR-1125 point 15).

use std::cell::Cell;
use std::io::{Read as _, Write as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::users::Account;
use super::{Fetch, FetchError, Memory, Sink, StreamError, TestRun};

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
/// REQ: OPS-903 (ADR-1125 point 15h) — the piece of a fetch child's body root holds at once.
const PIECE: usize = 64 * 1024;
/// The pieces in flight between the pipe's reader and the sink.
const PIECES_IN_FLIGHT: usize = 4;
/// The most of a `cgroup.procs` read.
const CGROUP_PROCS_MAX: u64 = 1024 * 1024;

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
    wait_group_with(child, limit, kill_group)
}

/// REQ: OPS-903 (ADR-1125 point 15i) — [`wait_group`] with `kill` doing the group kill. The
/// child's exit is seen with `waitid(WNOWAIT)`, which leaves it a zombie: its group is killed
/// while the zombie still holds the group's number, and only then reaped. Once reaped, the
/// number may belong to another process group, so it is never signalled again.
pub(crate) fn wait_group_with(
    child: &mut Child,
    limit: Duration,
    kill: impl Fn(rustix::process::Pid),
) -> Option<std::io::Result<std::process::ExitStatus>> {
    use rustix::process::{WaitId, WaitIdOptions, waitid};
    let Some(pgid) = pid_of(child) else {
        return Some(Err(std::io::Error::other("the child has no pid")));
    };
    let started = Instant::now();
    loop {
        match waitid(
            WaitId::Pid(pgid),
            WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG,
        ) {
            Ok(Some(_)) => {
                kill(pgid);
                return Some(child.wait());
            }
            Ok(None) if started.elapsed() >= limit => {
                kill(pgid);
                let _ = child.wait();
                return None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => {
                // The child cannot be waited for: kill its group while it is unreaped.
                kill(pgid);
                let _ = child.wait();
                return Some(Err(e.into()));
            }
        }
    }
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
    let (tx, rx) = mpsc::channel();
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

/// REQ: OPS-903 (ADR-1125 point 15j) — the `cgroup.procs` of this process's own cgroup (the
/// unit's, under systemd), from the cgroup v2 line (`0::/path`) of `/proc/self/cgroup`. A path
/// that is not absolute or has a `..` part, or no cgroup v2 line, is an error.
pub(crate) fn own_cgroup_procs() -> Result<PathBuf, String> {
    let text = std::fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| format!("/proc/self/cgroup cannot be read: {e}"))?;
    let path = text
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or("this process has no cgroup v2 path")?;
    cgroup_procs_of(path)
}

/// The `cgroup.procs` file of the cgroup v2 path `path`.
pub(crate) fn cgroup_procs_of(path: &str) -> Result<PathBuf, String> {
    let rel = path
        .strip_prefix('/')
        .ok_or("the cgroup path is not absolute")?;
    if rel.split('/').any(|p| p == ".." || p == ".") || rel.contains('\0') {
        return Err("the cgroup path is not plain".into());
    }
    let mut p = PathBuf::from("/sys/fs/cgroup");
    if !rel.is_empty() {
        p.push(rel);
    }
    p.push("cgroup.procs");
    Ok(p)
}

/// REQ: OPS-903 (ADR-1125 point 15j) — the processes in the cgroup whose `cgroup.procs` is
/// `procs`, other than `me`. Read by root: no process of another uid can change it or hide
/// from it.
pub(crate) fn cgroup_others(procs: &Path, me: u32) -> Result<Vec<u32>, String> {
    let mut text = String::new();
    std::fs::File::open(procs)
        .and_then(|f| f.take(CGROUP_PROCS_MAX).read_to_string(&mut text))
        .map_err(|e| format!("{} cannot be read: {e}", procs.display()))?;
    let mut others = Vec::new();
    for l in text.lines() {
        let pid: u32 = l
            .trim()
            .parse()
            .map_err(|_| format!("{} does not parse", procs.display()))?;
        if pid != me {
            others.push(pid);
        }
    }
    Ok(others)
}

/// REQ: OPS-903 (design 4.9; ADR-1125 point 15) — every process of `account`'s uid killed by
/// user ID: a process dropped to the account runs `kill -KILL -- -1` (which signals every
/// process that uid may signal, and not itself) from the first of `kill_paths` that exists;
/// then `counter`, as the same account, counts the live processes of that uid it can see
/// (besides itself), and root reads `cgroup` (this process's own `cgroup.procs`, when given),
/// in which only this process may be left; the steps repeat until both say none, or fail past
/// `limit`.
pub(crate) fn sweep(
    account: Account,
    kill_paths: &[&Path],
    counter: &Counter,
    cgroup: Option<&Path>,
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
        let others = match cgroup {
            Some(p) => cgroup_others(p, std::process::id())?.len(),
            None => 0,
        };
        if left == 0 && others == 0 {
            return Ok(());
        }
        if started.elapsed() >= limit {
            return Err(format!(
                "{left} process(es) of the update user, and {others} other process(es) in the \
                 helper's cgroup, survived {} s of kills",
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
/// `wrendns-upd`: prints how many other live processes of its own uid it sees. As root it
/// refuses (exit 2): root's count would be meaningless.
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
    /// REQ: OPS-903 (ADR-1125 point 15j) — this process's own `cgroup.procs`, which root reads
    /// after each kill; an error refuses every sweep. `None` only in tests, whose cgroup holds
    /// the test runner's other processes.
    pub(crate) cgroup: Option<Result<PathBuf, String>>,
    /// A child of the update user was started since the last sweep.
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
            cgroup: Some(own_cgroup_procs()),
            dirty: Cell::new(false),
        }
    }

    fn account(&self) -> Result<Account, String> {
        self.account.clone()
    }
}

/// One step of a fetch child's answer as its reader passes it on.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Piece {
    /// The body's length, before its bytes.
    Length(u64),
    /// The next bytes of the body.
    Bytes(Vec<u8>),
}

/// REQ: OPS-903 (ADR-1125 points 15e and 15h) — reads one answer frame of a fetch child, at most
/// `max` body bytes, handing the length and then the body in pieces of at most [`PIECE`] bytes
/// to `on` (which returns `false` to stop). A length above `max` is `TooLarge` before any byte
/// is read; a body cut short, an error frame or an unknown tag is a failure.
pub(crate) fn read_frame_with(
    r: &mut impl std::io::Read,
    max: u64,
    on: &mut dyn FnMut(Piece) -> bool,
) -> Result<(), FetchError> {
    let short = || FetchError::Failed("the fetch child's answer is cut short".into());
    let mut tag = [0u8; 1];
    r.read_exact(&mut tag)
        .map_err(|_| FetchError::Failed("the fetch child gave no answer".into()))?;
    match tag[0] {
        BODY => {
            let mut len = [0u8; 8];
            r.read_exact(&mut len).map_err(|_| short())?;
            let len = u64::from_be_bytes(len);
            if len > max {
                return Err(FetchError::TooLarge);
            }
            if !on(Piece::Length(len)) {
                return Err(FetchError::Failed("the fetch was stopped".into()));
            }
            let mut left = len;
            while left > 0 {
                let want = usize::try_from(left.min(PIECE as u64)).unwrap_or(PIECE);
                let mut buf = vec![0u8; want];
                let n = loop {
                    match r.read(&mut buf) {
                        Ok(0) => return Err(short()),
                        Ok(n) => break n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(e) => return Err(FetchError::Failed(e.to_string())),
                    }
                };
                buf.truncate(n);
                left -= n as u64;
                if !on(Piece::Bytes(buf)) {
                    return Err(FetchError::Failed("the fetch was stopped".into()));
                }
            }
            Ok(())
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

/// One whole answer frame read into memory (tests).
#[cfg(test)]
pub(crate) fn read_frame(r: &mut impl std::io::Read, max: u64) -> Result<Vec<u8>, FetchError> {
    let mut body = Vec::new();
    read_frame_with(r, max, &mut |p| {
        if let Piece::Bytes(b) = p {
            body.extend_from_slice(&b);
        }
        true
    })?;
    Ok(body)
}

/// REQ: OPS-903 (ADR-1125 points 15e and 15h) — the fetch child's answer frame for `out` (the
/// body in its parts, or the error), written to `w`: the tag and length, then each part straight
/// from where it is held, so the child never holds a second copy of the body.
pub(crate) fn write_frame(
    w: &mut impl std::io::Write,
    out: Result<&[&[u8]], &FetchError>,
) -> std::io::Result<()> {
    match out {
        Ok(parts) => {
            let len: u64 = parts.iter().map(|p| p.len() as u64).sum();
            w.write_all(&[BODY])?;
            w.write_all(&len.to_be_bytes())?;
            for p in parts {
                w.write_all(p)?;
            }
        }
        Err(FetchError::TooLarge) => w.write_all(&[TOO_LARGE])?,
        Err(FetchError::TimedOut) => w.write_all(&[TIMED_OUT])?,
        Err(FetchError::Failed(m)) => {
            let mut end = m.len().min(FETCH_ERROR_MAX);
            while !m.is_char_boundary(end) {
                end -= 1;
            }
            let b = &m.as_bytes()[..end];
            w.write_all(&[ERROR])?;
            w.write_all(&u16::try_from(b.len()).unwrap_or(0).to_be_bytes())?;
            w.write_all(b)?;
        }
    }
    w.flush()
}

impl Fetch for ChildFetch {
    fn get(&self, url: &str, max: u64, limit: Duration) -> Result<Vec<u8>, FetchError> {
        let mut body = Memory::default();
        match self.get_into(url, max, limit, &mut body) {
            Ok(()) => Ok(body.0),
            Err(StreamError::Fetch(e)) => Err(e),
            Err(StreamError::Sink(r)) => Err(FetchError::Failed(r.sentence)),
        }
    }

    fn get_into(
        &self,
        url: &str,
        max: u64,
        limit: Duration,
        sink: &mut dyn Sink,
    ) -> Result<(), StreamError> {
        let failed = |m: String| StreamError::Fetch(FetchError::Failed(m));
        let account = self.account().map_err(failed)?;
        let started = Instant::now();
        let mut c = base_command(&self.program, Some(account));
        c.args(&self.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        let mut child = c
            .spawn()
            .map_err(|e| failed(format!("the fetch child does not start: {e}")))?;
        self.dirty.set(true);
        // REQ: OPS-903 (ADR-1124 point 5) — the URL on a pipe, never in argv or environment.
        if let Some(mut stdin) = child.stdin.take() {
            let req = format!("{url}\n{max}\n{}\n", limit.as_millis());
            let _ = stdin.write_all(req.as_bytes());
        }
        // The pipe is read on a thread of its own, at most a few pieces ahead of the sink, so
        // root holds a piece at a time; the frame's length ends it, whoever holds the pipe.
        let mut stdout = child.stdout.take();
        let (tx, rx) =
            mpsc::sync_channel::<Result<Piece, Result<(), FetchError>>>(PIECES_IN_FLIGHT);
        std::thread::spawn(move || {
            let end = stdout.as_mut().map_or_else(
                || Err(FetchError::Failed("no output".into())),
                |s| read_frame_with(s, max, &mut |p| tx.send(Ok(p)).is_ok()),
            );
            let _ = tx.send(Err(end));
        });
        let deadline = started + limit;
        let out = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(left) {
                Ok(Ok(Piece::Length(n))) => {
                    if let Err(r) = sink.length(n) {
                        break Err(StreamError::Sink(r));
                    }
                }
                Ok(Ok(Piece::Bytes(b))) => {
                    if let Err(r) = sink.write(&b) {
                        break Err(StreamError::Sink(r));
                    }
                }
                Ok(Err(end)) => break end.map_err(StreamError::Fetch),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    break Err(StreamError::Fetch(FetchError::TimedOut));
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    break Err(failed("the fetch child's answer is cut short".into()));
                }
            }
        };
        // Dropping the receiver stops the reader at its next piece.
        drop(rx);
        if out.is_err() {
            let _ = wait_group(&mut child, Duration::ZERO);
            return out;
        }
        // The answer is whole: the child must still end within its limit.
        let left = deadline.saturating_duration_since(Instant::now());
        match wait_group(&mut child, left) {
            None => Err(StreamError::Fetch(FetchError::TimedOut)),
            Some(Err(e)) => Err(failed(e.to_string())),
            Some(Ok(_)) => Ok(()),
        }
    }

    /// REQ: OPS-903 (ADR-1125 point 17h) — the sweep needs this process's own `cgroup.procs`
    /// on the unified (v2) hierarchy, readable now: on a legacy or hybrid host the path from
    /// `/proc/self/cgroup` is missing or not under `/sys/fs/cgroup`, and every sweep would fail
    /// after the download.
    fn ready(&self) -> Result<(), String> {
        match &self.cgroup {
            Some(Ok(p)) => cgroup_others(p, std::process::id()).map(drop),
            Some(Err(e)) => Err(e.clone()),
            None => Ok(()),
        }
    }

    fn sweep(&self) -> Result<(), String> {
        if !self.dirty.get() {
            return Ok(());
        }
        let paths: Vec<&Path> = self.kill_paths.iter().map(PathBuf::as_path).collect();
        let cgroup = match &self.cgroup {
            Some(Ok(p)) => Some(p.as_path()),
            Some(Err(e)) => return Err(format!("the helper's cgroup is unknown: {e}")),
            None => None,
        };
        sweep(self.account()?, &paths, &self.counter, cgroup, SWEEP_LIMIT)?;
        self.dirty.set(false);
        Ok(())
    }
}

/// REQ: OPS-903 (ADR-1124 points 5 and 6) — the test run of a staged binary as `wrendns-upd`,
/// in a process group of its own, killed with its group past the limit.
#[derive(Debug)]
pub(crate) struct ChildRun {
    pub(crate) account: AccountCheck,
    /// A test child was started (the instance's end sweeps after it).
    ran: Cell<bool>,
}

impl ChildRun {
    pub(crate) fn new(account: AccountCheck) -> Self {
        Self {
            account,
            ran: Cell::new(false),
        }
    }
}

/// REQ: OPS-903 (design 4.9; ADR-1125 point 15j) — when the instance ends, nothing a child of
/// the update user started is alive: the sweep runs when a fetch child or a test child ran
/// since the last sweep.
pub(crate) fn end_instance(fetch: &ChildFetch, run: &ChildRun) -> Result<(), String> {
    if run.ran.replace(false) {
        fetch.dirty.set(true);
    }
    fetch.sweep()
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
        self.ran.set(true);
        let mut stdout = child.stdout.take();
        let (tx, rx) = mpsc::channel();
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

/// REQ: OPS-903 (ADR-1124 point 5) — the fetch child's work: reads the URL, the size bound and
/// the time limit from `input`, fetches with this process's HTTP client (the body held once, in
/// blocks), and writes one frame to `output`.
pub(crate) fn fetch_child(input: &mut impl std::io::Read, output: &mut impl std::io::Write) -> u8 {
    let mut req = Vec::new();
    if input.take(FETCH_REQUEST_MAX).read_to_end(&mut req).is_err() {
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
    let written = match super::fetch::get_blocks(url, max, Duration::from_millis(limit)) {
        Ok(body) => {
            let parts: Vec<&[u8]> = body.blocks.iter().map(Vec::as_slice).collect();
            write_frame(output, Ok(&parts))
        }
        Err(e) => write_frame(output, Err(&e)),
    };
    if written.is_err() {
        return 1;
    }
    0
}

/// `wrendns update-helper fetch`, the fetch child: [`fetch_child`] on its standard input and
/// output. Started only by the helper, as `wrendns-upd`.
pub(crate) fn fetch_child_main() -> u8 {
    fetch_child(&mut std::io::stdin().lock(), &mut std::io::stdout().lock())
}
