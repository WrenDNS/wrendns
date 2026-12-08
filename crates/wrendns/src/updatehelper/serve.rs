// SPDX-License-Identifier: AGPL-3.0-or-later
//! The trigger boundary (REQ: OPS-903, NFR-003; ADR-1124 points 1, 2 and 5, design 4.1 and 4.2):
//! `wrendns update-helper serve` (the main socket, the installed binary) and `serve-job` (the
//! job socket, `wrendns.prev`) serve one connection that systemd passes as standard input and
//! output, and `recover` is the recovery unit's run.
//!
//! A connection is served only when its peer's uid (`SO_PEERCRED`, read with tokio's safe
//! `peer_cred`) is the node user's; any other uid, root included, is closed with no answer. Then
//! one line of at most 512 bytes is read within 5 s, parsed into the closed set of requests
//! (`request.rs`), and answered with one line of JSON. The main socket takes `install` and
//! `status`; the job socket takes `ready`, `commit`, `restore` and `extend`; a verb on the other
//! socket is `bad_request`. `ready` carries the peer's pid, which the helper compares with the
//! unit's `MainPID`. After an `install` (or a node's `restore`) the instance runs the start check,
//! for which another instance on the job socket records the node's `ready` in the journal; and
//! before it ends it kills whatever its children left (`child.rs`). Systemd's descriptors
//! from 3 up are made close-on-exec first, so no child inherits the connection.

use std::io::{Read as _, Write as _};
use std::net::Shutdown;
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tracing::{info, warn};

use super::child::{ChildFetch, ChildRun, end_instance};
use super::request::{Request, parse};
use super::state::JobState;
use super::status::Report;
use super::users::check_upd;
use super::{Code, Helper, REQUEST_MAX_BYTES, Refusal};

/// REQ: OPS-903 (ADR-1124 point 2) — the whole request line must arrive within this.
pub(crate) const READ_LIMIT: Duration = Duration::from_secs(5);

/// Which socket a connection came in on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Socket {
    /// `wrendns-update.sock`: `install` and `status`.
    Main,
    /// `wrendns-update-job.sock`: `ready`, `commit`, `restore` and `extend`.
    Job,
}

/// The peer's credentials as the kernel reports them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Peer {
    pub(crate) uid: u32,
    pub(crate) pid: Option<u32>,
}

/// What the instance does after it answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Then {
    Nothing,
    /// The start check of this job (after an `install`, or a node's `restore`).
    StartCheck(String),
}

fn bad(why: &str) -> Refusal {
    Refusal::new(Code::BadRequest, why)
}

/// REQ: OPS-903 (ADR-1124 point 2) — one line of at most [`REQUEST_MAX_BYTES`], read within
/// `limit` in all (a peer that sends a byte at a time cannot stretch it). Anything longer,
/// slower, or cut off before a byte arrived is `bad_request`.
pub(crate) fn read_line(stream: &mut UnixStream, limit: Duration) -> Result<Vec<u8>, Refusal> {
    let deadline = Instant::now() + limit;
    let mut buf = Vec::with_capacity(REQUEST_MAX_BYTES + 1);
    let mut chunk = [0u8; 256];
    loop {
        if buf.contains(&b'\n') {
            return Ok(buf);
        }
        if buf.len() > REQUEST_MAX_BYTES {
            return Err(bad("the request is longer than 512 bytes"));
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(bad("the request did not arrive within 5 s"));
        }
        stream
            .set_read_timeout(Some(left))
            .map_err(|_| bad("the connection cannot be read"))?;
        let want = (REQUEST_MAX_BYTES + 1 - buf.len()).min(chunk.len());
        match stream.read(&mut chunk[..want]) {
            Ok(0) if buf.is_empty() => return Err(bad("the connection closed with no request")),
            Ok(0) => return Ok(buf),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(bad("the request did not arrive within 5 s"));
            }
            Err(_) => return Err(bad("the connection cannot be read")),
        }
    }
}

/// A refusal as the answer line carries it.
pub(crate) fn refusal_json(r: &Refusal) -> Value {
    json!({"ok": false, "code": r.code.as_str(), "sentence": r.sentence})
}

/// The status as the main socket answers it.
pub(crate) fn status_json(r: &Report) -> Value {
    json!({
        "ok": true,
        "status": r.file,
        "job_state": r.job_state.map(JobState::as_str),
        "units": r.units,
        "marker": r.marker,
        "note": r.note.as_ref().map(|n| json!({
            "code": n.code.as_str(),
            "health": n.health,
            "severity": n.severity,
            "sentence": n.sentence,
            "step": n.step,
        })),
    })
}

/// REQ: OPS-903 (ADR-1124 points 1 and 2) — the answer to one parsed line on `socket`, and what
/// the instance does next.
pub(crate) fn answer(h: &Helper<'_>, socket: Socket, peer: Peer, line: &[u8]) -> (Value, Then) {
    let refused = |r: Refusal| (refusal_json(&r), Then::Nothing);
    let req = match parse(line) {
        Ok(r) => r,
        Err(r) => return refused(r),
    };
    match (socket, req) {
        (Socket::Main, Request::Install { expect }) => match h.install(&expect) {
            Ok(a) => (json!({"ok": true, "job": a.job}), Then::StartCheck(a.job)),
            Err(r) => refused(r),
        },
        (Socket::Main, Request::Status) => match h.status() {
            Ok(r) => (status_json(&r), Then::Nothing),
            Err(r) => refused(r),
        },
        (Socket::Main, _) => refused(bad("a job verb goes to the job socket")),
        (Socket::Job, Request::Ready { job }) => {
            // REQ: OPS-903 (ADR-1124 point 2) — `ready` names its sender by the kernel's pid.
            let Some(pid) = peer.pid else {
                return refused(bad("the sender's process is unknown"));
            };
            match h.ready(&job, pid) {
                Ok(()) => (json!({"ok": true}), Then::Nothing),
                Err(r) => refused(r),
            }
        }
        (Socket::Job, Request::Commit { job }) => match h.commit(&job) {
            Ok(()) => (json!({"ok": true}), Then::Nothing),
            Err(r) => refused(r),
        },
        (Socket::Job, Request::Restore { job }) => match h.restore(&job) {
            Ok(state) => {
                let then = if state == JobState::WaitingReady {
                    Then::StartCheck(job)
                } else {
                    Then::Nothing
                };
                (json!({"ok": true, "state": state.as_str()}), then)
            }
            Err(r) => refused(r),
        },
        (Socket::Job, Request::Extend { job }) => match h.extend(&job) {
            Ok(secs) => (json!({"ok": true, "until_secs": secs}), Then::Nothing),
            Err(r) => refused(r),
        },
        (Socket::Job, Request::Install { .. } | Request::Status) => {
            refused(bad("install and status go to the main socket"))
        }
    }
}

/// REQ: OPS-903 (ADR-1124 points 1 and 2) — serves one connection: the peer check (a peer whose
/// uid is not `node_uid`, or with no known node user, is closed with no answer), the line within
/// `limit`, the answer. Returns what the instance does next. The connection is shut down in
/// both directions before it returns (ADR-1125 point 15d): systemd's descriptors 0 and 1 stay
/// open to it until the instance exits, after the start check and the sweep, and the peer must
/// see the end of the answer at once.
pub(crate) fn serve_conn(
    h: &Helper<'_>,
    socket: Socket,
    node_uid: &Result<u32, String>,
    peer: Peer,
    stream: &mut UnixStream,
    limit: Duration,
) -> Then {
    let then = serve_conn_inner(h, socket, node_uid, peer, stream, limit);
    let _ = stream.shutdown(Shutdown::Both);
    then
}

fn serve_conn_inner(
    h: &Helper<'_>,
    socket: Socket,
    node_uid: &Result<u32, String>,
    peer: Peer,
    stream: &mut UnixStream,
    limit: Duration,
) -> Then {
    match node_uid {
        Ok(uid) if *uid == peer.uid => {}
        Ok(_) => {
            warn!(uid = peer.uid, "a connection from another user was closed");
            return Then::Nothing;
        }
        Err(why) => {
            warn!("the node's user is unknown ({why}): the connection was closed");
            return Then::Nothing;
        }
    }
    let (value, then) = match read_line(stream, limit) {
        Ok(line) => answer(h, socket, peer, &line),
        Err(r) => (refusal_json(&r), Then::Nothing),
    };
    if let Some(code) = value.get("code").and_then(Value::as_str) {
        info!(code, "update helper request refused");
    }
    let mut out = value.to_string();
    out.push('\n');
    // The node an install restarts may be gone by now: a write that fails changes nothing.
    let _ = stream.write_all(out.as_bytes());
    let _ = stream.flush();
    then
}

/// REQ: OPS-903 (ADR-1124 point 2) — the peer's uid and pid (`SO_PEERCRED`) through tokio's
/// safe `peer_cred`, on a clone of the descriptor. Tokio takes only a non-blocking descriptor,
/// and the clone shares the connection's file status, so the connection is made blocking again
/// before it is read.
pub(crate) fn peer_of(stream: &UnixStream) -> std::io::Result<Peer> {
    let clone = stream.try_clone()?;
    clone.set_nonblocking(true)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()?;
    let peer = rt.block_on(async move {
        let s = tokio::net::UnixStream::from_std(clone)?;
        let c = s.peer_cred()?;
        Ok::<_, std::io::Error>(Peer {
            uid: c.uid(),
            pid: c.pid().and_then(|p| u32::try_from(p).ok()),
        })
    });
    stream.set_nonblocking(false)?;
    peer
}

/// The helper's log goes to standard error (the journal); it reads no environment of its own.
pub(crate) fn init_log() {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_target(false)
        .with_max_level(tracing::Level::INFO)
        .try_init();
}

/// `$PREFIX/bin`, the directory of the image this process runs.
pub(crate) fn bin_dir() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("this binary's path: {e}"))?;
    exe.parent()
        .map(PathBuf::from)
        .ok_or_else(|| "this binary has no directory".into())
}

/// REQ: OPS-903, NFR-003 (design 4.9; ADR-1125 points 15k and 26d) — every descriptor this
/// process was given from 3 up made close-on-exec, before any child starts. With
/// `StandardInput=socket` systemd passes the connection only as standard input and output (no
/// descriptor 3, no `LISTEN_` variable; seen on systemd 255 and 257), so on the shipped units
/// this finds nothing to seal: it stays as defence in depth, for a unit or a systemd that does
/// pass more, since a child that inherited the connection could write to the node.
pub(crate) fn seal_inherited_descriptors() -> Result<(), String> {
    wrendns_net::close_on_exec_from(3)
        .map(|_| ())
        .map_err(|e| format!("the inherited descriptors cannot be made close-on-exec: {e}"))
}

/// REQ: OPS-903 — `wrendns update-helper serve` (`Socket::Main`) and `serve-job`
/// (`Socket::Job`): the connection on standard input, served once.
pub(crate) fn main(socket: Socket) -> u8 {
    use super as uh;
    init_log();
    // Fails closed: the connection is closed with no answer and no child is started.
    if let Err(e) = seal_inherited_descriptors() {
        warn!("{e}");
        return 1;
    }
    let bin = match bin_dir() {
        Ok(b) => b,
        Err(e) => {
            warn!("{e}");
            return 1;
        }
    };
    let paths = uh::Paths::installed(&bin);
    // REQ: NFR-003 — the connection systemd passes, taken with safe calls only.
    let mut conn = match std::io::stdin().as_fd().try_clone_to_owned() {
        Ok(fd) => UnixStream::from(fd),
        Err(e) => {
            warn!("no connection on standard input: {e}");
            return 1;
        }
    };
    let peer = match peer_of(&conn) {
        Ok(p) => p,
        Err(e) => {
            warn!("the peer's credentials cannot be read ({e}): the connection was closed");
            return 1;
        }
    };
    let users = uh::users::read(&paths);
    let node_uid = users.clone().and_then(|u| u.node_uid());
    // REQ: OPS-903 (design 4.9) — `wrendns-upd` checked at every serve; an unsafe account only
    // refuses `install` (`unsafe_user`, in its place in the checks), as no other verb runs a
    // child.
    let account = users.and_then(|u| check_upd(&u, &paths.trust_root));
    let fetch = ChildFetch::new(paths.exe(), account.clone());
    let run = ChildRun::new(account);
    let systemctl = uh::Systemctl::find();
    let systemd: &dyn uh::Systemd = match &systemctl {
        Some(s) => s,
        None => &uh::NoSystemd,
    };
    let h = uh::Helper {
        build: uh::Build::this(),
        paths,
        limits: uh::Limits::default(),
        systemd,
        clock: &uh::SystemClock,
        fetch: &fetch,
        test_run: &run,
        in_container: uh::in_container(),
        #[cfg(test)]
        crash_after: std::cell::Cell::new(None),
    };
    let then = serve_conn(&h, socket, &node_uid, peer, &mut conn, READ_LIMIT);
    drop(conn);
    if let Then::StartCheck(job) = then {
        match h.start_check(&job) {
            Ok(state) => info!(job = %job, state = state.as_str(), "start check ended"),
            Err(r) => warn!(job = %job, "start check: {r}"),
        }
    }
    // REQ: OPS-903 (design 4.9) — when the instance ends, nothing its children started is
    // alive (the test child's leftovers too, ADR-1125 point 15j).
    if let Err(e) = end_instance(&fetch, &run) {
        warn!("a process of the update user could not be stopped: {e}");
        return 1;
    }
    0
}

/// REQ: OPS-903 (ADR-1124 point 7) — `wrendns update-helper recover`, the recovery unit's run
/// (as `wrendns.prev`, while a job is open).
pub(crate) fn recover_main() -> u8 {
    use super as uh;
    init_log();
    let bin = match bin_dir() {
        Ok(b) => b,
        Err(e) => {
            warn!("{e}");
            return 1;
        }
    };
    let systemctl = uh::Systemctl::find();
    let systemd: &dyn uh::Systemd = match &systemctl {
        Some(s) => s,
        None => &uh::NoSystemd,
    };
    let h = uh::Helper {
        build: uh::Build::this(),
        paths: uh::Paths::installed(&bin),
        limits: uh::Limits::default(),
        systemd,
        clock: &uh::SystemClock,
        fetch: &uh::InProcess,
        test_run: &uh::DirectRun,
        in_container: uh::in_container(),
        #[cfg(test)]
        crash_after: std::cell::Cell::new(None),
    };
    match h.recover() {
        Ok(state) => {
            info!(
                state = state.map_or("none", JobState::as_str),
                "recovery ran"
            );
            0
        }
        Err(r) => {
            warn!("recovery: {r}");
            1
        }
    }
}
