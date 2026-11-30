// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-004, OPS-904, OPS-903 (T43.1 AC 10) — `self-update` on the shared module: it
//! refuses while a job from the UI is open, keeps the previous binary as `wrendns.prev`, leaves
//! no job marker and a `committed` `origin: cli` entry; `--rollback` and `--close-probation`
//! act under the lock; recovery after a `self-update` killed mid-swap finishes or undoes the
//! swap and never runs a start check or a restore.

use std::time::Duration;

use super::fakes::{Fixture, Release, write};
use crate::updatehelper::cli::JOB_OPEN;
use crate::updatehelper::state::{JobState, Origin};
use crate::updatehelper::{Code, SwapStep, sha256_hex};

fn new_binary() -> Vec<u8> {
    Release::new("1.5.0").binary
}

// REQ: OPS-004 — a `self-update` install: the new binary in place, `wrendns.prev` the old one,
// `wrendns.old` removed, no `private/swapped`, the journal's entry `committed` with
// `origin: cli`, no restart asked.
#[test]
fn ops_004_self_update_leaves_no_open_job() {
    let fx = Fixture::new();
    write(&fx.paths.old(), b"older", 0o755);
    let new = new_binary();
    let prev = fx.helper().cli_install(&new, &sha256_hex(&new)).unwrap();
    assert_eq!(prev, fx.paths.prev());
    assert_eq!(fx.exe(), new);
    assert_eq!(std::fs::read(fx.paths.prev()).unwrap(), fx.old);
    assert!(!fx.paths.old().exists());
    assert!(!fx.paths.swapped().exists());
    assert_eq!(fx.systemd.restarts.get(), 0);
    let j = fx.state().journal().unwrap().job.unwrap();
    assert_eq!((j.origin, j.state), (Origin::Cli, JobState::Committed));
    assert_eq!(j.to_sha256.as_deref(), Some(sha256_hex(&new).as_str()));
    // A wrong hash is refused and changes nothing.
    let r = fx
        .helper()
        .cli_install(b"other", &sha256_hex(&new))
        .unwrap_err();
    assert_eq!(r.code, Code::BadHash);
    assert_eq!(fx.exe(), new);
}

// REQ: OPS-004 — `self-update` refuses while a job from the UI is open.
#[test]
fn ops_004_self_update_refuses_while_a_job_is_open() {
    let fx = Fixture::new();
    fx.helper().install("1.5.0").unwrap();
    let other = b"#!/bin/sh\necho x\n".to_vec();
    let r = fx
        .helper()
        .cli_install(&other, &sha256_hex(&other))
        .unwrap_err();
    assert_eq!(r.code, Code::Busy);
    assert_eq!(r.sentence, JOB_OPEN);
    assert_eq!(fx.exe(), new_binary());
}

// REQ: OPS-004 — `--rollback` and `--close-probation` wait for the lock and answer `busy` when
// another instance holds it.
#[test]
fn ops_004_rollback_and_close_probation_take_the_lock() {
    let fx = Fixture::new();
    let st = fx.state();
    let lock = st.lock(Duration::ZERO).unwrap();
    assert_eq!(
        fx.helper().cli_rollback(false).unwrap_err().code,
        Code::Busy
    );
    assert_eq!(
        fx.helper().cli_close_probation().unwrap_err().code,
        Code::Busy
    );
    let new = new_binary();
    assert_eq!(
        fx.helper()
            .cli_install(&new, &sha256_hex(&new))
            .unwrap_err()
            .code,
        Code::Busy
    );
    drop(lock);
    assert_eq!(
        fx.helper().cli_close_probation().unwrap_err().code,
        Code::NoJob
    );
}

// REQ: OPS-004 — `--rollback` with no job puts `wrendns.prev` back; during a probation it
// restores under the hash rule and ends the job `restored`.
#[test]
fn ops_004_rollback_outside_and_inside_a_job() {
    let fx = Fixture::new();
    let new = new_binary();
    fx.helper().cli_install(&new, &sha256_hex(&new)).unwrap();
    fx.helper().cli_rollback(false).unwrap();
    assert_eq!(fx.exe(), fx.old);
    assert_eq!(fx.systemd.restarts.get(), 0);

    let fx = Fixture::new();
    let job = fx.helper().install("1.5.0").unwrap().job;
    let pid = fx.systemd.unit.borrow().main_pid;
    fx.helper().ready(&job, pid).unwrap();
    fx.helper().start_check(&job).unwrap();
    write(&fx.paths.prev(), b"#!/bin/sh\necho other\n", 0o755);
    assert_eq!(
        fx.helper().cli_rollback(false).unwrap_err().code,
        Code::RestoreMismatch
    );
    assert_eq!(fx.exe(), new_binary());
    write(&fx.paths.prev(), &fx.old, 0o755);
    let restarts = fx.systemd.restarts.get();
    fx.helper().cli_rollback(false).unwrap();
    assert_eq!(fx.exe(), fx.old);
    assert_eq!(fx.systemd.restarts.get(), restarts + 1);
    let j = fx.state().journal().unwrap().job.unwrap();
    assert_eq!(
        (j.state, j.code),
        (JobState::Restored, Some(Code::Operator))
    );
    assert!(!fx.paths.swapped().exists());
}

// REQ: OPS-004, OPS-903 — a `self-update` killed after each step of its swap that leaves the job
// marker (the recovery units' condition): recovery finishes it (`committed`) and never restarts
// the unit, runs a start check or restores. A kill before the marker is settled by the next
// command under the lock (`ops_004_a_killed_self_update_does_not_lock_the_next_one_out`).
#[test]
fn ops_004_recovery_after_a_killed_self_update() {
    for step in [SwapStep::Marked, SwapStep::Renamed] {
        let fx = Fixture::new();
        let new = new_binary();
        let h = fx.helper();
        h.crash_after.set(Some(step));
        assert_eq!(
            h.cli_install(&new, &sha256_hex(&new)).unwrap_err().code,
            Code::Interrupted
        );
        let exe = fx.exe();
        assert!(exe == fx.old || exe == new);
        assert!(fx.paths.swapped().exists() && fx.paths.prev().exists());
        let (state, pending) = fx.helper().recover_once().unwrap();
        assert_eq!(state, Some(JobState::Committed), "{step:?}");
        assert!(pending.is_none());
        assert_eq!(fx.exe(), new);
        assert!(!fx.paths.swapped().exists());
        assert_eq!(fx.systemd.restarts.get(), 0);
        assert!(fx.state().probation().unwrap().is_none());
    }
    // Undone when the staged file is not the one recorded.
    let fx = Fixture::new();
    let new = new_binary();
    let h = fx.helper();
    h.crash_after.set(Some(SwapStep::Marked));
    let _ = h.cli_install(&new, &sha256_hex(&new));
    std::fs::write(fx.paths.staged(), b"torn").unwrap();
    assert_eq!(fx.helper().recover().unwrap(), Some(JobState::Failed));
    assert_eq!(fx.exe(), fx.old);
    assert_eq!(fx.systemd.restarts.get(), 0);
}
