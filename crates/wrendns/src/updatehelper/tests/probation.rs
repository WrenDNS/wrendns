// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-903 (T43.1 AC 6, 7, 13) — `ready`, the start check, the probation with `commit`,
//! `restore` and `extend`, the root's judgment from a fake `systemctl show`, the end of the
//! probation by either clock, and the status of a job whose `wrendns.prev` cannot be used.

use std::os::unix::fs::PermissionsExt as _;
use std::time::Duration;

use super::fakes::{Fixture, Release, write};
use crate::updatehelper::Code;
use crate::updatehelper::state::{JobState, Restart};
use crate::updatehelper::status::CLOSE_STEP;

/// Installs 1.5.0 and passes its start check: the job in probation.
fn in_probation(fx: &Fixture) -> String {
    let job = fx.helper().install("1.5.0").unwrap().job;
    let pid = fx.systemd.unit.borrow().main_pid;
    fx.helper().ready(&job, pid).unwrap();
    assert_eq!(fx.helper().start_check(&job).unwrap(), JobState::Probation);
    job
}

fn new_binary() -> Vec<u8> {
    Release::new("1.5.0").binary
}

fn state_of(fx: &Fixture) -> JobState {
    fx.state().journal().unwrap().job.unwrap().state
}

fn code_of(fx: &Fixture) -> Option<Code> {
    fx.state().journal().unwrap().job.unwrap().code
}

/// After a restore the previous binary is in place and waits for its `ready`; with it, the job
/// ends `restored`.
fn finish_restore(fx: &Fixture, job: &str) {
    assert_eq!(fx.exe(), fx.old, "the previous binary is not back");
    assert_eq!(state_of(fx), JobState::WaitingReady);
    let pid = fx.systemd.unit.borrow().main_pid;
    fx.helper().ready(job, pid).unwrap();
    assert_eq!(fx.helper().start_check(job).unwrap(), JobState::Restored);
    assert!(!fx.paths.swapped().exists());
}

// REQ: OPS-903 — the start check: a pass opens the probation; with no `ready` the release is
// restored (`start_failed`); a release that restarts during the check is restored at once.
#[test]
fn ops_903_start_check_passes_or_restores() {
    let fx = Fixture::new();
    in_probation(&fx);
    let st = fx.state();
    let p = st.probation().unwrap().unwrap();
    assert_eq!(p.until_secs, 90 * 60);
    assert_eq!(st.status().unwrap().job.unwrap().state, JobState::Probation);

    let fx = Fixture::new();
    let job = fx.helper().install("1.5.0").unwrap().job;
    let restarts = fx.systemd.restarts.get();
    // No `ready` within the limit (the test clock moves on while the check waits).
    let after = fx.helper().start_check(&job);
    assert_eq!(fx.exe(), fx.old);
    assert_eq!(code_of(&fx), Some(Code::StartFailed));
    assert_eq!(fx.systemd.restarts.get(), restarts + 1);
    // The previous binary sent no `ready` either: the restore failed, which is said.
    assert_eq!(after.unwrap(), JobState::RestoreFailed);

    let fx = Fixture::new();
    let job = fx.helper().install("1.5.0").unwrap().job;
    fx.systemd.set(|u| u.nrestarts += 1);
    let pid = fx.systemd.unit.borrow().main_pid;
    fx.helper().ready(&job, pid).unwrap();
    fx.helper().start_check(&job).unwrap();
    assert_eq!(fx.exe(), fx.old);
    assert_eq!(code_of(&fx), Some(Code::StartFailed));
}

// REQ: OPS-903 — `ready` outside `waiting_ready`, or from a pid that is not the unit's
// `MainPID`, is refused and does not end the start check.
#[test]
fn ops_903_ready_only_from_the_main_process_while_waiting() {
    let fx = Fixture::new();
    let job = fx.helper().install("1.5.0").unwrap().job;
    let pid = fx.systemd.unit.borrow().main_pid;
    let r = fx.helper().ready(&job, pid + 7).unwrap_err();
    assert_eq!(r.code, Code::BadRequest);
    assert!(!fx.state().journal().unwrap().job.unwrap().ready);
    assert_eq!(
        fx.helper().ready(&job, 0).unwrap_err().code,
        Code::BadRequest
    );
    // The right `ready` still passes the start check.
    fx.helper().ready(&job, pid).unwrap();
    assert_eq!(fx.helper().start_check(&job).unwrap(), JobState::Probation);
    // In probation `ready` is refused.
    assert_eq!(
        fx.helper().ready(&job, pid).unwrap_err().code,
        Code::BadRequest
    );

    // A worker's `ready` alone never passes it.
    let fx = Fixture::new();
    let job = fx.helper().install("1.5.0").unwrap().job;
    let pid = fx.systemd.unit.borrow().main_pid;
    let _ = fx.helper().ready(&job, pid + 1);
    assert_ne!(fx.helper().start_check(&job).unwrap(), JobState::Probation);
    assert_eq!(fx.exe(), fx.old);
}

// REQ: OPS-903 — `restore` during probation puts the old binary back; with a `.prev` whose
// hash is not the journal's "from" it changes nothing (`restore_mismatch`); outside the
// probation it is `not_in_probation`.
#[test]
fn ops_903_restore_in_and_out_of_probation() {
    let fx = Fixture::new();
    let job = in_probation(&fx);
    assert_eq!(fx.helper().restore(&job).unwrap(), JobState::WaitingReady);
    finish_restore(&fx, &job);
    assert_eq!(
        fx.helper().restore(&job).unwrap_err().code,
        Code::NotInProbation
    );

    let fx = Fixture::new();
    let job = in_probation(&fx);
    write(&fx.paths.prev(), b"#!/bin/sh\necho other\n", 0o755);
    let restarts = fx.systemd.restarts.get();
    assert_eq!(
        fx.helper().restore(&job).unwrap_err().code,
        Code::RestoreMismatch
    );
    assert_eq!(fx.exe(), new_binary());
    assert_eq!(fx.systemd.restarts.get(), restarts);
    assert_eq!(state_of(&fx), JobState::Probation);

    // Before the probation (waiting for ready) and after a commit: refused.
    let fx = Fixture::new();
    let job = fx.helper().install("1.5.0").unwrap().job;
    assert_eq!(
        fx.helper().restore(&job).unwrap_err().code,
        Code::NotInProbation
    );
    let pid = fx.systemd.unit.borrow().main_pid;
    fx.helper().ready(&job, pid).unwrap();
    fx.helper().start_check(&job).unwrap();
    fx.helper().commit(&job).unwrap();
    assert_eq!(state_of(&fx), JobState::Committed);
    assert!(!fx.paths.swapped().exists());
    assert_eq!(
        fx.helper().restore(&job).unwrap_err().code,
        Code::NotInProbation
    );
    assert_eq!(fx.exe(), new_binary());
}

// REQ: OPS-903 — `extend` keeps the probation open, never past 3 hours from the start check.
#[test]
fn ops_903_extend_never_past_three_hours() {
    let fx = Fixture::new();
    let job = in_probation(&fx);
    fx.clock.advance(Duration::from_mins(80));
    assert_eq!(fx.helper().extend(&job).unwrap(), 170 * 60);
    fx.clock.advance(Duration::from_mins(20));
    fx.helper().recover().unwrap();
    assert_eq!(state_of(&fx), JobState::Probation, "closed at 90 minutes");
    fx.clock.advance(Duration::from_mins(60));
    assert_eq!(fx.helper().extend(&job).unwrap(), 180 * 60);
    fx.clock.advance(Duration::from_mins(21));
    assert_eq!(
        fx.helper().extend(&job).unwrap_err().code,
        Code::NotInProbation
    );
    assert_eq!(state_of(&fx), JobState::CommittedUnjudged);
}

/// A probation whose unit is then changed by `change`, judged by the recovery run.
fn judged(change: impl FnOnce(&Fixture), mismatched_prev: bool) -> Fixture {
    let fx = Fixture::new();
    let job = in_probation(&fx);
    fx.clock.advance(Duration::from_mins(5));
    if mismatched_prev {
        write(&fx.paths.prev(), b"#!/bin/sh\necho other\n", 0o755);
    }
    change(&fx);
    let out = fx.helper().recover_once();
    if mismatched_prev {
        assert_eq!(out.unwrap_err().code, Code::RestoreMismatch);
        assert_eq!(fx.exe(), new_binary());
        assert_eq!(state_of(&fx), JobState::Probation);
    } else {
        out.unwrap();
        assert_eq!(code_of(&fx), Some(Code::ServiceFailed));
        finish_restore(&fx, &job);
    }
    fx
}

// REQ: OPS-903 — the judgment during probation from systemd's view: the unit not active,
// `NRestarts` changed, the start time changed without a helper restart, and a new boot each
// restore with `service_failed`, and change nothing with a mismatched `.prev`.
#[test]
fn ops_903_judgment_restores_a_failing_service() {
    for mismatched in [false, true] {
        judged(
            |fx| fx.systemd.set(|u| u.active = "failed".into()),
            mismatched,
        );
        judged(
            |fx| fx.systemd.set(|u| u.active = "activating".into()),
            mismatched,
        );
        judged(|fx| fx.systemd.set(|u| u.nrestarts += 1), mismatched);
        judged(
            |fx| {
                fx.systemd.set(|u| {
                    u.start_mono += 5;
                    u.main_pid += 3;
                });
            },
            mismatched,
        );
        judged(|fx| fx.clock.reboot("boot-2"), mismatched);
    }
}

// REQ: OPS-903 — a restart the helper recorded is not counted against the release.
#[test]
fn ops_903_helper_restart_is_not_counted() {
    let fx = Fixture::new();
    in_probation(&fx);
    let st = fx.state();
    let mut job = st.journal().unwrap().job.unwrap();
    let p = st.probation().unwrap().unwrap();
    fx.clock.advance(Duration::from_secs(30));
    fx.systemd.set(|u| {
        u.start_mono += 77;
        u.main_pid += 1;
    });
    let now = fx.clock.0.borrow().clone();
    let u = fx.systemd.unit.borrow().clone();
    job.helper_restarts.push(Restart {
        nrestarts: u.nrestarts,
        start_mono: u.start_mono,
        main_pid: u.main_pid,
        at: now.clone(),
        before: None,
        failed: false,
        at_boot: false,
        before_ms: None,
    });
    assert_eq!(
        fx.helper().judge(&job, &p, &now),
        crate::updatehelper::job::Verdict::Running
    );
    job.helper_restarts.clear();
    assert!(matches!(
        fx.helper().judge(&job, &p, &now),
        crate::updatehelper::job::Verdict::Failed(_)
    ));
}

// REQ: OPS-903 — a unit active with no restart for the whole probation closes it
// `committed_unjudged` at its end; ended early by a wall clock moved forward or back, or by the
// boot-time clock past the limit, it is judged by the same rule.
#[test]
fn ops_903_end_of_probation_is_judged_by_either_clock() {
    let ends: [fn(&Fixture); 3] = [
        |fx| fx.clock.wall(4 * 3600),
        |fx| fx.clock.wall(-120),
        |fx| fx.clock.0.borrow_mut().boottime_ms += 91 * 60 * 1000,
    ];
    for end in ends {
        let fx = Fixture::new();
        in_probation(&fx);
        fx.clock.advance(Duration::from_mins(1));
        fx.helper().recover().unwrap();
        assert_eq!(state_of(&fx), JobState::Probation);
        end(&fx);
        fx.helper().recover().unwrap();
        assert_eq!(state_of(&fx), JobState::CommittedUnjudged);
        assert_eq!(fx.exe(), new_binary());
        assert!(!fx.paths.swapped().exists());

        // The same ends with a restart seen: restored.
        let fx = Fixture::new();
        let job = in_probation(&fx);
        fx.systemd.set(|u| u.nrestarts += 1);
        end(&fx);
        fx.helper().recover_once().unwrap();
        assert_eq!(code_of(&fx), Some(Code::ServiceFailed));
        finish_restore(&fx, &job);
    }
    // Running for the whole 90 minutes by both clocks.
    let fx = Fixture::new();
    in_probation(&fx);
    fx.clock.advance(Duration::from_mins(90));
    fx.helper().recover().unwrap();
    assert_eq!(state_of(&fx), JobState::CommittedUnjudged);
}

/// A job in probation, then `damage` done to `wrendns.prev`: the status reports
/// `restore_mismatch` and changes no file; `--close-probation` ends the job without `.prev`.
fn prev_unusable(damage: impl FnOnce(&std::path::Path)) {
    let fx = Fixture::new();
    in_probation(&fx);
    damage(&fx.paths.prev());
    let listing = |fx: &Fixture| {
        let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(fx.paths.private())
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (
                    e.file_name().to_string_lossy().into_owned(),
                    std::fs::read(e.path()).unwrap_or_default(),
                )
            })
            .collect();
        v.push((
            "status".into(),
            std::fs::read(fx.paths.status_file()).unwrap(),
        ));
        v.sort();
        v
    };
    let before = listing(&fx);
    let report = fx.helper().status().unwrap();
    let note = report.note.expect("a restore_mismatch note");
    assert_eq!(note.code, Code::RestoreMismatch);
    assert_eq!(note.health, "update_restore_mismatch");
    assert_eq!(note.severity, "severe");
    assert_eq!(note.step, CLOSE_STEP);
    assert!(note.sentence.contains(CLOSE_STEP), "{}", note.sentence);
    assert_eq!(listing(&fx), before, "status changed a file");
    let restarts = fx.systemd.restarts.get();
    fx.helper().cli_close_probation().unwrap();
    let j = fx.state().journal().unwrap().job.unwrap();
    assert_eq!(
        (j.state, j.code),
        (JobState::Committed, Some(Code::ClosedByOperator))
    );
    assert!(!fx.paths.swapped().exists());
    assert_eq!(fx.systemd.restarts.get(), restarts);
    assert_eq!(fx.exe(), new_binary());
    assert!(fx.helper().status().unwrap().note.is_none());
}

// REQ: OPS-903 — a job open with `wrendns.prev` missing, unreadable, not executable, or with
// a hash other than the journal's "from".
#[test]
fn ops_903_status_reports_an_unusable_previous_binary() {
    prev_unusable(|p| std::fs::remove_file(p).unwrap());
    prev_unusable(|p| {
        std::fs::remove_file(p).unwrap();
        std::fs::create_dir(p).unwrap();
    });
    prev_unusable(|p| std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap());
    prev_unusable(|p| write(p, b"#!/bin/sh\necho other\n", 0o755));
    // A usable one gives no note.
    let fx = Fixture::new();
    in_probation(&fx);
    assert!(fx.helper().status().unwrap().note.is_none());
}
