// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-903 (T43.1 AC 8) — a crash after each step of the swap leaves a whole binary, and
//! recovery finishes or undoes it as the journal and the hashes say; a new boot that finds an
//! unfinished start check runs it again, and the second such boot restores at once.

use super::fakes::{Fixture, Release};
use crate::updatehelper::state::{JobState, Journal, Phase};
use crate::updatehelper::{Code, STATE_VERSION, SwapStep};

/// The steps after which the job marker exists, so the recovery units run (design 4.1). A
/// crash after `PrevLinked` or `PrevRenamed` leaves no marker: the next lock holder settles it
/// (`review2.rs`), never the units.
const STEPS: [SwapStep; 2] = [SwapStep::Marked, SwapStep::Renamed];

/// The recovery units' `ConditionPathExists=` lines: the job marker and `wrendns.prev`. A
/// direct `recover_once` call stands for a unit run only when they hold.
fn assert_units_run(fx: &Fixture) {
    assert!(
        fx.paths.swapped().exists(),
        "no job marker: the units would not run"
    );
    assert!(
        fx.paths.prev().exists(),
        "no wrendns.prev: the units would not run"
    );
}

fn new_binary() -> Vec<u8> {
    Release::new("1.5.0").binary
}

fn crash_at(fx: &Fixture, step: SwapStep) {
    let h = fx.helper();
    h.crash_after.set(Some(step));
    assert_eq!(h.install("1.5.0").unwrap_err().code, Code::Interrupted);
    let exe = fx.exe();
    assert!(
        exe == fx.old || exe == new_binary(),
        "a torn binary after {step:?}"
    );
    assert_eq!(
        fx.systemd.restarts.get(),
        0,
        "restarted before the swap ended"
    );
    let j = fx.state().journal().unwrap().job.unwrap();
    assert_eq!(j.state, JobState::Installing);
}

// REQ: OPS-903 — recovery finishes a swap the journal says was in progress, then restarts the
// unit and runs the start check.
#[test]
fn ops_903_recovery_finishes_an_interrupted_swap() {
    for step in STEPS {
        let fx = Fixture::new();
        crash_at(&fx, step);
        assert_units_run(&fx);
        let (state, pending) = fx.helper().recover_once().unwrap();
        assert_eq!(state, Some(JobState::WaitingReady), "{step:?}");
        assert_eq!(fx.exe(), new_binary(), "{step:?}");
        assert_eq!(std::fs::read(fx.paths.prev()).unwrap(), fx.old, "{step:?}");
        assert!(fx.paths.swapped().exists());
        assert!(!fx.paths.staged().exists());
        assert_eq!(fx.systemd.restarts.get(), 1);
        let job = pending.unwrap();
        let pid = fx.systemd.unit.borrow().main_pid;
        fx.helper().ready(&job, pid).unwrap();
        assert_eq!(fx.helper().start_check(&job).unwrap(), JobState::Probation);
    }
}

// REQ: OPS-903 — recovery undoes a swap whose staged file is not the journal's "to".
#[test]
fn ops_903_recovery_undoes_a_swap_it_cannot_finish() {
    let fx = Fixture::new();
    crash_at(&fx, SwapStep::Marked);
    assert_units_run(&fx);
    std::fs::write(fx.paths.staged(), b"torn").unwrap();
    let (state, pending) = fx.helper().recover_once().unwrap();
    assert_eq!(state, Some(JobState::Failed));
    assert!(pending.is_none());
    assert_eq!(fx.exe(), fx.old);
    assert!(!fx.paths.swapped().exists());
    assert!(!fx.paths.staged().exists());
    assert_eq!(fx.systemd.restarts.get(), 0);
    let j = fx.state().journal().unwrap().job.unwrap();
    assert_eq!(j.code, Some(Code::Interrupted));
}

// REQ: OPS-903 — a restore interrupted before or after its rename is finished.
#[test]
fn ops_903_recovery_finishes_an_interrupted_restore() {
    for renamed in [false, true] {
        let fx = Fixture::new();
        let job = fx.helper().install("1.5.0").unwrap().job;
        let pid = fx.systemd.unit.borrow().main_pid;
        fx.helper().ready(&job, pid).unwrap();
        fx.helper().start_check(&job).unwrap();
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
        if renamed {
            std::fs::copy(fx.paths.prev(), fx.paths.exe()).unwrap();
        }
        assert_units_run(&fx);
        let (state, _) = fx.helper().recover_once().unwrap();
        assert_eq!(state, Some(JobState::WaitingReady));
        assert_eq!(fx.exe(), fx.old);
        let pid = fx.systemd.unit.borrow().main_pid;
        fx.helper().ready(&job, pid).unwrap();
        assert_eq!(fx.helper().start_check(&job).unwrap(), JobState::Restored);
    }
}

// REQ: OPS-903 — the installing instance died before the start check ended (same boot): the
// recovery runs it.
#[test]
fn ops_903_recovery_completes_a_start_check() {
    let fx = Fixture::new();
    let job = fx.helper().install("1.5.0").unwrap().job;
    let pid = fx.systemd.unit.borrow().main_pid;
    fx.helper().ready(&job, pid).unwrap();
    assert_units_run(&fx);
    assert_eq!(fx.helper().recover().unwrap(), Some(JobState::Probation));
}

// REQ: OPS-903 — a new boot that finds an unfinished start check runs it again; the second
// such boot restores at once.
#[test]
fn ops_903_second_boot_with_an_unfinished_start_check_restores() {
    let fx = Fixture::new();
    let job = fx.helper().install("1.5.0").unwrap().job;
    fx.clock.reboot("boot-2");
    fx.systemd.set(|u| {
        u.start_mono = 900;
        u.main_pid = 300;
    });
    assert_units_run(&fx);
    let (state, pending) = fx.helper().recover_once().unwrap();
    assert_eq!(state, Some(JobState::WaitingReady));
    assert_eq!(pending.as_deref(), Some(job.as_str()));
    assert_eq!(fx.exe(), new_binary());
    assert_eq!(
        fx.systemd.restarts.get(),
        1,
        "no restart of its own at boot"
    );
    let j = fx.state().journal().unwrap().job.unwrap();
    assert_eq!(
        j.start_check_boots,
        vec!["boot-1".to_owned(), "boot-2".to_owned()]
    );
    assert_eq!(j.restart.unwrap().main_pid, 300);
    // It is run again at this boot: the new main process may still pass it.
    fx.clock.reboot("boot-3");
    let (state, _) = fx.helper().recover_once().unwrap();
    assert_eq!(state, Some(JobState::WaitingReady));
    assert_eq!(fx.exe(), fx.old, "the second boot did not restore");
    let j = fx.state().journal().unwrap().job.unwrap();
    assert_eq!((j.phase, j.code), (Phase::Restore, Some(Code::StartFailed)));
}

// REQ: OPS-903 — with no open job a recovery run is a no-op that removes a stale marker.
#[test]
fn ops_903_recovery_without_a_job_removes_a_stale_marker() {
    let fx = Fixture::new();
    std::fs::write(fx.paths.swapped(), b"").unwrap();
    assert_eq!(fx.helper().recover().unwrap(), None);
    assert!(!fx.paths.swapped().exists());
    assert_eq!(fx.systemd.restarts.get(), 0);
}
