// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-903, OPS-004 (T43.1) — the cases of the second review round and the owner's rulings
//! of 2026-11-30: a helper killed in its swap before the job marker locks nothing out, a stale
//! marker refuses nothing, recovery undoes an interrupted swap once updates are off (and
//! finishes one whose new binary is in place), a job's end is not answered as a failure when
//! only its cleanup failed, `--close-probation` never calls a restore `committed`, no temporary
//! name is left beside the binary, `self-update` needs one binary's size free, and an
//! unreadable baseline does not hide a restart.

use super::fakes::{Fixture, Release, write};
use crate::updatehelper::install::{PREV_TMP, RESTORE_TMP};
use crate::updatehelper::state::{JobState, Origin, Phase};
use crate::updatehelper::{Code, SwapStep, sha256_hex};

fn new_binary() -> Vec<u8> {
    Release::new("1.5.0").binary
}

fn journal_job(fx: &Fixture) -> crate::updatehelper::state::Job {
    fx.state().journal().unwrap().job.unwrap()
}

/// The helper killed after `step` of its swap, as a crash leaves it.
fn crash_at(fx: &Fixture, step: SwapStep) {
    let h = fx.helper();
    h.crash_after.set(Some(step));
    assert_eq!(h.install("1.5.0").unwrap_err().code, Code::Interrupted);
}

/// Whether the recovery units would run: their `ConditionPathExists=` lines (design 4.1).
fn units_run(fx: &Fixture) -> bool {
    fx.paths.swapped().exists() && fx.paths.prev().exists()
}

fn in_probation(fx: &Fixture) -> String {
    let job = fx.helper().install("1.5.0").unwrap().job;
    let pid = fx.systemd.unit.borrow().main_pid;
    fx.helper().ready(&job, pid).unwrap();
    assert_eq!(fx.helper().start_check(&job).unwrap(), JobState::Probation);
    job
}

const UNMARKED: [SwapStep; 2] = [SwapStep::PrevLinked, SwapStep::PrevRenamed];

// REQ: OPS-903 — a helper killed after linking or renaming `wrendns.prev` and before the job
// marker: the recovery units never run for it, so the next `install` settles it under the lock
// (the swap undone, the job closed) and goes on, with no recovery run in between.
#[test]
fn ops_903_a_helper_killed_before_its_marker_does_not_leave_installs_busy() {
    for step in UNMARKED {
        let fx = Fixture::new();
        crash_at(&fx, step);
        assert!(!units_run(&fx), "{step:?}: the units would run");
        fx.later();
        let job = fx
            .helper()
            .install("1.5.0")
            .unwrap_or_else(|r| panic!("{step:?}: {r}"))
            .job;
        assert_eq!(fx.exe(), new_binary(), "{step:?}");
        assert_eq!(journal_job(&fx).id, job);
        assert!(!fx.paths.bin.join(PREV_TMP).exists(), "{step:?}");
    }
}

// REQ: OPS-903, OPS-004 — the same dead helper job does not refuse root's `self-update`
// (`JOB_OPEN`), and `--close-probation` settles it instead of pointing at a recovery unit that
// never runs.
#[test]
fn ops_004_a_helper_killed_before_its_marker_does_not_lock_root_out() {
    for step in UNMARKED {
        let fx = Fixture::new();
        crash_at(&fx, step);
        let newer = Release::new("1.6.0").binary;
        fx.helper()
            .cli_install(&newer, &sha256_hex(&newer))
            .unwrap_or_else(|r| panic!("{step:?}: {r}"));
        assert_eq!(fx.exe(), newer, "{step:?}");
        assert!(!fx.paths.swapped().exists());
        let j = journal_job(&fx);
        assert_eq!((j.origin, j.state), (Origin::Cli, JobState::Committed));

        let fx = Fixture::new();
        crash_at(&fx, step);
        assert_eq!(
            fx.helper().cli_close_probation().unwrap_err().code,
            Code::NoJob,
            "{step:?}"
        );
        let j = journal_job(&fx);
        assert_eq!(
            (j.state, j.code),
            (JobState::Failed, Some(Code::Interrupted))
        );
        assert_eq!(fx.exe(), fx.old, "{step:?}: the binary changed");
        assert!(!fx.paths.staged().exists());
        assert!(!fx.paths.bin.join(PREV_TMP).exists());
        assert_eq!(fx.systemd.restarts.get(), 0);
    }
}

// REQ: OPS-903, OPS-004 — a job marker with no open job (a close that wrote the journal and
// died before removing it) refuses neither `self-update` nor the helper's `install`.
#[test]
fn ops_004_a_stale_marker_refuses_nothing() {
    let fx = Fixture::new();
    let new = new_binary();
    fx.helper().cli_install(&new, &sha256_hex(&new)).unwrap();
    write(&fx.paths.swapped(), b"", 0o600);
    let newer = Release::new("1.6.0").binary;
    fx.helper()
        .cli_install(&newer, &sha256_hex(&newer))
        .unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(fx.exe(), newer);
    assert!(!fx.paths.swapped().exists());

    let fx = Fixture::new();
    write(&fx.paths.swapped(), b"", 0o600);
    fx.helper()
        .install("1.5.0")
        .unwrap_or_else(|r| panic!("{r}"));
}

// REQ: OPS-903 (ADR-1125 point 11, owner ruling 2026-11-30) — updates turned off (the root
// marker, or `from_ui = false` in the files) while a swap was interrupted before its new binary
// was in place: recovery undoes it and closes the job, the binary unchanged, no restart.
#[test]
fn ops_903_recovery_undoes_a_swap_once_updates_are_off() {
    for by_file in [false, true] {
        let fx = Fixture::new();
        crash_at(&fx, SwapStep::Marked);
        assert!(units_run(&fx));
        if by_file {
            write(
                &fx.paths.default_config,
                b"[updates]\nfrom_ui = false\n",
                0o640,
            );
        } else {
            write(&fx.paths.marker(), b"", 0o644);
        }
        let (state, pending) = fx.helper().recover_once().unwrap();
        assert_eq!(state, Some(JobState::Failed), "by_file {by_file}");
        assert!(pending.is_none());
        assert_eq!(fx.exe(), fx.old);
        assert!(!fx.paths.staged().exists());
        assert!(!fx.paths.swapped().exists());
        assert_eq!(fx.systemd.restarts.get(), 0);
        assert_eq!(journal_job(&fx).code, Some(Code::Disabled));
    }
}

// REQ: OPS-903 (ADR-1125 point 11) — once the new binary is in place, turning updates off does
// not undo it: recovery restarts the unit and runs the start check.
#[test]
fn ops_903_recovery_finishes_a_swap_in_place_although_updates_are_off() {
    let fx = Fixture::new();
    crash_at(&fx, SwapStep::Renamed);
    assert!(units_run(&fx));
    write(&fx.paths.marker(), b"", 0o644);
    let (state, pending) = fx.helper().recover_once().unwrap();
    assert_eq!(state, Some(JobState::WaitingReady));
    assert_eq!(fx.exe(), new_binary());
    assert_eq!(fx.systemd.restarts.get(), 1);
    let job = pending.unwrap();
    let pid = fx.systemd.unit.borrow().main_pid;
    fx.helper().ready(&job, pid).unwrap();
    assert_eq!(fx.helper().start_check(&job).unwrap(), JobState::Probation);
}

// REQ: OPS-903 — once the journal says the job ended it has ended: a marker that cannot be
// removed is not answered as `state_unwritable`, and the next lock holder removes it.
#[test]
fn ops_903_a_job_whose_cleanup_fails_has_still_ended() {
    let fx = Fixture::new();
    let job = in_probation(&fx);
    std::fs::remove_file(fx.paths.swapped()).unwrap();
    std::fs::create_dir_all(fx.paths.swapped().join("x")).unwrap();
    fx.helper().commit(&job).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(journal_job(&fx).state, JobState::Committed);
    std::fs::remove_dir_all(fx.paths.swapped()).unwrap();
}

// REQ: OPS-903, OPS-004 — `--close-probation` during a restore's start check ends the job
// `restored`: the previous binary is the one on disk, so the release is never reported kept.
#[test]
fn ops_004_close_probation_during_a_restore_ends_restored() {
    let fx = Fixture::new();
    let job = in_probation(&fx);
    assert_eq!(fx.helper().restore(&job).unwrap(), JobState::WaitingReady);
    assert_eq!(journal_job(&fx).phase, Phase::Restore);
    fx.helper().cli_close_probation().unwrap();
    let j = journal_job(&fx);
    assert_eq!(
        (j.state, j.code),
        (JobState::Restored, Some(Code::ClosedByOperator))
    );
    assert_eq!(fx.exe(), fx.old);
}

// REQ: OPS-903, OPS-004 — after a restore `wrendns` and `wrendns.prev` are one file; the next
// swap, and a second `--rollback`, leave no temporary name beside the binary.
#[test]
fn ops_903_no_temporary_name_is_left_after_a_restore() {
    let fx = Fixture::new();
    let job = in_probation(&fx);
    fx.helper().restore(&job).unwrap();
    let pid = fx.systemd.unit.borrow().main_pid;
    fx.helper().ready(&job, pid).unwrap();
    assert_eq!(fx.helper().start_check(&job).unwrap(), JobState::Restored);
    fx.later();
    fx.helper().install("1.5.0").unwrap();
    assert!(!fx.paths.bin.join(PREV_TMP).exists());

    let fx = Fixture::new();
    let new = new_binary();
    fx.helper().cli_install(&new, &sha256_hex(&new)).unwrap();
    fx.helper().cli_rollback(false).unwrap();
    fx.helper().cli_rollback(false).unwrap();
    assert_eq!(fx.exe(), fx.old);
    assert!(!fx.paths.bin.join(RESTORE_TMP).exists());
}

// REQ: OPS-004 (ADR-1125 point 7, owner ruling 2026-11-30) — the plain `self-update` needs about
// one binary's size free, as before; the 64 MiB margin is for helper jobs only.
#[test]
fn ops_004_self_update_needs_one_binary_of_space() {
    let mut fx = Fixture::new();
    fx.limits.space_margin = u64::MAX / 4;
    let new = new_binary();
    fx.helper()
        .cli_install(&new, &sha256_hex(&new))
        .unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(fx.exe(), new);
}

// REQ: OPS-903 (ADR-1125 point 10) — a baseline the restart could not read is not taken from a
// view whose main process started after the restart was recorded: that is a restart since, and
// the start check fails.
#[test]
fn ops_903_an_unreadable_baseline_does_not_hide_a_restart() {
    let fx = Fixture::new();
    fx.systemd.fail_shows.set(1);
    let job = fx.helper().install("1.5.0").unwrap().job;
    assert_eq!(journal_job(&fx).restart.unwrap().nrestarts, u64::MAX);
    let later_ms = fx.clock.0.borrow().boottime_ms + 20_000;
    fx.systemd.set(|u| {
        u.nrestarts += 1;
        u.start_mono = later_ms * 1000;
        u.main_pid = 999;
    });
    fx.helper().ready(&job, 999).unwrap();
    let state = fx.helper().start_check(&job).unwrap();
    assert_ne!(state, JobState::Probation);
    let j = journal_job(&fx);
    assert_eq!((j.phase, j.code), (Phase::Restore, Some(Code::StartFailed)));
    assert_eq!(fx.exe(), fx.old);
}
