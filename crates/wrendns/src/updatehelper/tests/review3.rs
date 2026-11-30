// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-903, OPS-004 (T43.1) — the cases of the closure reviews of the second round: a
//! request from the node never completes a swap, root's `--close-probation` ends a helper job
//! stuck in its swap, recovery names `disabled` only when a switch truly stopped a swap it could
//! have finished, a restart that did not happen fails the start check, a baseline taken at boot
//! waits for the unit to be active, and the settling of an unmarked swap whose binary is already
//! the "to" or neither.

use super::fakes::{Fixture, Release, write};
use crate::updatehelper::install::PREV_TMP;
use crate::updatehelper::state::{Job, JobState, Origin, Phase};
use crate::updatehelper::{Code, RECOVER_TIMER, SwapStep, sha256_hex};

fn new_binary() -> Vec<u8> {
    Release::new("1.5.0").binary
}

/// The binary root's `self-update` installs in these tests (not the helper's 1.5.0).
fn cli_binary() -> Vec<u8> {
    Release::new("1.6.0").binary
}

fn journal_job(fx: &Fixture) -> Job {
    fx.state().journal().unwrap().job.unwrap()
}

/// The helper killed after `step` of its swap, as a crash leaves it.
fn crash_at(fx: &Fixture, step: SwapStep) {
    let h = fx.helper();
    h.crash_after.set(Some(step));
    assert_eq!(h.install("1.5.0").unwrap_err().code, Code::Interrupted);
}

/// Root's `self-update` killed after `step` of its swap: an open `cli` entry.
fn cli_crash_at(fx: &Fixture, step: SwapStep) {
    let new = cli_binary();
    let h = fx.helper();
    h.crash_after.set(Some(step));
    assert_eq!(
        h.cli_install(&new, &sha256_hex(&new)).unwrap_err().code,
        Code::Interrupted
    );
    let j = journal_job(fx);
    assert_eq!((j.origin, j.state), (Origin::Cli, JobState::Installing));
}

#[derive(Debug, Clone, Copy)]
enum Off {
    No,
    Marker,
    File,
}

fn turn_off(fx: &Fixture, off: Off) {
    match off {
        Off::No => {}
        Off::Marker => write(&fx.paths.marker(), b"", 0o644),
        Off::File => write(
            &fx.paths.default_config,
            b"[updates]\nfrom_ui = false\n",
            0o640,
        ),
    }
}

const UNMARKED: [SwapStep; 2] = [SwapStep::PrevLinked, SwapStep::PrevRenamed];

// REQ: OPS-903, OPS-004 (ADR-1125 point 11, the maintainer's decision of 2026-11-30) — a request
// from the node never completes root's swap: an `install` that meets a `self-update` killed at
// `PrevLinked` or `PrevRenamed` undoes it (the binary is still the "from") and closes the entry,
// and a refused request, updates off by the marker or by the file, leaves the binary as it was.
#[test]
fn ops_903_a_node_request_never_completes_a_self_update() {
    for step in UNMARKED {
        for off in [Off::No, Off::Marker, Off::File] {
            let fx = Fixture::new();
            cli_crash_at(&fx, step);
            assert_eq!(fx.exe(), fx.old);
            turn_off(&fx, off);
            if matches!(off, Off::No) {
                fx.helper()
                    .install("1.5.0")
                    .unwrap_or_else(|r| panic!("{step:?}: {r}"));
                assert_eq!(fx.exe(), new_binary(), "{step:?}");
                assert_eq!(
                    std::fs::read(fx.paths.prev()).unwrap(),
                    fx.old,
                    "{step:?}: the self-update's binary was put in place"
                );
                continue;
            }
            fx.refused("1.5.0", Code::Disabled);
            let j = journal_job(&fx);
            assert_eq!(
                (j.origin, j.state, j.code),
                (Origin::Cli, JobState::Failed, Some(Code::Interrupted)),
                "{step:?} {off:?}"
            );
            assert!(!fx.paths.bin.join(PREV_TMP).exists(), "{step:?} {off:?}");
            assert!(!fx.paths.swapped().exists());
        }
    }
}

// REQ: OPS-903, OPS-004 — the same entry when the binary is already the "to" (a crash after
// the last rename): the node's request only closes it, and root's own commands still finish a
// swap the node left alone.
#[test]
fn ops_903_a_node_request_only_closes_a_finished_self_update() {
    let fx = Fixture::new();
    cli_crash_at(&fx, SwapStep::Renamed);
    assert_eq!(fx.exe(), cli_binary());
    turn_off(&fx, Off::Marker);
    let restarts = fx.systemd.restarts.get();
    assert_eq!(
        fx.helper().install("1.5.0").unwrap_err().code,
        Code::Disabled
    );
    assert_eq!(fx.exe(), cli_binary());
    assert_eq!(fx.systemd.restarts.get(), restarts);
    let j = journal_job(&fx);
    assert_eq!((j.origin, j.state), (Origin::Cli, JobState::Committed));

    for step in UNMARKED {
        let fx = Fixture::new();
        cli_crash_at(&fx, step);
        assert_eq!(
            fx.helper().cli_close_probation().unwrap_err().code,
            Code::NoJob
        );
        assert_eq!(
            fx.exe(),
            cli_binary(),
            "{step:?}: root's command did not finish"
        );
    }
}

// REQ: OPS-004, OPS-903 — root's explicit `--close-probation` ends a helper job stuck in its
// swap whose binary is neither the journal's "from" nor its "to" (marked or not), or whose swap
// recovery keeps trying (the binary still the "from"): `failed` with `closed_by_operator`, the
// staged files removed, the binary left as it is, no restart.
#[test]
fn ops_004_close_probation_ends_a_helper_job_stuck_in_its_swap() {
    let other = b"#!/bin/sh\necho replaced by hand\n".to_vec();
    for (step, replace) in [
        (SwapStep::Marked, true),
        (SwapStep::PrevRenamed, true),
        (SwapStep::Marked, false),
    ] {
        let fx = Fixture::new();
        crash_at(&fx, step);
        if replace {
            write(&fx.paths.exe(), &other, 0o755);
        }
        fx.helper()
            .cli_close_probation()
            .unwrap_or_else(|r| panic!("{step:?} {replace}: {r}"));
        let j = journal_job(&fx);
        assert_eq!(
            (j.state, j.code),
            (JobState::Failed, Some(Code::ClosedByOperator)),
            "{step:?} {replace}"
        );
        let want = if replace {
            other.clone()
        } else {
            fx.old.clone()
        };
        assert_eq!(fx.exe(), want, "{step:?} {replace}: the binary changed");
        assert!(!fx.paths.staged().exists(), "{step:?} {replace}");
        assert!(!fx.paths.bin.join(PREV_TMP).exists());
        assert!(!fx.paths.swapped().exists());
        assert_eq!(fx.systemd.restarts.get(), 0);
    }

    // The new binary in place: the recovery unit restarts and start-checks it; the refusal says so.
    let fx = Fixture::new();
    crash_at(&fx, SwapStep::Renamed);
    let r = fx.helper().cli_close_probation().unwrap_err();
    assert_eq!(r.code, Code::Busy);
    assert!(r.sentence.contains("start check"), "{r}");
    assert_eq!(journal_job(&fx).state, JobState::Installing);
    assert_eq!(fx.exe(), new_binary());
}

// REQ: OPS-903 (ADR-1125 point 11) — `disabled` names a switch that stopped a swap recovery
// could have finished. An undo that would have happened anyway (a torn staged file), or one
// caused by inputs that cannot be read, closes `interrupted` with a sentence that says so.
#[test]
fn ops_903_recovery_names_disabled_only_for_a_switch_that_stopped_a_swap() {
    let fx = Fixture::new();
    crash_at(&fx, SwapStep::Marked);
    std::fs::write(fx.paths.staged(), b"torn").unwrap();
    turn_off(&fx, Off::Marker);
    assert_eq!(
        fx.helper().recover_once().unwrap().0,
        Some(JobState::Failed)
    );
    assert_eq!(fx.exe(), fx.old);
    assert_eq!(journal_job(&fx).code, Some(Code::Interrupted));

    let fx = Fixture::new();
    crash_at(&fx, SwapStep::Marked);
    // A group-writable configuration file cannot be trusted, so the switches cannot be read.
    write(
        &fx.paths.default_config,
        b"[updates]\ncheck = true\n",
        0o664,
    );
    assert_eq!(
        fx.helper().recover_once().unwrap().0,
        Some(JobState::Failed)
    );
    assert_eq!(fx.exe(), fx.old);
    assert!(!fx.paths.staged().exists());
    assert_eq!(fx.systemd.restarts.get(), 0);
    let j = journal_job(&fx);
    assert_eq!(j.code, Some(Code::Interrupted));
    assert!(j.sentence.contains("could not be read"), "{}", j.sentence);
}

// REQ: OPS-903 (ADR-1125 point 10) — a `systemctl restart` that returned an error, or after
// which the unit shows the main process it had before (same `MainPID` and start time), did not
// put the new binary into service: the start check fails (`start_failed`) and the restore runs
// under the hash rule, even when the old process answers `ready`. Also with the view after the
// restart unreadable.
#[test]
fn ops_903_a_restart_that_did_not_happen_fails_the_start_check() {
    for (fail, quiet, unreadable) in [
        (true, false, false),
        (false, true, false),
        (false, true, true),
    ] {
        let fx = Fixture::new();
        fx.systemd.fail_restart.set(fail);
        fx.systemd.quiet_restart.set(quiet);
        if unreadable {
            fx.systemd.fail_shows.set(1);
        }
        let job = fx.helper().install("1.5.0").unwrap().job;
        let pid = fx.systemd.unit.borrow().main_pid;
        fx.helper().ready(&job, pid).unwrap();
        let state = fx.helper().start_check(&job).unwrap();
        let case = format!("fail {fail} quiet {quiet} unreadable {unreadable}");
        assert_ne!(state, JobState::Probation, "{case}");
        let j = journal_job(&fx);
        assert_eq!(
            (j.phase, j.code),
            (Phase::Restore, Some(Code::StartFailed)),
            "{case}"
        );
        assert_eq!(fx.exe(), fx.old, "{case}");
    }
}

// REQ: OPS-903 (ADR-1125 point 10) — the recovery unit at a new boot takes the start check's
// baseline only once the unit is active: the node's normal first start after the recovery
// unit's run (the unit not yet started, or its view unreadable then) is not a restart.
#[test]
fn ops_903_a_baseline_taken_at_boot_waits_for_the_unit() {
    for unreadable in [false, true] {
        let fx = Fixture::new();
        let job = fx.helper().install("1.5.0").unwrap().job;
        fx.clock.reboot("boot-2");
        fx.systemd.set(|u| {
            u.active = "inactive".into();
            u.nrestarts = 0;
            u.start_mono = 0;
            u.main_pid = 0;
        });
        if unreadable {
            fx.systemd.fail_shows.set(1);
        }
        let (state, pending) = fx.helper().recover_once().unwrap();
        assert_eq!(state, Some(JobState::WaitingReady));
        assert_eq!(pending.as_deref(), Some(job.as_str()));
        let later_ms = fx.clock.0.borrow().boottime_ms + 20_000;
        fx.systemd.set(|u| {
            u.active = "active".into();
            u.start_mono = later_ms * 1000;
            u.main_pid = 300;
        });
        fx.helper().ready(&job, 300).unwrap();
        assert_eq!(
            fx.helper().start_check(&job).unwrap(),
            JobState::Probation,
            "unreadable {unreadable}"
        );
        assert_eq!(fx.exe(), new_binary());
    }
}

// REQ: OPS-903 (ADR-1125 point 11) — a helper killed after its last rename whose marker root then
// removed: the next `install` is `busy`, sets the marker again and starts the recovery timer, so
// the units run the restart and the start check.
#[test]
fn ops_903_an_unmarked_swap_already_in_place_goes_to_the_units() {
    let fx = Fixture::new();
    crash_at(&fx, SwapStep::Renamed);
    std::fs::remove_file(fx.paths.swapped()).unwrap();
    let timers = |fx: &Fixture| {
        fx.systemd
            .starts
            .borrow()
            .iter()
            .filter(|u| *u == RECOVER_TIMER)
            .count()
    };
    let before = timers(&fx);
    fx.later();
    assert_eq!(fx.helper().install("1.5.0").unwrap_err().code, Code::Busy);
    assert!(fx.paths.swapped().exists());
    assert_eq!(timers(&fx), before + 1);
    assert_eq!(fx.exe(), new_binary());
    assert_eq!(fx.systemd.restarts.get(), 0);
}

// REQ: OPS-903 (ADR-1125 point 11) — an unmarked swap whose binary is neither the journal's
// "from" nor its "to" (root replaced it): the next `install` is `busy` and changes nothing.
#[test]
fn ops_903_an_unmarked_swap_with_neither_binary_changes_nothing() {
    let fx = Fixture::new();
    crash_at(&fx, SwapStep::PrevRenamed);
    let other = b"#!/bin/sh\necho replaced by hand\n".to_vec();
    write(&fx.paths.exe(), &other, 0o755);
    fx.later();
    assert_eq!(fx.helper().install("1.5.0").unwrap_err().code, Code::Busy);
    assert_eq!(fx.exe(), other);
    assert!(fx.paths.staged().exists());
    assert!(!fx.paths.swapped().exists());
    assert_eq!(journal_job(&fx).state, JobState::Installing);
    assert_eq!(fx.systemd.restarts.get(), 0);
}
