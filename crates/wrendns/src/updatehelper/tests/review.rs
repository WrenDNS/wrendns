// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-903, OPS-004 (T43.1) — the cases the code and security reviews of T43.1 found: no
//! error path leaves a job open, no failure to close a job is lost, a transient `systemctl`
//! error restores nothing, remote text is bounded before it reaches the journal, a killed
//! `self-update` never locks the next one out, and the waits on children are bounded.

use std::os::unix::fs::PermissionsExt as _;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use super::fakes::{Fixture, Release, write};
use crate::updatehelper::cli::JOB_OPEN;
use crate::updatehelper::install::PREV_TMP;
use crate::updatehelper::state::{JobState, Journal, Origin};
use crate::updatehelper::{
    Code, DirectRun, Fetch, FetchError, Refusal, SENTENCE_MAX, STATE_VERSION, SwapStep, Systemctl,
    Systemd as _, TestRun as _, sha256_hex,
};

fn in_probation(fx: &Fixture) -> String {
    let job = fx.helper().install("1.5.0").unwrap().job;
    let pid = fx.systemd.unit.borrow().main_pid;
    fx.helper().ready(&job, pid).unwrap();
    assert_eq!(fx.helper().start_check(&job).unwrap(), JobState::Probation);
    job
}

fn journal_job(fx: &Fixture) -> crate::updatehelper::state::Job {
    fx.state().journal().unwrap().job.unwrap()
}

/// A directory at the temporary name a state file is written through: the write fails, as on
/// a full or read-only file system (root passes every permission check, so a mode would not).
fn block_write(fx: &Fixture, name: &str) -> std::path::PathBuf {
    let d = fx.paths.private().join(format!(".{name}.tmp"));
    std::fs::create_dir_all(d.join("x")).unwrap();
    d
}

// REQ: OPS-903 — a journal that cannot be written when a job ends is an error, and the
// probation record and the job marker stay: `commit` does not answer Ok over a job the journal
// still shows open.
#[test]
fn ops_903_a_close_that_cannot_write_the_journal_fails() {
    let fx = Fixture::new();
    let job = in_probation(&fx);
    let blocked = block_write(&fx, "journal.json");
    let r = fx.helper().commit(&job).unwrap_err();
    assert_eq!(r.code, Code::StateUnwritable, "{r}");
    assert_eq!(journal_job(&fx).state, JobState::Probation);
    assert!(fx.state().probation().unwrap().is_some());
    assert!(fx.paths.swapped().exists());
    std::fs::remove_dir_all(blocked).unwrap();
    fx.helper().commit(&job).unwrap();
    assert_eq!(journal_job(&fx).state, JobState::Committed);
    assert!(!fx.paths.swapped().exists());
}

// REQ: OPS-903 — a journal in probation with no probation record of its job is judged failed
// and restored under the hash rule, not left in probation for ever.
#[test]
fn ops_903_probation_without_its_record_restores() {
    let fx = Fixture::new();
    in_probation(&fx);
    std::fs::remove_file(fx.paths.private().join("probation.json")).unwrap();
    let (state, _) = fx.helper().recover_once().unwrap();
    assert_eq!(state, Some(JobState::WaitingReady));
    assert_eq!(fx.exe(), fx.old);
    assert_eq!(journal_job(&fx).code, Some(Code::ServiceFailed));
}

// REQ: OPS-903 — an error in the swap after the job's intent: the binary unchanged, nothing
// staged left, the job closed, so the next install is not `busy`.
#[test]
fn ops_903_a_failed_swap_closes_its_job() {
    let fx = Fixture::new();
    let blocker = fx.paths.bin.join(PREV_TMP);
    std::fs::create_dir_all(blocker.join("x")).unwrap();
    let restarts = fx.systemd.restarts.get();
    let r = fx.helper().install("1.5.0").unwrap_err();
    assert_eq!(r.code, Code::StateUnwritable, "{r}");
    assert_eq!(fx.exe(), fx.old);
    assert_eq!(fx.systemd.restarts.get(), restarts);
    assert!(!fx.paths.staged().exists());
    assert!(!fx.paths.swapped().exists());
    let j = journal_job(&fx);
    assert_eq!(
        (j.state, j.code),
        (JobState::Failed, Some(Code::StateUnwritable))
    );
    std::fs::remove_dir_all(blocker).unwrap();
    fx.later();
    fx.helper().install("1.5.0").unwrap();
}

// REQ: OPS-903 — a job left in `downloading` by a helper that died (no live holder, as every
// step before the swap holds the lock) is closed by the next install under the lock.
#[test]
fn ops_903_a_dead_download_does_not_leave_installs_busy() {
    let fx = Fixture::new();
    let mut job = {
        fx.helper().install("1.5.0").unwrap();
        journal_job(&fx)
    };
    // Back to the state of a helper killed mid-download.
    std::fs::copy(fx.paths.prev(), fx.paths.exe()).unwrap();
    std::fs::remove_file(fx.paths.swapped()).unwrap();
    job.state = JobState::Downloading;
    (job.to_sha256, job.restart, job.ended) = (None, None, None);
    fx.state()
        .write_journal(&Journal {
            version: STATE_VERSION,
            job: Some(job),
        })
        .unwrap();
    write(&fx.paths.staged(), b"half", 0o600);
    fx.later();
    fx.helper().install("1.5.0").unwrap();
    assert_eq!(fx.exe(), Release::new("1.5.0").binary);
}

/// A fetch that fails with a very long message, as a client quoting a server's header would.
struct Chatty;
impl Fetch for Chatty {
    fn get(&self, _: &str, _: u64, _: Duration) -> Result<Vec<u8>, FetchError> {
        Err(FetchError::Failed(format!(
            "bad redirect `https://x.example.net/{}`\n",
            "a".repeat(400 * 1024)
        )))
    }
}

// REQ: OPS-903 — text from the network is cut before it reaches the journal, `status.json`
// and the answer: a 400 KiB message leaves a journal that reads, so later installs are not
// `state_unknown`; a state file over its bound says so.
#[test]
fn ops_903_remote_text_is_bounded_before_the_journal() {
    let fx = Fixture::new();
    let mut h = fx.helper();
    h.fetch = &Chatty;
    let r = h.install("1.5.0").unwrap_err();
    assert_eq!(r.code, Code::FetchFailed);
    assert!(
        r.sentence.chars().count() <= SENTENCE_MAX,
        "{}",
        r.sentence.len()
    );
    assert!(!r.sentence.contains('\n'));
    let j = fx.state().journal().unwrap().job.unwrap();
    assert!(j.sentence.chars().count() <= SENTENCE_MAX);
    assert!(fx.state().status().unwrap().last_refusal.is_some());
    fx.later();
    fx.helper().install("1.5.0").unwrap();
    let r = Refusal::new(Code::BadRequest, "x\u{7}y".repeat(1000));
    assert_eq!(r.sentence.chars().count(), SENTENCE_MAX);
    assert!(r.sentence.starts_with("x y") && r.sentence.ends_with('…'));
    write(
        &fx.paths.private().join("journal.json"),
        &vec![b' '; 300 * 1024],
        0o600,
    );
    let e = fx.state().journal().unwrap_err();
    assert_eq!(e.code, Code::StateUnknown);
    assert!(e.sentence.contains("larger"), "{e}");
}

// REQ: OPS-903 — a body cut short in transport (fewer bytes than its `Content-Length`) is
// `fetch_failed`.
#[test]
fn ops_903_refuses_a_truncated_transfer() {
    let fx = Fixture::new();
    fx.server.truncate.store(true, Ordering::SeqCst);
    fx.refused("1.5.0", Code::FetchFailed);
}

// REQ: OPS-903 — one failed `systemctl show` during the start check is read again, not taken
// as a restart; during the probation the judgment reads again and restores only after
// `JUDGE_UNREADABLE_MAX` runs in a row.
#[test]
fn ops_903_a_transient_systemctl_error_restores_nothing() {
    let fx = Fixture::new();
    let job = fx.helper().install("1.5.0").unwrap().job;
    let pid = fx.systemd.unit.borrow().main_pid;
    fx.helper().ready(&job, pid).unwrap();
    fx.systemd.fail_shows.set(1);
    assert_eq!(fx.helper().start_check(&job).unwrap(), JobState::Probation);
    assert_eq!(fx.exe(), Release::new("1.5.0").binary);

    fx.systemd.fail_shows.set(1);
    assert_eq!(
        fx.helper().recover_once().unwrap().0,
        Some(JobState::Probation)
    );
    assert_eq!(
        fx.helper().recover_once().unwrap().0,
        Some(JobState::Probation)
    );
    assert_eq!(fx.state().probation().unwrap().unwrap().unreadable, 0);
    fx.systemd.fail_shows.set(3);
    for _ in 0..2 {
        assert_eq!(
            fx.helper().recover_once().unwrap().0,
            Some(JobState::Probation)
        );
    }
    assert_eq!(
        fx.helper().recover_once().unwrap().0,
        Some(JobState::WaitingReady)
    );
    assert_eq!(fx.exe(), fx.old);
    assert_eq!(journal_job(&fx).code, Some(Code::ServiceFailed));
}

// REQ: OPS-903 — an instance whose image is not the file at `$PREFIX/bin/wrendns` (one started
// from an older image, or from `wrendns.prev`) installs nothing and makes no request.
#[test]
fn ops_903_refuses_an_instance_not_running_the_installed_binary() {
    let mut fx = Fixture::new();
    let other = fx.paths.bin.join("wrendns.other");
    write(&other, &fx.old, 0o755);
    fx.paths.running_exe = other;
    let before = fx.server.count();
    fx.refused("1.5.0", Code::UnitMismatch);
    assert_eq!(fx.server.count(), before);
}

// REQ: OPS-004, OPS-903 — `self-update --rollback` whose restart fails is an error and ends the
// job `restore_failed`, never `restored`; it reports whether it restarted the unit.
#[test]
fn ops_004_rollback_reports_a_failed_restart() {
    let fx = Fixture::new();
    in_probation(&fx);
    fx.systemd.fail_restart.set(true);
    let r = fx.helper().cli_rollback(false).unwrap_err();
    assert_eq!(r.code, Code::RestoreFailed, "{r}");
    assert!(r.sentence.contains("restart"), "{r}");
    assert_eq!(fx.exe(), fx.old);
    assert_eq!(journal_job(&fx).state, JobState::RestoreFailed);
    assert!(!fx.paths.swapped().exists());

    // No job: put back, then the asked-for restart fails.
    let fx = Fixture::new();
    let new = Release::new("1.5.0").binary;
    fx.helper().cli_install(&new, &sha256_hex(&new)).unwrap();
    assert!(!fx.helper().cli_rollback(false).unwrap());
    fx.helper().cli_install(&new, &sha256_hex(&new)).unwrap();
    fx.systemd.fail_restart.set(true);
    let r = fx.helper().cli_rollback(true).unwrap_err();
    assert_eq!(r.code, Code::RestoreFailed);
    assert_eq!(fx.exe(), fx.old);
    assert_eq!(journal_job(&fx).state, JobState::RestoreFailed);
    fx.systemd.fail_restart.set(false);
    fx.helper().cli_install(&new, &sha256_hex(&new)).unwrap();
    assert!(fx.helper().cli_rollback(true).unwrap());
}

// REQ: OPS-004, OPS-903 — a `self-update` killed after any step of its swap does not lock the
// next one out: the next `self-update` settles the entry under the lock (finishing or undoing
// the swap, never a restart) and installs; `--close-probation` finds no job.
#[test]
fn ops_004_a_killed_self_update_does_not_lock_the_next_one_out() {
    for step in [
        SwapStep::PrevLinked,
        SwapStep::PrevRenamed,
        SwapStep::Marked,
        SwapStep::Renamed,
    ] {
        let fx = Fixture::new();
        let new = Release::new("1.5.0").binary;
        let h = fx.helper();
        h.crash_after.set(Some(step));
        assert_eq!(
            h.cli_install(&new, &sha256_hex(&new)).unwrap_err().code,
            Code::Interrupted
        );
        assert_eq!(
            fx.helper().cli_close_probation().unwrap_err().code,
            Code::NoJob,
            "{step:?}"
        );
        let newer = Release::new("1.6.0").binary;
        fx.helper()
            .cli_install(&newer, &sha256_hex(&newer))
            .unwrap_or_else(|r| panic!("{step:?}: {r}"));
        assert_eq!(fx.exe(), newer);
        assert!(!fx.paths.swapped().exists());
        assert_eq!(fx.systemd.restarts.get(), 0);
        let j = journal_job(&fx);
        assert_eq!((j.origin, j.state), (Origin::Cli, JobState::Committed));
    }
    // A failed swap closes its entry at once and leaves nothing staged.
    let fx = Fixture::new();
    let blocker = fx.paths.bin.join(PREV_TMP);
    std::fs::create_dir_all(blocker.join("x")).unwrap();
    let new = Release::new("1.5.0").binary;
    assert!(fx.helper().cli_install(&new, &sha256_hex(&new)).is_err());
    assert_eq!(fx.exe(), fx.old);
    assert!(!fx.paths.staged().exists());
    assert!(fx.state().journal().unwrap().open_job().is_none());
    std::fs::remove_dir_all(blocker).unwrap();
    fx.helper().cli_install(&new, &sha256_hex(&new)).unwrap();
    // A job from the UI still refuses with the design's sentence.
    let fx = Fixture::new();
    fx.helper().install("1.5.0").unwrap();
    let r = fx
        .helper()
        .cli_install(&new, &sha256_hex(&new))
        .unwrap_err();
    assert_eq!(r.sentence, JOB_OPEN);
}

fn script_in(dir: &std::path::Path, name: &str, body: &str) -> std::path::PathBuf {
    let p = dir.join(name);
    write(&p, format!("#!/bin/sh\n{body}\n").as_bytes(), 0o755);
    p
}

// REQ: OPS-903 (ADR-1124 point 5) — the test run's limit holds when the binary exits but
// leaves a process holding its output open.
#[test]
fn ops_903_test_run_limit_covers_its_output() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let p = script_in(dir.path(), "staged", "echo wrendns\nsleep 30 &");
    let started = Instant::now();
    let r = DirectRun.version(&p, Duration::from_secs(1));
    assert!(r.is_err(), "{r:?}");
    assert!(started.elapsed() < Duration::from_secs(5));
}

// REQ: OPS-903 — a `systemctl` call that does not end is killed at its limit, and one that
// writes more than the bound is read to its end rather than blocking on a full pipe.
#[test]
fn ops_903_systemctl_calls_are_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let slow = Systemctl {
        path: script_in(dir.path(), "slow", "sleep 30"),
        limit: Duration::from_millis(500),
    };
    let started = Instant::now();
    assert!(slow.show_environment().is_err());
    assert!(started.elapsed() < Duration::from_secs(5));
    let loud = Systemctl {
        path: script_in(
            dir.path(),
            "loud",
            "i=0; while [ $i -lt 30000 ]; do echo ActiveState=active-padding-padding; i=$((i+1)); done",
        ),
        limit: Duration::from_secs(60),
    };
    let props = loud.show("wrendns.service", &["ActiveState"]).unwrap();
    assert_eq!(props.last().map(|(k, _)| k.as_str()), Some("ActiveState"));
}

// REQ: OPS-903 (design 4.3) — the root marker and the default file's presence fail closed:
// anything other than "not found" reads as there.
#[test]
fn ops_903_presence_checks_fail_closed() {
    let fx = Fixture::new();
    let root = fx.root();
    let file = root.join("etc/wrendns/plain");
    write(&file, b"", 0o644);
    let below = file.join("x");
    assert!(crate::updatehelper::trust::present(
        &root,
        fx.paths.owner,
        &below
    ));
    let dir = crate::updatehelper::trust::open_dir(&root, fx.paths.owner, &root.join("etc"))
        .unwrap()
        .unwrap();
    assert!(dir.present("wrendns/plain/x".as_ref()));
    assert!(!dir.present("missing".as_ref()));
    assert!(!fx.state().marker_set());
    std::os::unix::fs::symlink("/nonexistent", fx.paths.marker()).unwrap();
    assert!(fx.state().marker_set());
}
