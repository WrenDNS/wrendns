// SPDX-License-Identifier: AGPL-3.0-or-later
//! Root's own commands on the same module (REQ: OPS-904, OPS-004, OPS-903; ADR-1124 point 6,
//! design 4.6 "What a CLI install leaves"): `self-update`'s install takes the lock, refuses
//! while a job is open, stages and swaps as the helper does (the expected hash its signed
//! `SHA256SUMS`'s), keeps the previous binary as `wrendns.prev`, writes an `origin: cli` entry
//! that ends `committed`, and leaves no job marker. `--rollback` and `--close-probation` act
//! under the same lock; `--close-probation` never runs `wrendns.prev`. Every command first
//! settles what a dead one left under the lock (a `cli` entry left open, a helper job that
//! never reached its swap), so a killed `self-update` never locks the next one out.

use std::path::PathBuf;

use tracing::warn;

use super::install::{EXE, OLD, PREV, PREV_TMP, RESTORE_TMP, STAGED, hash_of};
use super::state::{Job, JobState, Journal, Lock, Origin, Phase, State};
use super::trust::Dir;
use super::{Code, Helper, Refusal, STATE_VERSION};

/// The message `self-update` gives while a job from the UI is open (design 4.6).
pub(crate) const JOB_OPEN: &str = "an update from the UI is in probation: run 'sudo wrendns update-helper status', then 'sudo wrendns self-update --close-probation' to keep it or '--rollback' to go back";

impl Helper<'_> {
    /// Root's state: allocated where missing, opened, locked, and what a dead holder left
    /// settled (`update-helper install|remove|disable|enable|install-binary` share it, T43.3).
    pub(super) fn cli_state(&self) -> Result<(State, Lock), Refusal> {
        let st = self.allocated_state()?;
        let lock = st.lock(self.limits.lock_wait)?;
        self.settle_cli(&st)?;
        Ok((st, lock))
    }

    /// Root's state allocated where missing and opened, without the lock (`update-helper
    /// disable` and `enable` write the marker without it, ADR-1125 point 16e).
    pub(super) fn allocated_state(&self) -> Result<State, Refusal> {
        State::allocate(&self.paths).map_err(|e| {
            let hint = if e.kind() == std::io::ErrorKind::PermissionDenied {
                ": run it as root (sudo wrendns self-update)"
            } else {
                ""
            };
            Refusal::new(
                Code::StateUnwritable,
                format!("cannot create {}: {e}{hint}", self.paths.state.display()),
            )
        })?;
        State::open(&self.paths)
    }

    /// REQ: OPS-903, OPS-004 — under the lock, what a dead command or helper left
    /// ([`Helper::settle_dead`]): an open `cli` entry finished or undone and closed (root's own
    /// command may finish it; the node's `install` never does), a helper job
    /// that never put its new binary in place closed `failed`, a marker with no open job
    /// removed. A helper job from its marked swap on is left to the helper's units.
    fn settle_cli(&self, st: &State) -> Result<(), Refusal> {
        self.settle_dead(st, true)
    }

    fn cli_job(&self, from_sha: Option<String>, to_sha: Option<String>) -> Result<Job, Refusal> {
        let now = self.clock.now();
        Ok(Job {
            id: super::install::job_id()?,
            origin: Origin::Cli,
            state: JobState::Installing,
            phase: Phase::Install,
            code: None,
            sentence: String::new(),
            from_version: self.build.version.clone(),
            from_commit: self.build.commit.clone(),
            to_version: None,
            to_commit: None,
            from_sha256: from_sha,
            to_sha256: to_sha,
            index: None,
            index_date: None,
            started: now.clone(),
            ended: None,
            restart: None,
            helper_restarts: Vec::new(),
            ready: false,
            start_check_boots: vec![now.boot_id],
        })
    }

    /// REQ: OPS-004, OPS-903 — the checks `self-update` can make before it downloads the
    /// binary: the state, the lock, no open job, the prefix. The install checks again.
    pub(crate) fn cli_precheck(&self) -> Result<(), Refusal> {
        let (st, _lock) = self.cli_state()?;
        if st.journal()?.open_job().is_some() || st.swapped() {
            return Err(Refusal::new(Code::Busy, JOB_OPEN));
        }
        self.check_prefix().map(drop)
    }

    /// REQ: OPS-004, OPS-903 — `self-update`'s install of `data`, whose SHA-256 must be
    /// `want`: under the lock, refused while a job is open, the prefix checked, staged and
    /// test-run as the helper does, swapped with `wrendns.prev` kept, `wrendns.old` removed.
    /// Returns the kept binary's path.
    pub(crate) fn cli_install(&self, data: &[u8], want: &str) -> Result<PathBuf, Refusal> {
        let (st, _lock) = self.cli_state()?;
        if st.journal()?.open_job().is_some() || st.swapped() {
            return Err(Refusal::new(Code::Busy, JOB_OPEN));
        }
        let bin = self.check_prefix()?;
        let from = hash_of(&bin, EXE);
        // REQ: OPS-004 (ADR-1125 point 7, owner ruling 2026-11-30) — the plain command needs
        // about one binary's size free, as before; the margin is for helper jobs only.
        let to = Self::stage(&bin, data, want, data.len() as u64).inspect_err(|_| {
            let _ = bin.unlink(STAGED);
        })?;
        let reported = self.test_staged(&bin, None)?;
        let mut job = self.cli_job(from, Some(to))?;
        // REQ: OPS-904, OPS-004 (ADR-1125 point 30b) — `self-update` and `install-binary` pass
        // only the bytes and their hash, so the entry's "to" stayed unknown and `update-helper
        // status` printed "to ?": the staged binary's own `--version`, read by the test run that
        // already happens, is the version installed.
        if let Some((version, commit)) = reported {
            job.to_version = Some(version);
            job.to_commit = Some(commit);
        }
        let swapped = st
            .write_journal(&Journal {
                version: STATE_VERSION,
                job: Some(job.clone()),
            })
            .and_then(|()| self.swap(&st, &bin));
        if let Err(r) = swapped {
            // The binary changed after all (the entry ended `committed`): installed.
            return self
                .cli_abandon(&st, &bin, &mut job, r)
                .map(|_| self.paths.prev());
        }
        let _ = bin.unlink(OLD);
        self.close(
            &st,
            &mut job,
            JobState::Committed,
            Some(Code::Committed),
            "installed by sudo wrendns self-update",
        )?;
        Ok(self.paths.prev())
    }

    /// An error inside a `cli` entry: the entry is settled by the hashes as recovery would
    /// (finished, or undone with the staged files removed), so none is left open. A
    /// simulated crash is left as a crash leaves it. Returns the entry's end state, or the
    /// original error when the entry could not be settled.
    fn cli_abandon(
        &self,
        st: &State,
        bin: &Dir,
        job: &mut Job,
        r: Refusal,
    ) -> Result<JobState, Refusal> {
        if r.code == Code::Interrupted {
            return Err(r);
        }
        match self.recover_cli(st, bin, job, false) {
            Ok(JobState::Committed | JobState::Restored) => {
                warn!("the swap reported an error after the binary changed: {r}");
                Ok(job.state)
            }
            Ok(_) => {
                r.sentence.clone_into(&mut job.sentence);
                Err(r)
            }
            Err(e) => {
                warn!("the self-update entry could not be settled: {e}");
                Err(r)
            }
        }
    }

    /// REQ: OPS-904, OPS-903 — `self-update --rollback`, under the lock. During an open job:
    /// the restore under the hash rule, the unit restarted, the job ended `restored` (the
    /// operator judges). With no job: `wrendns.prev` put back over the binary; `restart` asks
    /// the unit to restart. Returns whether the unit was restarted; a restart that fails is an
    /// error and the job ends `restore_failed`, never `restored`.
    pub(crate) fn cli_rollback(&self, restart: bool) -> Result<bool, Refusal> {
        let (st, _lock) = self.cli_state()?;
        let bin = self.check_prefix()?;
        let journal = st.journal()?;
        if let Some(open) = journal.open_job() {
            let mut job = open.clone();
            Self::check_hash_rule(&bin, &job)?;
            Self::put_prev_back(&bin)?;
            self.cli_restart(
                &st,
                &mut job,
                "restored by sudo wrendns self-update --rollback",
            )?;
            return Ok(true);
        }
        let prev =
            bin.open_read(PREV).ok().flatten().ok_or_else(|| {
                Refusal::new(Code::NoJob, "there is no wrendns.prev to go back to")
            })?;
        let prev_sha = super::trust::hash_file(prev).ok();
        let cur = hash_of(&bin, EXE);
        let mut job = self.cli_job(cur, prev_sha)?;
        job.phase = Phase::Restore;
        let put = st
            .write_journal(&Journal {
                version: STATE_VERSION,
                job: Some(job.clone()),
            })
            .and_then(|()| Self::put_prev_back(&bin));
        if let Err(r) = put {
            return match self.cli_abandon(&st, &bin, &mut job, r) {
                Ok(_) if restart => {
                    self.cli_restart_only(&st, &mut job)?;
                    Ok(true)
                }
                Ok(_) => Ok(false),
                Err(r) => Err(r),
            };
        }
        let sentence = "the previous binary was put back by sudo wrendns self-update --rollback";
        if restart {
            self.cli_restart(&st, &mut job, sentence)?;
            return Ok(true);
        }
        self.close(
            &st,
            &mut job,
            JobState::Restored,
            Some(Code::Operator),
            sentence,
        )?;
        Ok(false)
    }

    /// The unit restarted after the previous binary is back; the job ends `restored`, or
    /// `restore_failed` with the restart's error when the restart failed.
    fn cli_restart(&self, st: &State, job: &mut Job, sentence: &str) -> Result<(), Refusal> {
        match self.systemd.restart(super::SERVICE) {
            Ok(()) => self.close(st, job, JobState::Restored, Some(Code::Operator), sentence),
            Err(e) => {
                let why = format!(
                    "the previous binary is back in place, but systemctl restart wrendns.service failed: {e}"
                );
                if let Err(c) =
                    self.close(st, job, JobState::RestoreFailed, Some(Code::Operator), &why)
                {
                    warn!("the rollback's entry could not be closed: {c}");
                }
                Err(Refusal::new(Code::RestoreFailed, why))
            }
        }
    }

    /// The restart after an entry already closed `restored` by [`Self::cli_abandon`].
    fn cli_restart_only(&self, st: &State, job: &mut Job) -> Result<(), Refusal> {
        self.systemd.restart(super::SERVICE).map_err(|e| {
            let why = format!(
                "the previous binary is back in place, but systemctl restart wrendns.service failed: {e}"
            );
            if let Err(c) = self.close(st, job, JobState::RestoreFailed, Some(Code::Operator), &why)
            {
                warn!("the rollback's entry could not be updated: {c}");
            }
            Refusal::new(Code::RestoreFailed, why)
        })
    }

    /// REQ: OPS-904, OPS-903 (design 4.7) — `self-update --close-probation`: ends the open job
    /// as committed, under the lock, without running `wrendns.prev` (so it works when that
    /// binary is missing or damaged); a helper job stuck in its swap is closed `failed`
    /// ([`Self::close_stuck_swap`]).
    pub(crate) fn cli_close_probation(&self) -> Result<(), Refusal> {
        let (st, _lock) = self.cli_state()?;
        let journal = st.journal()?;
        let Some(open) = journal.open_job() else {
            return Err(Refusal::new(Code::NoJob, "no update job is open"));
        };
        let mut job = open.clone();
        if job.state == JobState::Installing {
            return self.close_stuck_swap(&st, &mut job);
        }
        if !matches!(job.state, JobState::WaitingReady | JobState::Probation) {
            return Err(Refusal::new(
                Code::Busy,
                "the update job has not finished its swap; run this again in a minute",
            ));
        }
        if job.phase == Phase::Restore {
            // The previous binary is already back on disk: the job ends `restored`, never
            // `committed` for a release the node no longer runs.
            return self.close(
                &st,
                &mut job,
                JobState::Restored,
                Some(Code::ClosedByOperator),
                "the previous binary is back; its start check was closed by sudo wrendns self-update --close-probation",
            );
        }
        self.close(
            &st,
            &mut job,
            JobState::Committed,
            Some(Code::ClosedByOperator),
            "kept by sudo wrendns self-update --close-probation",
        )
    }

    /// REQ: OPS-004, OPS-903 (ADR-1125 point 11) — `--close-probation` on a helper job still in
    /// `installing` (a `cli` entry is already settled by [`Self::settle_cli`]). An install whose
    /// new binary is in place is refused: the recovery unit restarts the service and runs the
    /// start check. Any other install, whose binary is neither the journal's "from" nor its
    /// "to", or whose swap recovery keeps retrying while the binary is still the "from", is closed
    /// `failed` with `closed_by_operator`: the staged files are removed, the binary is left as it
    /// is and nothing is restarted. A restore stuck in its swap (one that keeps failing) is
    /// closed as the binary stands: `restored` when the previous binary is back on disk,
    /// `failed` when the release is still in place; nothing is restarted, and the sentence says
    /// what is left to do.
    fn close_stuck_swap(&self, st: &State, job: &mut Job) -> Result<(), Refusal> {
        let bin = self.bin_dir()?;
        let (exe, prev) = (hash_of(&bin, EXE), hash_of(&bin, PREV));
        let is = |h: &Option<String>, want: &Option<String>| h.is_some() && h == want;
        let (from, to) = (is(&exe, &job.from_sha256), is(&exe, &job.to_sha256));
        if job.phase == Phase::Install && to {
            return Err(Refusal::new(
                Code::Busy,
                "the new binary is in place: the helper's recovery unit restarts the service and runs its start check; run this again once update-helper status shows the job in probation",
            ));
        }
        for name in [STAGED, PREV_TMP, RESTORE_TMP] {
            let _ = bin.unlink(name);
        }
        // REQ: OPS-004, OPS-903 (T43.2; ADR-1125 point 15) — a restore that keeps failing has an
        // escape too: the operator's command ends it as the binary on disk stands, restarting
        // nothing, and says what is left to do.
        let (state, sentence) = match job.phase {
            Phase::Restore if from => (
                JobState::Restored,
                "the previous binary is back on disk; its restore was closed by sudo wrendns self-update --close-probation without a restart: run sudo systemctl restart wrendns to run it",
            ),
            Phase::Restore if to && is(&prev, &job.from_sha256) => (
                JobState::Failed,
                "the restore had not put the previous binary back; closed by sudo wrendns self-update --close-probation: the release stays in place (sudo wrendns self-update --rollback goes back)",
            ),
            Phase::Install if from => (
                JobState::Failed,
                "the swap had not finished; closed by sudo wrendns self-update --close-probation: the staged files were removed and the binary did not change",
            ),
            _ => (
                JobState::Failed,
                "the binaries are not the ones the journal names; closed by sudo wrendns self-update --close-probation: the staged files were removed and the binary was left as it is",
            ),
        };
        self.close(st, job, state, Some(Code::ClosedByOperator), sentence)
    }
}
