// SPDX-License-Identifier: AGPL-3.0-or-later
//! Root's own commands on the same module (REQ: OPS-904, OPS-004, OPS-903; ADR-1124 point 6,
//! design 4.6 "What a CLI install leaves"): `self-update`'s install takes the lock, refuses
//! while a job is open, stages and swaps as the helper does (the expected hash its signed
//! `SHA256SUMS`'s), keeps the previous binary as `wrendns.prev`, writes an `origin: cli` entry
//! that ends `committed`, and leaves no job marker. `--rollback` and `--close-probation` act
//! under the same lock; `--close-probation` never runs `wrendns.prev`.

use std::path::PathBuf;

use super::install::{EXE, OLD, PREV};
use super::state::{Job, JobState, Journal, Origin, Phase, State};
use super::trust::hash_file;
use super::{Code, Helper, Refusal, STATE_VERSION};

/// The message `self-update` gives while a job from the UI is open (design 4.6).
pub(crate) const JOB_OPEN: &str = "an update from the UI is in probation: run 'sudo wrendns update-helper status', then 'sudo wrendns self-update --close-probation' to keep it or '--rollback' to go back";

impl Helper<'_> {
    fn cli_state(&self) -> Result<(State, super::state::Lock), Refusal> {
        State::allocate(&self.paths).map_err(|e| {
            Refusal::new(
                Code::StateUnwritable,
                format!("cannot create {}: {e}", self.paths.state.display()),
            )
        })?;
        let st = State::open(&self.paths)?;
        let lock = st.lock(self.limits.lock_wait)?;
        Ok((st, lock))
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
        let from = bin
            .open_read(EXE)
            .ok()
            .flatten()
            .and_then(|f| hash_file(f).ok());
        let to = self.stage(&bin, data, want)?;
        self.test_staged(&bin, None)?;
        let mut job = self.cli_job(from, Some(to))?;
        st.write_journal(&Journal {
            version: STATE_VERSION,
            job: Some(job.clone()),
        })?;
        self.swap(&st, &bin)?;
        let _ = bin.unlink(OLD);
        st.set_swapped(false)?;
        self.close(
            &st,
            &mut job,
            JobState::Committed,
            Some(Code::Committed),
            "installed by sudo wrendns self-update",
        );
        Ok(self.paths.prev())
    }

    /// REQ: OPS-904, OPS-903 — `self-update --rollback`, under the lock. During an open job:
    /// the restore under the hash rule, the unit restarted, the job ended `restored` (the
    /// operator judges). With no job: `wrendns.prev` put back over the binary; `restart` asks
    /// the unit to restart.
    pub(crate) fn cli_rollback(&self, restart: bool) -> Result<(), Refusal> {
        let (st, _lock) = self.cli_state()?;
        let bin = self.check_prefix()?;
        let journal = st.journal()?;
        if let Some(open) = journal.open_job() {
            let mut job = open.clone();
            Self::check_hash_rule(&bin, &job)?;
            Self::put_prev_back(&bin)?;
            let _ = self.systemd.restart(super::SERVICE);
            self.close(
                &st,
                &mut job,
                JobState::Restored,
                Some(Code::Operator),
                "restored by sudo wrendns self-update --rollback",
            );
            return Ok(());
        }
        let prev =
            bin.open_read(PREV).ok().flatten().ok_or_else(|| {
                Refusal::new(Code::NoJob, "there is no wrendns.prev to go back to")
            })?;
        let prev_sha = hash_file(prev).ok();
        let cur = bin
            .open_read(EXE)
            .ok()
            .flatten()
            .and_then(|f| hash_file(f).ok());
        let mut job = self.cli_job(cur, prev_sha)?;
        job.phase = Phase::Restore;
        st.write_journal(&Journal {
            version: STATE_VERSION,
            job: Some(job.clone()),
        })?;
        Self::put_prev_back(&bin)?;
        if restart {
            let _ = self.systemd.restart(super::SERVICE);
        }
        self.close(
            &st,
            &mut job,
            JobState::Restored,
            Some(Code::Operator),
            "the previous binary was put back by sudo wrendns self-update --rollback",
        );
        Ok(())
    }

    /// REQ: OPS-904, OPS-903 (design 4.7) — `self-update --close-probation`: ends the open job
    /// as committed, under the lock, without running `wrendns.prev` (so it works when that
    /// binary is missing or damaged).
    pub(crate) fn cli_close_probation(&self) -> Result<(), Refusal> {
        let (st, _lock) = self.cli_state()?;
        let journal = st.journal()?;
        let Some(open) = journal.open_job() else {
            return Err(Refusal::new(Code::NoJob, "no update job is open"));
        };
        if !matches!(open.state, JobState::WaitingReady | JobState::Probation) {
            return Err(Refusal::new(
                Code::Busy,
                "the job is not past its swap: run sudo wrendns update-helper recover first",
            ));
        }
        let mut job = open.clone();
        self.close(
            &st,
            &mut job,
            JobState::Committed,
            Some(Code::ClosedByOperator),
            "kept by sudo wrendns self-update --close-probation",
        );
        Ok(())
    }
}
