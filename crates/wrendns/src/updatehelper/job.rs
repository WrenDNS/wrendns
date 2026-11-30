// SPDX-License-Identifier: AGPL-3.0-or-later
//! An open job after the swap (REQ: OPS-903; ADR-1124 point 7, design 4.6 steps 5 to 7 and
//! 4.7): `ready`, the start check, the probation with `commit`, `restore` and `extend`, the
//! root's own judgment of the service from systemd's view, the end of the probation, the
//! restore under the hash rule, and recovery of an interrupted swap or start check. In the
//! installed units these run as `wrendns.prev`, the code that started the job (T43.2).

use std::time::Duration;

use super::clock::Stamp;
use super::install::{EXE, OLD, PREV, PREV_TMP, RESTORE_TMP, STAGED, hash_of};
use super::state::{Job, JobState, Journal, Lock, Origin, Phase, Probation, Restart, State};
use super::systemd::{UnitState, unit_state};
use super::trust::Dir;
use super::{
    Code, Helper, JUDGE_UNREADABLE_MAX, PROBATION, PROBATION_CAP, Refusal, SERVICE, STATE_VERSION,
};

/// REQ: OPS-903 (ADR-1125 point 10) — how often the start check looks again.
const POLL: Duration = Duration::from_secs(1);

/// What the judgment of a probation found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Running as at the baseline, probation not over.
    Running,
    /// Running as at the baseline for the whole probation, which is over.
    Over,
    /// Not active, restarted without the helper, or the host rebooted.
    Failed(String),
    /// systemd's view could not be read this time, probation not over: read again next run.
    Unreadable,
}

/// Updates from the web UI, as recovery reads them before it finishes an interrupted swap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Switch {
    /// Every switch read, none set.
    On,
    /// The root marker or an off switch is set.
    Off,
    /// The marker or the inputs could not be read or trusted (treated as off).
    Unreadable,
}

fn no_job() -> Refusal {
    Refusal::new(Code::NoJob, "no update job is open")
}

impl Helper<'_> {
    fn open_state(&self) -> Result<(State, Lock), Refusal> {
        let st = State::open(&self.paths)?;
        let lock = st.lock(self.limits.lock_wait)?;
        Ok((st, lock))
    }

    fn save(&self, st: &State, job: &Job) -> Result<(), Refusal> {
        st.write_journal(&Journal {
            version: STATE_VERSION,
            job: Some(job.clone()),
        })?;
        self.publish(st, Some(job), None, None, None);
        Ok(())
    }

    /// The open job named `id`: `no_job` when none is open, `bad_request` for another ID.
    fn job_named(st: &State, id: &str) -> Result<Job, Refusal> {
        let journal = st.journal()?;
        let Some(job) = journal.open_job().cloned() else {
            if journal.job.is_some_and(|j| j.id == id) {
                return Err(Refusal::new(
                    Code::NotInProbation,
                    "the job has ended; only root can go back now (sudo wrendns self-update --rollback)",
                ));
            }
            return Err(no_job());
        };
        if job.id != id {
            return Err(Refusal::new(Code::BadRequest, "that is not the open job"));
        }
        Ok(job)
    }

    /// REQ: OPS-903 (ADR-1124 point 2) — `ready`, taken only in `waiting_ready` and only from
    /// the unit's `MainPID` (the peer's pid, which T43.2 reads with `SO_PEERCRED`). A refused
    /// `ready` does not end the start check.
    pub(crate) fn ready(&self, id: &str, peer_pid: u32) -> Result<(), Refusal> {
        let (st, _lock) = self.open_state()?;
        let mut job = Self::job_named(&st, id)?;
        if job.state != JobState::WaitingReady {
            return Err(Refusal::new(
                Code::BadRequest,
                "the job is not waiting for ready",
            ));
        }
        let us =
            unit_state(self.systemd, SERVICE).map_err(|e| Refusal::new(Code::BadRequest, e))?;
        if peer_pid == 0 || us.main_pid != peer_pid {
            return Err(Refusal::new(
                Code::BadRequest,
                "ready came from a process that is not the unit's main process",
            ));
        }
        job.ready = true;
        self.save(&st, &job)
    }

    /// REQ: OPS-903 (design 4.6 step 6) — the start check: within the limit after the
    /// helper's restart, the unit `active`, not restarted since, and `ready` from its main
    /// process. A pass opens the probation (or, after a restore, ends the job `restored`); a
    /// fail restores (`start_failed`), or after a restore ends `restore_failed`.
    pub(crate) fn start_check(&self, id: &str) -> Result<JobState, Refusal> {
        loop {
            let (st, lock) = self.open_state()?;
            let mut job = Self::job_named(&st, id)?;
            if job.state != JobState::WaitingReady {
                return Ok(job.state);
            }
            let now = self.clock.now();
            let Some(r) = job.restart.clone() else {
                return self.start_failed(&st, &mut job);
            };
            // An unreadable view is read again until the limit, not taken as a restart; a
            // baseline the restart could not read is taken from the first view that reads,
            // only when that view's main process started no later than the helper's restart
            // was recorded (ADR-1125 point 10): one started after it is a restart since.
            let us = unit_state(self.systemd, SERVICE).ok();
            // REQ: OPS-903 (ADR-1125 point 10) — a restart that returned an error or passed its
            // limit, or a view that still shows the main process from before the restart (same
            // `MainPID` and start time), did not put the binary into service: `start_failed`.
            // REQ: OPS-903 (ADR-1125 point 15) — when that process could not be read before the
            // restart, a view whose main process started before the boot-time stamp taken just
            // before it shows the same: the restart changed nothing.
            let started_before = |u: &UnitState| {
                r.before.is_none()
                    && r.at.same_boot(&now)
                    && r.before_ms.is_some_and(|ms| u.start_mono / 1000 < ms)
            };
            let not_restarted = r.failed
                || us.as_ref().is_some_and(|u| {
                    r.before == Some((u.main_pid, u.start_mono)) || started_before(u)
                });
            if not_restarted {
                "systemctl restart did not start the service again".clone_into(&mut job.sentence);
                let state = self.start_failed(&st, &mut job)?;
                if state != JobState::WaitingReady {
                    return Ok(state);
                }
                continue;
            }
            // A baseline the recovery unit could not take at a new boot (the unit not yet
            // active, or unreadable) is taken from the first view in which the unit is active,
            // so the node's normal first start is not a restart.
            let unknown_base = r.nrestarts == u64::MAX;
            let boot_wait = unknown_base && r.at_boot;
            if let Some(u) = us.as_ref().filter(|u| {
                unknown_base
                    && if r.at_boot {
                        u.active == "active" && r.at.same_boot(&now)
                    } else {
                        Self::started_by(u, &r, &now)
                    }
            }) {
                let mut base = r.clone();
                (base.nrestarts, base.start_mono, base.main_pid) =
                    (u.nrestarts, u.start_mono, u.main_pid);
                job.restart = Some(base.clone());
                job.helper_restarts.push(base);
                self.save(&st, &job)?;
                continue;
            }
            let restarted = !boot_wait
                && us
                    .as_ref()
                    .is_some_and(|u| u.nrestarts != r.nrestarts || u.start_mono != r.start_mono);
            // (With an unknown baseline after a restart, a readable view reaching here started
            // after it; at a new boot, the unit is not active yet and the check waits.)
            let timed_out = !r.at.same_boot(&now) || r.at.age(&now) >= self.limits.start_check;
            match us {
                Some(u) if !restarted && job.ready && u.active == "active" => {
                    return self.start_passed(&st, &mut job, &u, now);
                }
                _ if restarted || timed_out => {
                    let state = self.start_failed(&st, &mut job)?;
                    if state != JobState::WaitingReady {
                        return Ok(state);
                    }
                }
                _ => {
                    drop(lock);
                    self.clock.sleep(POLL);
                }
            }
        }
    }

    /// REQ: OPS-903 (ADR-1125 point 10) — the unit's main process started no later than the
    /// recorded restart `r` (in this boot): `ExecMainStartTimestampMonotonic` is
    /// `CLOCK_MONOTONIC`, which never runs ahead of `CLOCK_BOOTTIME`, so a process the helper's
    /// restart started reads at or before the stamp taken after `systemctl restart` returned.
    /// A host that was suspended can make a later start read as earlier (the residual).
    fn started_by(u: &UnitState, r: &Restart, now: &Stamp) -> bool {
        r.at.same_boot(now) && u.start_mono / 1000 <= r.at.boottime_ms
    }

    fn start_passed(
        &self,
        st: &State,
        job: &mut Job,
        u: &UnitState,
        now: Stamp,
    ) -> Result<JobState, Refusal> {
        if job.phase == Phase::Restore {
            let sentence = "the previous binary is back and running";
            self.close(st, job, JobState::Restored, job.code, sentence)?;
            return Ok(JobState::Restored);
        }
        let p = Probation {
            version: STATE_VERSION,
            job: job.id.clone(),
            baseline: Restart {
                nrestarts: u.nrestarts,
                start_mono: u.start_mono,
                main_pid: u.main_pid,
                at: now.clone(),
                before: None,
                failed: false,
                at_boot: false,
                before_ms: None,
            },
            start: now,
            until_secs: PROBATION.as_secs(),
            unreadable: 0,
        };
        st.write_probation(&p)?;
        job.state = JobState::Probation;
        "the release passed its start check and is in probation".clone_into(&mut job.sentence);
        st.write_journal(&Journal {
            version: STATE_VERSION,
            job: Some(job.clone()),
        })?;
        self.publish(st, Some(job), Some(&p), None, None);
        Ok(JobState::Probation)
    }

    fn start_failed(&self, st: &State, job: &mut Job) -> Result<JobState, Refusal> {
        if job.phase == Phase::Restore {
            let sentence = "the previous binary did not start either: run sudo systemctl status wrendns, then sudo wrendns self-update --rollback";
            self.close(st, job, JobState::RestoreFailed, job.code, sentence)?;
            return Ok(JobState::RestoreFailed);
        }
        self.restore_locked(st, job, Some(Code::StartFailed))
    }

    /// REQ: OPS-903 (design 4.7) — the restore: only when `wrendns.prev` is the journal's
    /// "from" and `wrendns` its "to" (the hash rule, else `restore_mismatch` and nothing
    /// changes); `.prev` linked to a temporary name and renamed over the binary, the unit
    /// restarted, and the job waits for `ready` again.
    pub(crate) fn restore_locked(
        &self,
        st: &State,
        job: &mut Job,
        reason: Option<Code>,
    ) -> Result<JobState, Refusal> {
        let bin = self.bin_dir()?;
        if let Err(r) = Self::check_hash_rule(&bin, job) {
            self.publish(st, Some(job), None, None, Some(&r));
            return Err(r);
        }
        job.state = JobState::Installing;
        job.phase = Phase::Restore;
        job.code = reason;
        st.write_journal(&Journal {
            version: STATE_VERSION,
            job: Some(job.clone()),
        })?;
        Self::put_prev_back(&bin)?;
        st.clear_probation()?;
        self.restart_service(st, job)?;
        Ok(JobState::WaitingReady)
    }

    /// REQ: OPS-903 (design 4.7) — the hash rule: `.prev` is the journal's "from" and the
    /// binary its "to".
    pub(crate) fn check_hash_rule(bin: &Dir, job: &Job) -> Result<(), Refusal> {
        let prev = hash_of(bin, PREV);
        let cur = hash_of(bin, EXE);
        if prev.is_none() || prev != job.from_sha256 || cur != job.to_sha256 {
            return Err(Refusal::new(
                Code::RestoreMismatch,
                "the binaries are not the ones the journal names: nothing was changed; run sudo wrendns update-helper status",
            ));
        }
        Ok(())
    }

    /// `.prev` linked (or copied) to a temporary name and renamed over the binary.
    pub(crate) fn put_prev_back(bin: &Dir) -> Result<(), Refusal> {
        let io = |e: std::io::Error| {
            Refusal::new(
                Code::RestoreFailed,
                format!("the restore could not swap: {e}"),
            )
        };
        bin.unlink(RESTORE_TMP).map_err(io)?;
        if bin.link(PREV, RESTORE_TMP).is_err() {
            bin.copy_new(PREV, RESTORE_TMP, 0o755).map_err(io)?;
        }
        bin.rename(RESTORE_TMP, EXE).map_err(io)?;
        // When `wrendns` already is `wrendns.prev`'s file (a second `--rollback`), the rename
        // does nothing and the temporary name would stay.
        bin.unlink(RESTORE_TMP).map_err(io)?;
        bin.sync().map_err(io)
    }

    /// The job in probation named `id`, after the end-of-probation rule ran.
    fn in_probation(&self, st: &State, id: &str) -> Result<(Job, Probation), Refusal> {
        let mut job = Self::job_named(st, id)?;
        if job.state == JobState::Probation {
            self.judge_and_act(st, &mut job)?;
        }
        let p = st.probation()?;
        match p {
            Some(p) if job.state == JobState::Probation && p.job == job.id => Ok((job, p)),
            _ => Err(Refusal::new(
                Code::NotInProbation,
                "the job is not in probation",
            )),
        }
    }

    /// REQ: OPS-903 — `commit`: the cluster's guard passed; the probation ends.
    pub(crate) fn commit(&self, id: &str) -> Result<(), Refusal> {
        let (st, _lock) = self.open_state()?;
        let (mut job, _) = self.in_probation(&st, id)?;
        self.close(
            &st,
            &mut job,
            JobState::Committed,
            Some(Code::Committed),
            "committed",
        )
    }

    /// REQ: OPS-903 — `restore` from the node, only during the probation (`not_in_probation`
    /// outside it, so the node can never move itself back later).
    pub(crate) fn restore(&self, id: &str) -> Result<JobState, Refusal> {
        let (st, _lock) = self.open_state()?;
        let (mut job, _) = self.in_probation(&st, id)?;
        "the node asked for the previous binary".clone_into(&mut job.sentence);
        self.restore_locked(&st, &mut job, None)
    }

    /// REQ: OPS-903 (design 4.7) — `extend`: up to 90 minutes more, never past 3 hours from
    /// the start check.
    pub(crate) fn extend(&self, id: &str) -> Result<u64, Refusal> {
        let (st, _lock) = self.open_state()?;
        let (job, mut p) = self.in_probation(&st, id)?;
        let now = self.clock.now();
        let elapsed = p.start.strict_elapsed(&now).unwrap_or(PROBATION_CAP);
        let wanted = elapsed
            .saturating_add(PROBATION)
            .max(Duration::from_secs(p.until_secs));
        p.until_secs = wanted.min(PROBATION_CAP).as_secs();
        st.write_probation(&p)?;
        self.publish(&st, Some(&job), Some(&p), None, None);
        Ok(p.until_secs)
    }

    /// REQ: OPS-903 (ADR-1124 point 7) — the root's judgment from systemd's view: failed when
    /// the unit is not active, when `NRestarts` or its start time changed without a restart
    /// the helper recorded, or when the boot ID changed; over when either clock says the
    /// probation ended (a wall clock gone back counts as ended).
    pub(crate) fn judge(&self, job: &Job, p: &Probation, now: &Stamp) -> Verdict {
        if !p.start.same_boot(now) {
            return Verdict::Failed("the host restarted inside the probation".into());
        }
        let over = p
            .start
            .strict_elapsed(now)
            .is_none_or(|e| e >= Duration::from_secs(p.until_secs));
        let Ok(u) = unit_state(self.systemd, SERVICE) else {
            // Not seen running at the end: no commit. Inside the probation, read again.
            if over {
                return Verdict::Failed(
                    "systemd's view of the unit cannot be read at the end of the probation".into(),
                );
            }
            return Verdict::Unreadable;
        };
        if u.active != "active" {
            return Verdict::Failed(format!("the unit is {}", u.active));
        }
        let b = &p.baseline;
        let same = |n: u64, s: u64| n == b.nrestarts && s == b.start_mono;
        let by_helper = job.helper_restarts.iter().any(|r| {
            r.at.same_boot(now)
                && r.at.boottime_ms >= b.at.boottime_ms
                && r.nrestarts == u.nrestarts
                && r.start_mono == u.start_mono
        });
        if !same(u.nrestarts, u.start_mono) && !by_helper {
            return Verdict::Failed("the unit restarted inside the probation".into());
        }
        if over {
            Verdict::Over
        } else {
            Verdict::Running
        }
    }

    /// Judges an open probation and acts: a restore (`service_failed`) on a failure, the close
    /// `committed_unjudged` at its end, nothing while it runs.
    fn judge_and_act(&self, st: &State, job: &mut Job) -> Result<JobState, Refusal> {
        if job.state != JobState::Probation {
            return Ok(job.state);
        }
        let Some(mut p) = st.probation()?.filter(|p| p.job == job.id) else {
            // A probation with no record of its own cannot be judged or ended by its clock:
            // judged failed, so it never stays open for ever (restored under the hash rule).
            "the probation's record is missing".clone_into(&mut job.sentence);
            return self.restore_locked(st, job, Some(Code::ServiceFailed));
        };
        let now = self.clock.now();
        match self.judge(job, &p, &now) {
            Verdict::Running => {
                if p.unreadable != 0 {
                    p.unreadable = 0;
                    st.write_probation(&p)?;
                }
                Ok(JobState::Probation)
            }
            Verdict::Unreadable => {
                p.unreadable = p.unreadable.saturating_add(1);
                if p.unreadable >= JUDGE_UNREADABLE_MAX {
                    "systemd's view of the unit could not be read at three runs in a row"
                        .clone_into(&mut job.sentence);
                    return self.restore_locked(st, job, Some(Code::ServiceFailed));
                }
                st.write_probation(&p)?;
                Ok(JobState::Probation)
            }
            Verdict::Over => {
                let sentence = "the probation ended with no judgment from the cluster; systemd showed the release running throughout";
                self.close(
                    st,
                    job,
                    JobState::CommittedUnjudged,
                    Some(Code::CommittedUnjudged),
                    sentence,
                )?;
                Ok(JobState::CommittedUnjudged)
            }
            Verdict::Failed(why) => {
                job.sentence = why;
                self.restore_locked(st, job, Some(Code::ServiceFailed))
            }
        }
    }

    /// REQ: OPS-903 (design 4.7, recovery) — one run of the recovery unit: finishes or undoes
    /// an interrupted swap, completes an unfinished start check (restoring at once at the
    /// second new boot that finds one), and judges a probation. A `cli` job is only finished
    /// or undone, never start-checked or restored. Returns the job's state after the run.
    pub(crate) fn recover(&self) -> Result<Option<JobState>, Refusal> {
        let (state, job) = self.recover_once()?;
        match (state, job) {
            (Some(JobState::WaitingReady), Some(id)) => self.start_check(&id).map(Some),
            (state, _) => Ok(state),
        }
    }

    /// One recovery step without the start check's wait: the job's state after it, and the
    /// job's ID when a start check is left to run (a helper job in `waiting_ready`).
    pub(crate) fn recover_once(&self) -> Result<(Option<JobState>, Option<String>), Refusal> {
        let (st, lock) = self.open_state()?;
        let journal = st.journal()?;
        let Some(mut job) = journal.open_job().cloned() else {
            if st.swapped() {
                st.set_swapped(false)?;
            }
            return Ok((journal.job.map(|j| j.state), None));
        };
        let state = match job.state {
            JobState::Downloading | JobState::Verifying => {
                let _ = self.bin_dir().map(|b| b.unlink(STAGED));
                self.close(
                    &st,
                    &mut job,
                    JobState::Failed,
                    Some(Code::Interrupted),
                    "the job stopped before the swap",
                )?;
                JobState::Failed
            }
            JobState::Installing => self.recover_swap(&st, &mut job)?,
            JobState::WaitingReady => self.recover_start_check(&st, &mut job)?,
            JobState::Probation => self.judge_and_act(&st, &mut job)?,
            s => s,
        };
        drop(lock);
        let pending =
            (state == JobState::WaitingReady && job.origin == Origin::Helper).then_some(job.id);
        Ok((Some(state), pending))
    }

    pub(crate) fn recover_swap(&self, st: &State, job: &mut Job) -> Result<JobState, Refusal> {
        let bin = self.bin_dir()?;
        if job.origin == Origin::Cli {
            return self.recover_cli(st, &bin, job, true);
        }
        let (exe, staged, prev) = (
            hash_of(&bin, EXE),
            hash_of(&bin, STAGED),
            hash_of(&bin, PREV),
        );
        let (from, to) = (job.from_sha256.clone(), job.to_sha256.clone());
        if job.phase == Phase::Restore {
            if exe.is_some() && exe == from {
                self.restart_service(st, job)?;
                return Ok(JobState::WaitingReady);
            }
            if exe.is_some() && exe == to && prev.is_some() && prev == from {
                Self::put_prev_back(&bin)?;
                self.restart_service(st, job)?;
                return Ok(JobState::WaitingReady);
            }
            return Err(self.mismatch(st, job));
        }
        let is = |h: &Option<String>, want: &Option<String>| h.is_some() && h == want;
        if !is(&exe, &to) {
            if !is(&exe, &from) {
                return Err(self.mismatch(st, job));
            }
            // REQ: OPS-903 (ADR-1125 point 11, owner ruling 2026-11-30) — updates turned off
            // since the job began: a swap whose new binary is not yet in place is undone, never
            // finished; one whose new binary is in place goes on to the restart and the start
            // check. The code `disabled` names a switch that is truly set and stopped a swap
            // that could otherwise have been finished; an undo that would have happened anyway,
            // or one because the switches cannot be read, is `interrupted`.
            let finishable = is(&staged, &to);
            let mut undo = |code: Code, sentence: &str| -> Result<JobState, Refusal> {
                let _ = bin.unlink(STAGED);
                let _ = bin.unlink(PREV_TMP);
                self.close(st, job, JobState::Failed, Some(code), sentence)?;
                Ok(JobState::Failed)
            };
            if !finishable {
                return undo(
                    Code::Interrupted,
                    "an interrupted swap was undone; the binary did not change",
                );
            }
            match self.updates_switch(st) {
                Switch::On => self.swap(st, &bin)?,
                Switch::Off => {
                    return undo(
                        Code::Disabled,
                        "an interrupted swap was undone because updates from the web UI are now turned off; the binary did not change",
                    );
                }
                Switch::Unreadable => {
                    return undo(
                        Code::Interrupted,
                        "an interrupted swap was undone because the switches for updates from the web UI could not be read (they count as off); the binary did not change",
                    );
                }
            }
        }
        st.set_swapped(true)?;
        self.restart_service(st, job)?;
        Ok(JobState::WaitingReady)
    }

    /// REQ: OPS-903 (design 4.3; ADR-1125 point 11) — whether updates from the web UI are off
    /// now: the root marker, `from_ui = false` in the files, or `WRENDNS_UPDATES_FROM_UI` false
    /// in the service's environment. Inputs that cannot be read or trusted are `Unreadable`,
    /// which the caller treats as off (fail closed): it only undoes, which leaves the binary as
    /// it was.
    pub(crate) fn updates_switch(&self, st: &State) -> Switch {
        match st.marker_read() {
            Some(true) => return Switch::Off,
            None => return Switch::Unreadable,
            Some(false) => {}
        }
        match self.unit_props().and_then(|p| self.inputs(st, &p)) {
            Ok(i) if i.switches.any() => Switch::Off,
            Ok(_) => Switch::On,
            Err(_) => Switch::Unreadable,
        }
    }

    /// REQ: OPS-903, OPS-004 (design 4.6, "What a CLI install leaves") — an open `cli` entry (a
    /// `self-update` or `--rollback` that died): its swap finished or undone by the hashes, and
    /// the entry always closed, never start-checked, restored or left open (the operator
    /// judges, and an open `cli` entry would refuse every later `self-update`). `finish`: a
    /// swap whose staged file is whole may be completed (recovery of a dead command); a live
    /// command whose swap just failed only undoes it.
    pub(crate) fn recover_cli(
        &self,
        st: &State,
        bin: &Dir,
        job: &mut Job,
        finish: bool,
    ) -> Result<JobState, Refusal> {
        let (exe, staged) = (hash_of(bin, EXE), hash_of(bin, STAGED));
        let (from, to) = (job.from_sha256.clone(), job.to_sha256.clone());
        let is = |h: &Option<String>, want: &Option<String>| h.is_some() && h == want;
        let rollback = job.phase == Phase::Restore;
        let (state, code, sentence) = if is(&exe, &to) {
            let _ = bin.unlink(STAGED);
            if rollback {
                let _ = bin.unlink(RESTORE_TMP);
                (
                    JobState::Restored,
                    Code::Operator,
                    "an interrupted self-update --rollback was finished",
                )
            } else {
                let _ = bin.unlink(OLD);
                (
                    JobState::Committed,
                    Code::Committed,
                    "an interrupted self-update was finished",
                )
            }
        } else if finish && is(&exe, &from) && !rollback && is(&staged, &to) {
            self.swap(st, bin)?;
            let _ = bin.unlink(OLD);
            (
                JobState::Committed,
                Code::Committed,
                "an interrupted self-update was finished",
            )
        } else if is(&exe, &from) {
            for name in [STAGED, PREV_TMP, RESTORE_TMP] {
                let _ = bin.unlink(name);
            }
            (
                JobState::Failed,
                Code::Interrupted,
                "an interrupted self-update was undone; the binary did not change",
            )
        } else {
            (
                JobState::Failed,
                Code::RestoreMismatch,
                "the binaries are not the ones the self-update's entry names: nothing was changed",
            )
        };
        self.close(st, job, state, Some(code), sentence)?;
        Ok(state)
    }

    fn mismatch(&self, st: &State, job: &Job) -> Refusal {
        self.publish(st, Some(job), None, None, None);
        Refusal::new(
            Code::RestoreMismatch,
            "the binaries are not the ones the journal names: nothing was changed",
        )
    }

    fn recover_start_check(&self, st: &State, job: &mut Job) -> Result<JobState, Refusal> {
        let now = self.clock.now();
        if job.start_check_boots.contains(&now.boot_id) {
            return Ok(JobState::WaitingReady);
        }
        job.start_check_boots.push(now.boot_id.clone());
        if job.start_check_boots.len() >= 3 {
            "the host restarted twice during the start check".clone_into(&mut job.sentence);
            return self.start_failed(st, job);
        }
        // REQ: OPS-903 (ADR-1125 point 10) — the baseline is taken only from a view in which
        // the unit is active; otherwise the start check takes it from the first such view
        // (`at_boot`), so the node's normal first start after this run is not a restart.
        let us = unit_state(self.systemd, SERVICE)
            .ok()
            .filter(|u| u.active == "active");
        job.restart = Some(Restart {
            nrestarts: us.as_ref().map_or(u64::MAX, |u| u.nrestarts),
            start_mono: us.as_ref().map_or(u64::MAX, |u| u.start_mono),
            main_pid: us.as_ref().map_or(0, |u| u.main_pid),
            at: now,
            before: None,
            failed: false,
            at_boot: true,
            before_ms: None,
        });
        job.ready = false;
        self.save(st, job)?;
        Ok(JobState::WaitingReady)
    }
}
