// SPDX-License-Identifier: AGPL-3.0-or-later
//! The install (REQ: OPS-903; ADR-1124 points 4 and 6, design 4.5 and 4.6): the checks that
//! need no network first, every `install` request counted before anything else; then the
//! signed index, the asset, the staging, the test run, the swap with the previous binary kept
//! as `wrendns.prev`, and the restart, after which the job waits for `ready` (`job.rs`).

use std::io::Write as _;
use std::time::{Duration, Instant};

use tracing::{info, warn};

use super::clock::Stamp;
use super::index::{Index, verified};
use super::state::{
    Counters, Job, JobState, JobSummary, Journal, Origin, Phase, Probation, RefusalSummary,
    Restart, State, StatusFile,
};
use super::systemd::unit_state;
use super::trust::Dir;
use super::unitview::{Inputs, Switches};
use super::version::Version;
use super::{
    Code, DAY, FetchError, Helper, JOB_GAP, JOBS_PER_DAY, RECOVER_TIMER, REQUEST_GAP,
    REQUESTS_PER_DAY, Refusal, SERVICE, STATE_VERSION, StreamError, SwapStep, redact_url,
    sha256_hex,
};

pub(crate) const EXE: &str = "wrendns";
pub(crate) const PREV: &str = "wrendns.prev";
pub(crate) const OLD: &str = "wrendns.old";
pub(crate) const STAGED: &str = ".wrendns.new";
pub(crate) const PREV_TMP: &str = ".wrendns.prev.tmp";
pub(crate) const RESTORE_TMP: &str = ".wrendns.restore.tmp";

/// An `install` the helper took: the node waits for its job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Accepted {
    pub(crate) job: String,
}

/// What the network phase found, ready to swap.
struct Staged {
    index: Index,
    to_sha: String,
}

pub(crate) fn job_id() -> Result<String, Refusal> {
    use ring::rand::SecureRandom as _;
    use std::fmt::Write as _;
    let mut b = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| Refusal::new(Code::StateUnwritable, "no random job ID"))?;
    Ok(b.iter().fold(String::with_capacity(32), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    }))
}

/// The directory of `url` plus `name` (the index and its assets sit side by side).
fn sibling(url: &str, name: &str) -> String {
    match url.rfind('/') {
        Some(i) => format!("{}/{name}", &url[..i]),
        None => name.to_owned(),
    }
}

/// REQ: OPS-903 (design 4.5) — a stamp of another boot that lies ahead of the wall clock is
/// read, and kept, as now: a node that moved the clock forward cannot leave counters that read
/// as full until that date.
fn clamp(stamps: &mut [Stamp], now: &Stamp) {
    for s in stamps
        .iter_mut()
        .filter(|s| !s.same_boot(now) && s.wall > now.wall)
    {
        s.wall = now.wall;
    }
}

fn crashed() -> Refusal {
    Refusal::new(
        Code::Interrupted,
        "the swap stopped here (a simulated crash)",
    )
}

pub(crate) fn hash_of(bin: &Dir, name: &str) -> Option<String> {
    bin.open_read(name)
        .ok()
        .flatten()
        .and_then(|f| super::trust::hash_file(f).ok())
}

impl Helper<'_> {
    /// REQ: OPS-903 — the stamp every check compares with; a `dev` build, or a stamp that does
    /// not parse, refuses every install (`bad_version`).
    pub(crate) fn stamp(&self) -> Result<Version, Refusal> {
        if self.build.channel != "stable" && self.build.channel != "edge" {
            return Err(Refusal::new(
                Code::BadVersion,
                "a development build installs no release",
            ));
        }
        Version::parse(&self.build.version).ok_or_else(|| {
            Refusal::new(
                Code::BadVersion,
                "this binary's version stamp does not parse",
            )
        })
    }

    /// REQ: OPS-903 (design 4.6 step 0) — `$PREFIX/bin`, every directory above it, the binary
    /// and `wrendns.prev` are root's and not writable by group or others (`unsafe_prefix`).
    pub(crate) fn check_prefix(&self) -> Result<Dir, Refusal> {
        let unsafe_prefix = |why: String| Refusal::new(Code::UnsafePrefix, why);
        let bin = super::trust::open_dir(&self.paths.trust_root, self.paths.owner, &self.paths.bin)
            .map_err(unsafe_prefix)?
            .ok_or_else(|| unsafe_prefix(format!("{} does not exist", self.paths.bin.display())))?;
        bin.open_checked(EXE.as_ref(), self.paths.owner)
            .map_err(unsafe_prefix)?
            .ok_or_else(|| {
                unsafe_prefix(format!("{} does not exist", self.paths.exe().display()))
            })?;
        bin.open_checked(PREV.as_ref(), self.paths.owner)
            .map_err(unsafe_prefix)?;
        Ok(bin)
    }

    /// REQ: OPS-903 (design 4.5) — counts this request, `fsync`ed, before it is looked at
    /// further; then `rate_limited` when one came within 60 s or 30 within 24 hours.
    pub(crate) fn count_request(&self, st: &State) -> Result<(), Refusal> {
        let _guard = st.count_lock()?;
        let mut c = st.counters()?;
        let now = self.clock.now();
        clamp(&mut c.requests, &now);
        clamp(&mut c.jobs, &now);
        c.requests.retain(|s| s.age(&now) < DAY);
        let recent = c.requests.iter().any(|s| s.age(&now) < REQUEST_GAP);
        let full = c.requests.len() >= REQUESTS_PER_DAY;
        c.requests.push(now);
        let keep = c.requests.len().saturating_sub(REQUESTS_PER_DAY + 1);
        c.requests.drain(..keep);
        c.version = STATE_VERSION;
        st.write_counters(&c)?;
        if recent {
            return Err(Refusal::new(
                Code::RateLimited,
                "an install request came less than a minute ago",
            ));
        }
        if full {
            return Err(Refusal::new(
                Code::RateLimited,
                "30 install requests came within 24 hours",
            ));
        }
        Ok(())
    }

    /// REQ: OPS-903 (design 4.5) — 6 jobs in 24 hours, 10 minutes apart.
    fn check_job_limit(&self, c: &Counters) -> Result<(), Refusal> {
        let now = self.clock.now();
        let recent: Vec<&Stamp> = c.jobs.iter().filter(|s| s.age(&now) < DAY).collect();
        if recent.iter().any(|s| s.age(&now) < JOB_GAP) {
            return Err(Refusal::new(
                Code::RateLimited,
                "the last update job started less than 10 minutes ago",
            ));
        }
        if recent.len() >= JOBS_PER_DAY {
            return Err(Refusal::new(
                Code::RateLimited,
                "6 update jobs started within 24 hours",
            ));
        }
        Ok(())
    }

    fn count_job(&self, st: &State) -> Result<(), Refusal> {
        let _guard = st.count_lock()?;
        let mut c = st.counters()?;
        let now = self.clock.now();
        c.jobs.retain(|s| s.age(&now) < DAY);
        c.jobs.push(now);
        let keep = c.jobs.len().saturating_sub(JOBS_PER_DAY + 1);
        c.jobs.drain(..keep);
        st.write_counters(&c)
    }

    /// REQ: OPS-903 — an `install` request (ADR-1124 point 4): `Ok` once the new binary is in
    /// place and the unit restarted, the job in `waiting_ready`; every refusal leaves the binary
    /// as it was and asks no restart (what a dead holder left is only undone or closed here,
    /// never finished, [`Self::settle_dead`]).
    pub(crate) fn install(&self, expect: &str) -> Result<Accepted, Refusal> {
        let st = State::open(&self.paths)?;
        self.count_request(&st)?;
        let lock = st.lock(Duration::ZERO)?;
        let out = self.install_locked(&st, expect);
        if let Err(r) = &out
            && r.code != Code::Interrupted
        {
            self.note_refusal(&st, r);
        }
        drop(lock);
        out
    }

    /// REQ: OPS-903, OPS-004 (design 4.7, recovery; ADR-1125 point 11) — under the lock, what a
    /// dead holder left that the recovery units never see (they run only while the job marker
    /// `private/swapped` exists, design 4.1). Every step of an `install` and of a `self-update`
    /// holds the lock to its end, so whatever the next lock holder finds open has no live
    /// holder:
    /// - a helper job before its swap (`downloading`, `verifying`) is closed `failed`
    ///   (`interrupted`) and its staged file removed;
    /// - a helper job in its swap with no marker (it died after linking or renaming
    ///   `wrendns.prev`, before the marker) has not put the new binary in place: while the binary
    ///   is still the journal's "from", the swap is undone and the job closed `failed`
    ///   (`interrupted`); a binary that is already the "to" gets the marker, so the recovery
    ///   units run the restart and the start check;
    /// - an open `cli` entry is settled by the hashes and closed: with `finish` (root's own
    ///   commands) a swap whose staged file is whole may be completed; without it (the node's
    ///   `install`, ADR-1125 point 11, the maintainer's decision of 2026-11-30) the swap is undone
    ///   while the binary is the "from" and the entry only closed once it is the "to", so a
    ///   request from the node never completes a swap;
    /// - a job marker with no open job is removed.
    ///
    /// So a helper or a `self-update` killed at any step never leaves every later install
    /// `busy`, nor `self-update` refused.
    pub(crate) fn settle_dead(&self, st: &State, finish: bool) -> Result<(), Refusal> {
        let Some(mut job) = st.journal()?.open_job().cloned() else {
            if st.swapped() {
                st.set_swapped(false)?;
            }
            return Ok(());
        };
        if job.origin == Origin::Cli {
            let bin = self.bin_dir()?;
            self.recover_cli(st, &bin, &mut job, finish)?;
            return Ok(());
        }
        match job.state {
            JobState::Downloading | JobState::Verifying => {
                if let Ok(bin) = self.bin_dir() {
                    let _ = bin.unlink(STAGED);
                }
                self.close(
                    st,
                    &mut job,
                    JobState::Failed,
                    Some(Code::Interrupted),
                    "the job stopped before the swap",
                )
            }
            JobState::Installing if job.phase == Phase::Install && !st.swapped() => {
                self.settle_unmarked_swap(st, &mut job)
            }
            _ => Ok(()),
        }
    }

    /// A helper job that died in its swap before the job marker: undone while the binary is
    /// the journal's "from"; handed to the recovery units (the marker set, the timer started)
    /// once it is the "to"; left as it is, for `restore_mismatch`, when it is neither.
    fn settle_unmarked_swap(&self, st: &State, job: &mut Job) -> Result<(), Refusal> {
        let bin = self.bin_dir()?;
        let exe = hash_of(&bin, EXE);
        if exe.is_some() && exe == job.from_sha256 {
            let _ = bin.unlink(STAGED);
            let _ = bin.unlink(PREV_TMP);
            return self.close(
                st,
                job,
                JobState::Failed,
                Some(Code::Interrupted),
                "the job stopped in its swap before the new binary was in place: undone, the binary did not change",
            );
        }
        if exe.is_some() && exe == job.to_sha256 {
            st.set_swapped(true)?;
            if let Err(e) = self.systemd.start(RECOVER_TIMER) {
                warn!("the recovery timer did not start: {e}");
            }
        }
        Ok(())
    }

    /// `$PREFIX/bin` through the trust walk.
    pub(crate) fn bin_dir(&self) -> Result<Dir, Refusal> {
        super::trust::open_dir(&self.paths.trust_root, self.paths.owner, &self.paths.bin)
            .map_err(|e| Refusal::new(Code::UnsafePrefix, e))?
            .ok_or_else(|| Refusal::new(Code::UnsafePrefix, "the binary's directory is gone"))
    }

    /// REQ: OPS-903 (design 4.3) — the stamp every check compares with is this process's, so
    /// this process must run the file at `$PREFIX/bin/wrendns` (same device and inode): an
    /// instance started from an older image, or from `wrendns.prev`, installs nothing.
    pub(super) fn check_running_image(&self, bin: &Dir) -> Result<(), Refusal> {
        let mismatch = || {
            Refusal::new(
                Code::UnitMismatch,
                format!(
                    "this process does not run {}: its version stamp is not the installed binary's",
                    self.paths.exe().display()
                ),
            )
        };
        let running = std::fs::File::open(&self.paths.running_exe).map_err(|_| mismatch())?;
        let installed = bin
            .open_checked(EXE.as_ref(), self.paths.owner)
            .map_err(|e| Refusal::new(Code::UnsafePrefix, e))?
            .ok_or_else(mismatch)?;
        match super::trust::same_file(&running, &installed) {
            Ok(true) => Ok(()),
            _ => Err(mismatch()),
        }
    }

    /// The checks before the network, in the design's order (4.5 step 1 and 2).
    fn precheck(&self, st: &State) -> Result<(Inputs, Dir), Refusal> {
        // REQ: OPS-903 (ADR-1125 point 11) — a request from the node never completes a swap.
        self.settle_dead(st, false)?;
        let journal = st.journal()?;
        st.probation()?;
        let counters = st.counters()?;
        if journal.open_job().is_some() || st.swapped() {
            return Err(Refusal::new(
                Code::Busy,
                "an update job is open on this node",
            ));
        }
        if st.marker_set() {
            return Err(Refusal::new(
                Code::Disabled,
                "updates from the web UI are turned off by root (update-helper disable)",
            ));
        }
        if self.in_container {
            return Err(Refusal::new(
                Code::NotNative,
                "this binary runs in a container: update by pulling a newer image",
            ));
        }
        let props = self.unit_props()?;
        let inputs = self.inputs(st, &props)?;
        if inputs.switches.any() {
            return Err(Refusal::new(
                Code::Disabled,
                "updates from the web UI are turned off in the configuration or the unit",
            ));
        }
        let bin = self.check_prefix()?;
        self.check_running_image(&bin)?;
        // REQ: OPS-903 (design 4.5, 4.9) — `wrendns-upd` checked at every install.
        self.check_user()?;
        // REQ: OPS-903 (ADR-1125 point 17h) — a host without the unified cgroup hierarchy
        // cannot prove the fetch left no process: refused here, before the job is counted and
        // before any request, with a sentence that names the cause.
        self.fetch.ready().map_err(|why| {
            Refusal::new(
                Code::NotNative,
                format!(
                    "this host has no cgroup v2 (unified hierarchy) for the helper, which it needs to prove a download left no process: updates from the web UI are not available here (sudo wrendns self-update works): {why}"
                ),
            )
        })?;
        if st.units() < self.build.units {
            return Err(Refusal::new(
                Code::UnitsOutdated,
                "the installed helper units are older than this binary's: run sudo wrendns update-helper install",
            ));
        }
        self.check_job_limit(&counters)?;
        self.stamp()?;
        Ok((inputs, bin))
    }

    fn install_locked(&self, st: &State, expect: &str) -> Result<Accepted, Refusal> {
        let (inputs, bin) = self.precheck(st)?;
        let from_sha = hash_of(&bin, EXE)
            .ok_or_else(|| Refusal::new(Code::UnsafePrefix, "the binary cannot be read"))?;
        let now = self.clock.now();
        let mut job = Job {
            id: job_id()?,
            origin: Origin::Helper,
            state: JobState::Downloading,
            phase: Phase::Install,
            code: None,
            sentence: String::new(),
            from_version: self.build.version.clone(),
            from_commit: self.build.commit.clone(),
            to_version: None,
            to_commit: None,
            from_sha256: Some(from_sha),
            to_sha256: None,
            index: Some(redact_url(&inputs.index_url)),
            index_date: None,
            started: now.clone(),
            ended: None,
            restart: None,
            helper_restarts: Vec::new(),
            ready: false,
            start_check_boots: vec![now.boot_id.clone()],
        };
        // REQ: OPS-903 (design 4.5 step 2) — the job is counted before its intent is
        // written, so a failed count leaves no open job behind.
        self.count_job(st)?;
        match self.run_job(st, &bin, &inputs, expect, &mut job) {
            Ok(a) => Ok(a),
            Err(r) => self.abandon(st, &bin, &mut job, r),
        }
    }

    /// The job from its intent to the restart; every error goes through [`Self::abandon`].
    fn run_job(
        &self,
        st: &State,
        bin: &Dir,
        inputs: &Inputs,
        expect: &str,
        job: &mut Job,
    ) -> Result<Accepted, Refusal> {
        st.write_journal(&Journal {
            version: STATE_VERSION,
            job: Some(job.clone()),
        })?;
        self.publish(st, Some(job), None, Some(inputs), None);
        info!(job = %job.id, index = %redact_url(&inputs.index_url), "update job started");
        let staged = self.fetch_and_stage(st, bin, inputs, expect, job)?;
        self.swap_and_restart(st, bin, job, &staged)
    }

    /// REQ: OPS-903 (design 4.6, "every refusal leaves the binary as it was") — an error after
    /// the job's intent: while the binary is still the journal's "from", the staged files and
    /// the job marker are removed and the job closed (`refused` before the swap began,
    /// `failed` after), so no open job is left; once the binary is the "to", the job goes on
    /// to the restart and the start check, as the swap did happen. With neither, the job stays
    /// open for recovery, which reports `restore_mismatch`.
    fn abandon(
        &self,
        st: &State,
        bin: &Dir,
        job: &mut Job,
        r: Refusal,
    ) -> Result<Accepted, Refusal> {
        if r.code == Code::Interrupted {
            // A simulated crash: nothing more runs, as after a real one.
            return Err(r);
        }
        let exe = hash_of(bin, EXE);
        if exe.is_some() && exe == job.to_sha256 && job.to_sha256 != job.from_sha256 {
            warn!(job = %job.id, "the swap reported an error after the binary changed ({r}): the job goes on");
            if let Err(e) = st.set_swapped(true) {
                warn!("the job marker was not written: {e}");
            }
            self.restart_service(st, job)?;
            return Ok(Accepted {
                job: job.id.clone(),
            });
        }
        if exe.is_some() && exe == job.from_sha256 {
            let _ = bin.unlink(STAGED);
            let _ = bin.unlink(PREV_TMP);
            let state = if matches!(job.state, JobState::Downloading | JobState::Verifying) {
                JobState::Refused
            } else {
                JobState::Failed
            };
            if let Err(e) = self.close(st, job, state, Some(r.code), &r.sentence) {
                warn!(job = %job.id, "the refused job could not be closed: {e}");
            }
            return Err(r);
        }
        warn!(job = %job.id, "the binary is neither the job's from nor its to ({r}): left for recovery");
        Err(r)
    }

    fn get(&self, url: &str, max: u64, deadline: Instant) -> Result<Vec<u8>, FetchError> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(FetchError::TimedOut);
        }
        self.fetch.get(url, max, left)
    }

    fn fetch_failed(&self, what: &str, url: &str, e: &FetchError) -> Refusal {
        let why = match e {
            FetchError::TooLarge => "it is larger than its limit".to_owned(),
            FetchError::TimedOut => {
                format!("it did not arrive within {} s", self.limits.fetch.as_secs())
            }
            // The client's message may quote what a server sent (a redirect's `Location`):
            // `Refusal::new` cuts the sentence to `SENTENCE_MAX` and drops control characters.
            FetchError::Failed(m) => m.clone(),
        };
        Refusal::new(
            Code::FetchFailed,
            format!(
                "{what} from {} could not be fetched: {why}",
                redact_url(url)
            ),
        )
    }

    /// REQ: OPS-903 (design 4.5 step 3) — the index's checks, after its signature.
    fn check_index(&self, index: &Index, expect: &str, units: u32) -> Result<(), Refusal> {
        let r = |c: Code, s: &str| Refusal::new(c, s);
        if index.channel != self.build.channel {
            return Err(r(
                Code::ChannelMismatch,
                &format!("the index is for the {} channel", index.channel),
            ));
        }
        let stamp = self.stamp()?;
        let to = Version::parse(&index.version)
            .ok_or_else(|| r(Code::BadVersion, "the index's version does not parse"))?;
        if to == stamp {
            return Err(r(Code::NotNewer, "this node is up to date"));
        }
        if to < stamp {
            return Err(r(
                Code::NotNewer,
                "the index's release is older than this binary",
            ));
        }
        if index.version != expect {
            return Err(r(
                Code::IndexMoved,
                &format!("the index now offers {}", index.version),
            ));
        }
        if let Some(from) = &index.upgrade_from {
            let from = Version::parse(from)
                .ok_or_else(|| r(Code::BadVersion, "the index's upgrade_from does not parse"))?;
            if stamp < from {
                return Err(r(
                    Code::TooOld,
                    &format!(
                        "this release upgrades only from {} or later",
                        index.upgrade_from.as_deref().unwrap_or("")
                    ),
                ));
            }
        }
        if index.units() > units {
            return Err(r(
                Code::UnitsOutdated,
                "the release needs newer helper units: run sudo wrendns update-helper install",
            ));
        }
        if index.asset(&self.build.target).is_none() {
            return Err(r(
                Code::NoAsset,
                &format!("the release has no binary for {}", self.build.target),
            ));
        }
        Ok(())
    }

    fn fetch_and_stage(
        &self,
        st: &State,
        bin: &Dir,
        inputs: &Inputs,
        expect: &str,
        job: &mut Job,
    ) -> Result<Staged, Refusal> {
        let deadline = Instant::now() + self.limits.fetch;
        let url = &inputs.index_url;
        let bytes = self
            .get(url, self.limits.index_max, deadline)
            .map_err(|e| self.fetch_failed("the release index", url, &e))?;
        let sig_url = format!("{url}.minisig");
        let sig = self
            .get(&sig_url, self.limits.sig_max, deadline)
            .map_err(|e| self.fetch_failed("the index's signature", url, &e))?;
        let index = verified(&self.build.key, &bytes, &sig)?;
        job.state = JobState::Verifying;
        job.index_date = Some(index.date.clone());
        self.publish(st, Some(job), None, None, None);
        self.check_index(&index, expect, st.units())?;
        let Some(asset) = index.asset(&self.build.target).cloned() else {
            return Err(Refusal::new(
                Code::NoAsset,
                "the release has no binary for this node",
            ));
        };
        // REQ: OPS-903 (design 4.6 step 2; ADR-1125 point 15h) — the asset written to
        // `.wrendns.new` as it arrives, hashed as written, never held whole in root's memory.
        let mut staging = Staging::new(bin, |len| self.job_space(len));
        let left = deadline.saturating_duration_since(Instant::now());
        let fetched = if left.is_zero() {
            Err(StreamError::Fetch(FetchError::TimedOut))
        } else {
            self.fetch.get_into(
                &sibling(url, &asset.name),
                self.limits.asset_max,
                left,
                &mut staging,
            )
        };
        match fetched {
            Ok(()) => {}
            Err(StreamError::Fetch(FetchError::TooLarge)) => {
                return Err(Refusal::new(
                    Code::TooLarge,
                    format!(
                        "{} is larger than {} bytes",
                        asset.name, self.limits.asset_max
                    ),
                ));
            }
            Err(StreamError::Fetch(e)) => return Err(self.fetch_failed(&asset.name, url, &e)),
            Err(StreamError::Sink(r)) => return Err(r),
        }
        // REQ: OPS-903 (design 4.9) — no process of the fetch's user is left alive when the
        // test child starts; one that survives refuses the install.
        self.fetch.sweep().map_err(|why| {
            Refusal::new(
                Code::FetchFailed,
                format!("the fetch left a process that could not be stopped: {why}"),
            )
        })?;
        let to_sha = staging.finish(&asset.sha256)?;
        self.test_staged(bin, Some((&index.version, &index.commit)))?;
        Ok(Staged { index, to_sha })
    }

    /// REQ: OPS-903 (design 4.5 step 4) — the free space a helper job needs beside the binary:
    /// twice the asset's size plus the margin.
    pub(crate) fn job_space(&self, len: u64) -> u64 {
        len.saturating_mul(2)
            .saturating_add(self.limits.space_margin)
    }

    /// REQ: OPS-903, OPS-004 (design 4.6 step 2; ADR-1125 point 7) — `no_space` when less than
    /// `need` bytes are free beside the binary (a helper job's [`Self::job_space`]; one binary's
    /// size for `self-update`, as before), then `.wrendns.new` made new after an unlink
    /// (`O_CREAT|O_EXCL|O_NOFOLLOW`, `0600`), the bytes written are the bytes hashed, the hash
    /// checked (`bad_hash`), and the same descriptor `fsync`ed and made `0755`.
    pub(crate) fn stage(bin: &Dir, data: &[u8], want: &str, need: u64) -> Result<String, Refusal> {
        let free = bin
            .free_space()
            .map_err(|e| Refusal::new(Code::NoSpace, format!("free space unknown: {e}")))?;
        if free < need {
            return Err(Refusal::new(
                Code::NoSpace,
                format!("{free} bytes free beside the binary, {need} needed"),
            ));
        }
        let io = |e: std::io::Error| Refusal::new(Code::NoSpace, format!("staging failed: {e}"));
        let got = sha256_hex(data);
        if got != want.to_ascii_lowercase() {
            return Err(Refusal::new(
                Code::BadHash,
                "the downloaded binary's SHA-256 is not the signed one: not installed",
            ));
        }
        let mut f = bin.create_new(STAGED, 0o600).map_err(io)?;
        f.write_all(data).map_err(io)?;
        f.sync_all().map_err(io)?;
        {
            use std::os::unix::fs::PermissionsExt as _;
            f.set_permissions(std::fs::Permissions::from_mode(0o755))
                .map_err(io)?;
        }
        drop(f);
        Ok(got)
    }

    /// REQ: OPS-903, OPS-004 (design 4.6 step 3) — the test run: `wont_run` when it fails or
    /// exceeds its time, `version_mismatch` when it does not report the index's version and
    /// commit. The staged file is removed on either. Returns the version and commit the staged
    /// binary reported, when they are plain ([`super::testrun::recorded`]; root's own installs
    /// keep them as the journal's "to", ADR-1125 point 30b).
    pub(crate) fn test_staged(
        &self,
        bin: &Dir,
        expect: Option<(&str, &str)>,
    ) -> Result<Option<(String, String)>, Refusal> {
        let staged = bin.path().join(STAGED);
        let out = match self.test_run.version(&staged, self.limits.test_run) {
            Ok(o) => o,
            Err(e) => {
                let _ = bin.unlink(STAGED);
                return Err(Refusal::new(
                    Code::WontRun,
                    format!(
                        "the downloaded binary doesn't run on this system ({e}): not installed"
                    ),
                ));
            }
        };
        if let Some((version, commit)) = expect
            && !super::testrun::matches(&out, version, commit)
        {
            let _ = bin.unlink(STAGED);
            return Err(Refusal::new(
                Code::VersionMismatch,
                "the downloaded binary does not report the index's version and commit",
            ));
        }
        Ok(super::testrun::recorded(&out))
    }

    /// REQ: OPS-903 (design 4.6 step 4) — the swap: the running binary linked (or copied) to
    /// `.wrendns.prev.tmp`, renamed over `wrendns.prev`; the job marker; `.wrendns.new` renamed
    /// over `wrendns`; the directory `fsync`ed. Each step is one rename.
    pub(crate) fn swap(&self, st: &State, bin: &Dir) -> Result<(), Refusal> {
        let io = |e: std::io::Error| {
            Refusal::new(Code::StateUnwritable, format!("the swap failed: {e}"))
        };
        bin.unlink(PREV_TMP).map_err(io)?;
        if bin.link(EXE, PREV_TMP).is_err() {
            bin.copy_new(EXE, PREV_TMP, 0o755).map_err(io)?;
        }
        bin.sync().map_err(io)?;
        if self.crashes_after(SwapStep::PrevLinked) {
            return Err(crashed());
        }
        bin.rename(PREV_TMP, PREV).map_err(io)?;
        // After a restore `wrendns` and `wrendns.prev` are one file, and rename(2) between two
        // names of one file does nothing: the temporary name would stay beside the binary.
        bin.unlink(PREV_TMP).map_err(io)?;
        bin.sync().map_err(io)?;
        if self.crashes_after(SwapStep::PrevRenamed) {
            return Err(crashed());
        }
        st.set_swapped(true)?;
        if self.crashes_after(SwapStep::Marked) {
            return Err(crashed());
        }
        bin.rename(STAGED, EXE).map_err(io)?;
        bin.sync().map_err(io)?;
        if self.crashes_after(SwapStep::Renamed) {
            return Err(crashed());
        }
        Ok(())
    }

    fn swap_and_restart(
        &self,
        st: &State,
        bin: &Dir,
        job: &mut Job,
        staged: &Staged,
    ) -> Result<Accepted, Refusal> {
        job.state = JobState::Installing;
        job.to_version = Some(staged.index.version.clone());
        job.to_commit = Some(staged.index.commit.clone());
        job.to_sha256 = Some(staged.to_sha.clone());
        st.write_journal(&Journal {
            version: STATE_VERSION,
            job: Some(job.clone()),
        })?;
        self.publish(st, Some(job), None, None, None);
        // Started before the swap, so an error or a crash anywhere in it is recovered (the
        // timer's condition on the job marker keeps it a no-op until the marker exists).
        if let Err(e) = self.systemd.start(RECOVER_TIMER) {
            warn!("the recovery timer did not start: {e}");
        }
        self.swap(st, bin)?;
        self.restart_service(st, job)?;
        Ok(Accepted {
            job: job.id.clone(),
        })
    }

    /// REQ: OPS-903 (design 4.6 step 5) — `systemctl restart wrendns.service`, then the unit's
    /// `NRestarts`, start time and `MainPID` in the journal (a helper restart the judgment does
    /// not count), and `waiting_ready`. The main process before the restart is recorded too, and
    /// a restart that returned an error or passed its limit, or after which the unit shows that
    /// same process, is marked failed: the start check then fails (`start_failed`, ADR-1125
    /// point 10), so the old process can never pass it for a release that never ran.
    pub(crate) fn restart_service(&self, st: &State, job: &mut Job) -> Result<(), Refusal> {
        let before = super::systemd::main_process(self.systemd, SERVICE).ok();
        // REQ: OPS-903 (ADR-1125 point 15) — with no readable view before the restart, the
        // boot-time clock just before it stands in: a main process that started earlier is the
        // old one.
        let before_ms = before.is_none().then(|| self.clock.now().boottime_ms);
        let restarted = self.systemd.restart(SERVICE);
        if let Err(e) = &restarted {
            warn!("systemctl restart wrendns.service failed: {e}");
        }
        let now = self.clock.now();
        let seen = unit_state(self.systemd, SERVICE).ok();
        let unchanged = before.is_some_and(|(pid, start)| {
            seen.as_ref()
                .is_some_and(|u| u.main_pid == pid && u.start_mono == start)
        });
        let us = seen.unwrap_or(super::systemd::UnitState {
            active: "unknown".into(),
            nrestarts: u64::MAX,
            start_mono: u64::MAX,
            main_pid: 0,
        });
        let r = Restart {
            nrestarts: us.nrestarts,
            start_mono: us.start_mono,
            main_pid: us.main_pid,
            at: now.clone(),
            before,
            failed: restarted.is_err() || unchanged,
            at_boot: false,
            before_ms,
        };
        job.restart = Some(r.clone());
        job.helper_restarts.push(r);
        job.ready = false;
        job.state = JobState::WaitingReady;
        if !job.start_check_boots.contains(&now.boot_id) {
            job.start_check_boots.push(now.boot_id);
        }
        st.write_journal(&Journal {
            version: STATE_VERSION,
            job: Some(job.clone()),
        })?;
        self.publish(st, Some(job), None, None, None);
        Ok(())
    }

    /// Ends a job in a terminal state, then removes the probation record and the job marker.
    /// A journal that cannot be written is `state_unwritable` and nothing else is removed, so
    /// the job stays open with its record (recovery and the next verb see it as it was). Once
    /// the journal says the job ended, the job has ended: a probation record or a marker that
    /// cannot be removed is logged, not answered as a failure (the next lock holder and the
    /// recovery unit remove a marker with no open job, [`Self::settle_dead`]).
    pub(crate) fn close(
        &self,
        st: &State,
        job: &mut Job,
        state: JobState,
        code: Option<Code>,
        sentence: &str,
    ) -> Result<(), Refusal> {
        let mut ended = job.clone();
        ended.state = state;
        ended.code = code;
        sentence.clone_into(&mut ended.sentence);
        ended.ended = Some(self.clock.now());
        st.write_journal(&Journal {
            version: STATE_VERSION,
            job: Some(ended.clone()),
        })?;
        *job = ended;
        if let Err(e) = st.clear_probation() {
            warn!(job = %job.id, "the ended job's probation record was not removed: {e}");
        }
        if let Err(e) = st.set_swapped(false) {
            warn!(job = %job.id, "the ended job's marker was not removed: {e}");
        }
        self.publish(st, Some(job), None, None, None);
        info!(job = %job.id, state = state.as_str(), code = code.map_or("", Code::as_str), "update job ended");
        Ok(())
    }

    /// Writes `status.json`: the job, the probation's end, the switches and the index as last
    /// known, and the last refusal.
    pub(crate) fn publish(
        &self,
        st: &State,
        job: Option<&Job>,
        probation: Option<&Probation>,
        inputs: Option<&Inputs>,
        refusal: Option<&Refusal>,
    ) {
        let prev = st.status();
        let probation = probation.cloned().or_else(|| st.probation().ok().flatten());
        let summary = job.map(|j| JobSummary {
            id: j.id.clone(),
            verb: "install".into(),
            origin: j.origin,
            state: j.state,
            code: j.code,
            sentence: j.sentence.clone(),
            from_version: j.from_version.clone(),
            from_commit: j.from_commit.clone(),
            to_version: j.to_version.clone(),
            to_commit: j.to_commit.clone(),
            started: j.started.wall,
            ended: j.ended.as_ref().map(|s| s.wall),
            probation_until: probation
                .as_ref()
                .filter(|p| p.job == j.id && j.state == JobState::Probation)
                .map(|p| p.start.wall + p.until_secs),
        });
        let s = StatusFile {
            version: STATE_VERSION,
            helper_version: self.build.version.clone(),
            units: st.units(),
            // REQ: OPS-904 (T43.3) — the root marker is read live, so `update-helper disable`
            // and `enable` show at once even when the other switches cannot be read again.
            switches: Switches {
                marker: st.marker_set(),
                ..inputs.map_or_else(
                    || prev.as_ref().map_or(Switches::default(), |p| p.switches),
                    |i| i.switches,
                )
            },
            index: inputs
                .map(|i| redact_url(&i.index_url))
                .or_else(|| job.and_then(|j| j.index.clone()))
                .or_else(|| prev.as_ref().and_then(|p| p.index.clone())),
            index_date: job
                .and_then(|j| j.index_date.clone())
                .or_else(|| prev.as_ref().and_then(|p| p.index_date.clone())),
            job: summary.or_else(|| prev.as_ref().and_then(|p| p.job.clone())),
            last_refusal: refusal
                .map(|r| RefusalSummary {
                    code: r.code,
                    sentence: r.sentence.clone(),
                    at: self.clock.now().wall,
                })
                .or_else(|| prev.and_then(|p| p.last_refusal)),
        };
        if let Err(e) = st.write_status(&s) {
            warn!("status.json not written: {e}");
        }
    }

    fn note_refusal(&self, st: &State, r: &Refusal) {
        self.publish(st, None, None, None, Some(r));
        info!(
            code = r.code.as_str(),
            "update request refused: {}", r.sentence
        );
    }
}

/// REQ: OPS-903 (design 4.6 step 2; ADR-1125 point 15h) — the asset written to `.wrendns.new`
/// as it arrives: at its length, `no_space` when less than `need(len)` is free beside the
/// binary, then the file made new after an unlink (`O_CREAT|O_EXCL|O_NOFOLLOW`, `0600`); each
/// piece written is the piece hashed, never more than the length announced; at the end the
/// length must be whole and the hash the signed one (`bad_hash`), and the same descriptor is
/// `fsync`ed and made `0755`. Root holds one piece at a time, never the whole asset. On any
/// refusal the caller removes `.wrendns.new` (`abandon`).
pub(crate) struct Staging<'a, F: Fn(u64) -> u64> {
    bin: &'a Dir,
    need: F,
    file: Option<std::fs::File>,
    hash: ring::digest::Context,
    len: u64,
    written: u64,
}

impl<'a, F: Fn(u64) -> u64> Staging<'a, F> {
    pub(crate) fn new(bin: &'a Dir, need: F) -> Self {
        Self {
            bin,
            need,
            file: None,
            hash: ring::digest::Context::new(&ring::digest::SHA256),
            len: 0,
            written: 0,
        }
    }

    /// The staged file's hash once it is whole and the signed one, `fsync`ed and made `0755`.
    pub(crate) fn finish(self, want: &str) -> Result<String, Refusal> {
        let io = |e: std::io::Error| Refusal::new(Code::NoSpace, format!("staging failed: {e}"));
        let Some(f) = self.file else {
            return Err(Refusal::new(Code::FetchFailed, "the binary did not arrive"));
        };
        if self.written != self.len {
            return Err(Refusal::new(
                Code::FetchFailed,
                "the binary arrived cut short",
            ));
        }
        let got = self
            .hash
            .finish()
            .as_ref()
            .iter()
            .fold(String::with_capacity(64), |mut s, b| {
                use std::fmt::Write as _;
                let _ = write!(s, "{b:02x}");
                s
            });
        if got != want.to_ascii_lowercase() {
            return Err(Refusal::new(
                Code::BadHash,
                "the downloaded binary's SHA-256 is not the signed one: not installed",
            ));
        }
        f.sync_all().map_err(io)?;
        {
            use std::os::unix::fs::PermissionsExt as _;
            f.set_permissions(std::fs::Permissions::from_mode(0o755))
                .map_err(io)?;
        }
        Ok(got)
    }
}

impl<F: Fn(u64) -> u64> super::Sink for Staging<'_, F> {
    fn length(&mut self, len: u64) -> Result<(), Refusal> {
        if self.file.is_some() {
            return Err(Refusal::new(
                Code::FetchFailed,
                "the binary's length was given twice",
            ));
        }
        let need = (self.need)(len);
        let free = self
            .bin
            .free_space()
            .map_err(|e| Refusal::new(Code::NoSpace, format!("free space unknown: {e}")))?;
        if free < need {
            return Err(Refusal::new(
                Code::NoSpace,
                format!("{free} bytes free beside the binary, {need} needed"),
            ));
        }
        let f = self
            .bin
            .create_new(STAGED, 0o600)
            .map_err(|e| Refusal::new(Code::NoSpace, format!("staging failed: {e}")))?;
        self.file = Some(f);
        self.len = len;
        Ok(())
    }

    fn write(&mut self, piece: &[u8]) -> Result<(), Refusal> {
        let Some(f) = self.file.as_mut() else {
            return Err(Refusal::new(
                Code::FetchFailed,
                "the binary came with no length",
            ));
        };
        let after = self.written.saturating_add(piece.len() as u64);
        if after > self.len {
            return Err(Refusal::new(
                Code::FetchFailed,
                "the binary is longer than its length",
            ));
        }
        f.write_all(piece)
            .map_err(|e| Refusal::new(Code::NoSpace, format!("staging failed: {e}")))?;
        self.hash.update(piece);
        self.written = after;
        Ok(())
    }
}
