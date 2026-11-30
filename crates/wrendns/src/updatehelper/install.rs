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
    REQUESTS_PER_DAY, Refusal, SERVICE, STATE_VERSION, SwapStep, redact_url, sha256_hex,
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

/// Removes a user part of the index URL from a message that might quote it.
fn scrub(msg: &str, url: &str) -> String {
    match super::userinfo(url) {
        Some(u) => msg.replace(u, "…"),
        None => msg.to_owned(),
    }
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
    /// as it was and asks no restart.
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

    /// The checks before the network, in the design's order (4.5 step 1 and 2).
    fn precheck(&self, st: &State) -> Result<(Inputs, Dir), Refusal> {
        let journal = st.journal()?;
        st.probation()?;
        let counters = st.counters()?;
        if journal.open_job().is_some() || st.swapped() {
            return Err(Refusal::new(
                Code::Busy,
                "an update job is open on this node",
            ));
        }
        if self.marker_set() {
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
        let inputs = self.inputs(&props)?;
        if inputs.switches.any() {
            return Err(Refusal::new(
                Code::Disabled,
                "updates from the web UI are turned off in the configuration or the unit",
            ));
        }
        let bin = self.check_prefix()?;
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
        let from_sha = bin
            .open_read(EXE)
            .ok()
            .flatten()
            .and_then(|f| super::trust::hash_file(f).ok())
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
        st.write_journal(&Journal {
            version: STATE_VERSION,
            job: Some(job.clone()),
        })?;
        self.count_job(st)?;
        self.publish(st, Some(&job), None, Some(&inputs), None);
        info!(job = %job.id, index = %redact_url(&inputs.index_url), "update job started");
        match self.fetch_and_stage(st, &bin, &inputs, expect, &mut job) {
            Ok(staged) => self.swap_and_restart(st, &bin, &mut job, &staged),
            Err(r) => {
                let _ = bin.unlink(STAGED);
                self.close(st, &mut job, JobState::Refused, Some(r.code), &r.sentence);
                Err(r)
            }
        }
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
            FetchError::Failed(m) => scrub(m, url),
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
        let data = match self.get(&sibling(url, &asset.name), self.limits.asset_max, deadline) {
            Ok(d) => d,
            Err(FetchError::TooLarge) => {
                return Err(Refusal::new(
                    Code::TooLarge,
                    format!(
                        "{} is larger than {} bytes",
                        asset.name, self.limits.asset_max
                    ),
                ));
            }
            Err(e) => return Err(self.fetch_failed(&asset.name, url, &e)),
        };
        let to_sha = self.stage(bin, &data, &asset.sha256)?;
        self.test_staged(bin, Some((&index.version, &index.commit)))?;
        Ok(Staged { index, to_sha })
    }

    /// REQ: OPS-903 (design 4.6 step 2) — `no_space`, then `.wrendns.new` made new after an
    /// unlink (`O_CREAT|O_EXCL|O_NOFOLLOW`, `0600`), the bytes written are the bytes hashed, the
    /// hash checked (`bad_hash`), and the same descriptor `fsync`ed and made `0755`.
    pub(crate) fn stage(&self, bin: &Dir, data: &[u8], want: &str) -> Result<String, Refusal> {
        let free = bin
            .free_space()
            .map_err(|e| Refusal::new(Code::NoSpace, format!("free space unknown: {e}")))?;
        let need = (data.len() as u64)
            .saturating_mul(2)
            .saturating_add(self.limits.space_margin);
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
    /// commit. The staged file is removed on either.
    pub(crate) fn test_staged(
        &self,
        bin: &Dir,
        expect: Option<(&str, &str)>,
    ) -> Result<(), Refusal> {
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
        Ok(())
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
        self.swap(st, bin)?;
        if let Err(e) = self.systemd.start(RECOVER_TIMER) {
            warn!("the recovery timer did not start: {e}");
        }
        self.restart_service(st, job)?;
        Ok(Accepted {
            job: job.id.clone(),
        })
    }

    /// REQ: OPS-903 (design 4.6 step 5) — `systemctl restart wrendns.service`, then the unit's
    /// `NRestarts`, start time and `MainPID` in the journal (a helper restart the judgment does
    /// not count), and `waiting_ready`.
    pub(crate) fn restart_service(&self, st: &State, job: &mut Job) -> Result<(), Refusal> {
        if let Err(e) = self.systemd.restart(SERVICE) {
            warn!("systemctl restart wrendns.service failed: {e}");
        }
        let now = self.clock.now();
        let us = unit_state(self.systemd, SERVICE).unwrap_or(super::systemd::UnitState {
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

    /// Ends a job in a terminal state, removes the job marker and the probation record.
    pub(crate) fn close(
        &self,
        st: &State,
        job: &mut Job,
        state: JobState,
        code: Option<Code>,
        sentence: &str,
    ) {
        job.state = state;
        job.code = code;
        sentence.clone_into(&mut job.sentence);
        job.ended = Some(self.clock.now());
        let _ = st.write_journal(&Journal {
            version: STATE_VERSION,
            job: Some(job.clone()),
        });
        let _ = st.clear_probation();
        let _ = st.set_swapped(false);
        self.publish(st, Some(job), None, None, None);
        info!(job = %job.id, state = state.as_str(), code = code.map_or("", Code::as_str), "update job ended");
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
            switches: inputs.map_or_else(
                || prev.as_ref().map_or(Switches::default(), |p| p.switches),
                |i| i.switches,
            ),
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
