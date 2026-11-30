// SPDX-License-Identifier: AGPL-3.0-or-later
//! The helper's state (REQ: OPS-903; ADR-1124 point 8, design 4.8): `status.json` (root `0644`,
//! the node reads it) and the `disabled` marker in `/var/lib/wrendns-update`; the lock, the
//! journal, the probation record, the rate counters, the installed units version and the job
//! marker `swapped` in `private/`, root `0700`. Each file is written to a new temporary name in
//! its directory, `fsync`ed and renamed; the journal's intent and the counters are written
//! before any action, or the helper refuses (`state_unwritable`). Every file carries a format
//! version; one this build does not know refuses installs (`state_unknown`).

use std::fs::File;
use std::io::Read as _;
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::clock::Stamp;
use super::trust::Dir;
use super::unitview::Switches;
use super::{Code, Paths, Refusal, STATE_VERSION};

const JOURNAL: &str = "journal.json";
const PROBATION: &str = "probation.json";
const COUNTERS: &str = "counters.json";
const UNITS: &str = "units";
const SWAPPED: &str = "swapped";
const LOCK: &str = "lock";
const COUNT_LOCK: &str = "count.lock";
const STATUS: &str = "status.json";
/// REQ: OPS-903 (ADR-1125 points 9 and 10) — the largest state file read back; a larger one
/// reads as `state_unknown`.
const STATE_MAX: u64 = 256 * 1024;

/// Who started a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Origin {
    /// A request on the helper's socket.
    Helper,
    /// Root's own `self-update`, `install.sh`'s `install-binary`, `--rollback`.
    Cli,
}

/// A job's state (ADR-1124 point 8): the last six are terminal, the first five mid-job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum JobState {
    Downloading,
    Verifying,
    Installing,
    WaitingReady,
    Probation,
    Committed,
    CommittedUnjudged,
    Restored,
    RestoreFailed,
    Refused,
    Failed,
}

impl JobState {
    pub(crate) fn terminal(self) -> bool {
        matches!(
            self,
            Self::Committed
                | Self::CommittedUnjudged
                | Self::Restored
                | Self::RestoreFailed
                | Self::Refused
                | Self::Failed
        )
    }
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Downloading => "downloading",
            Self::Verifying => "verifying",
            Self::Installing => "installing",
            Self::WaitingReady => "waiting_ready",
            Self::Probation => "probation",
            Self::Committed => "committed",
            Self::CommittedUnjudged => "committed_unjudged",
            Self::Restored => "restored",
            Self::RestoreFailed => "restore_failed",
            Self::Refused => "refused",
            Self::Failed => "failed",
        }
    }
}

/// Whether the binary in place is moving to the release or back to the previous one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Phase {
    #[default]
    Install,
    Restore,
}

/// The unit's counters after a restart, with when it was read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Restart {
    pub(crate) nrestarts: u64,
    pub(crate) start_mono: u64,
    pub(crate) main_pid: u32,
    pub(crate) at: Stamp,
    /// REQ: OPS-903 (ADR-1125 point 10) — the unit's `MainPID` and start time read just before
    /// the helper's `systemctl restart`, when they could be read: a later view that shows the
    /// same process means the restart did not happen (`start_failed`).
    #[serde(default)]
    pub(crate) before: Option<(u32, u64)>,
    /// REQ: OPS-903 (ADR-1125 point 10) — `systemctl restart` returned an error or passed its
    /// limit: the start check fails at once (`start_failed`).
    #[serde(default)]
    pub(crate) failed: bool,
    /// REQ: OPS-903 (ADR-1125 point 10) — taken by the recovery unit at a new boot, not after a
    /// restart: an unknown baseline is taken from the first view in which the unit is active,
    /// so the node's normal first start is not read as a restart.
    #[serde(default)]
    pub(crate) at_boot: bool,
    /// REQ: OPS-903 (T43.2; ADR-1125 point 15) — `CLOCK_BOOTTIME` (ms) just before the helper's
    /// `systemctl restart`, kept when the unit's main process could not be read then (`before`
    /// is `None`): a view whose main process started before it shows the restart did not
    /// happen (`start_failed`).
    #[serde(default)]
    pub(crate) before_ms: Option<u64>,
}

/// One job: what it moves from and to, with both binaries' hashes, and what happened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Job {
    pub(crate) id: String,
    pub(crate) origin: Origin,
    pub(crate) state: JobState,
    #[serde(default)]
    pub(crate) phase: Phase,
    pub(crate) code: Option<Code>,
    pub(crate) sentence: String,
    pub(crate) from_version: String,
    pub(crate) from_commit: String,
    pub(crate) to_version: Option<String>,
    pub(crate) to_commit: Option<String>,
    /// SHA-256 of the binary that ran, and of the one staged, recorded before the swap.
    pub(crate) from_sha256: Option<String>,
    pub(crate) to_sha256: Option<String>,
    /// The index, with no user information.
    pub(crate) index: Option<String>,
    pub(crate) index_date: Option<String>,
    pub(crate) started: Stamp,
    pub(crate) ended: Option<Stamp>,
    /// The unit after the last restart the helper made.
    pub(crate) restart: Option<Restart>,
    /// Every restart the helper made, so the judgment does not count them.
    #[serde(default)]
    pub(crate) helper_restarts: Vec<Restart>,
    /// The node's main process sent `ready` during `waiting_ready`.
    #[serde(default)]
    pub(crate) ready: bool,
    /// The boots at which a start check of this job began (design 4.7, reboots).
    #[serde(default)]
    pub(crate) start_check_boots: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Journal {
    pub(crate) version: u32,
    pub(crate) job: Option<Job>,
}

impl Default for Journal {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            job: None,
        }
    }
}

impl Journal {
    /// The job, while it is not terminal.
    pub(crate) fn open_job(&self) -> Option<&Job> {
        self.job.as_ref().filter(|j| !j.state.terminal())
    }
}

/// The probation record (design 4.6 step 7, 4.7): the baseline at the end of the start check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Probation {
    pub(crate) version: u32,
    pub(crate) job: String,
    pub(crate) baseline: Restart,
    /// When the start check passed.
    pub(crate) start: Stamp,
    /// The probation's length from `start` (90 minutes, `extend` up to 3 hours).
    pub(crate) until_secs: u64,
    /// Runs of the judgment in a row that could not read systemd's view (ADR-1125 point 10).
    #[serde(default)]
    pub(crate) unreadable: u32,
}

/// The rate counters (design 4.5): recent `install` requests and jobs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Counters {
    pub(crate) version: u32,
    pub(crate) requests: Vec<Stamp>,
    pub(crate) jobs: Vec<Stamp>,
}

impl Default for Counters {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            requests: Vec::new(),
            jobs: Vec::new(),
        }
    }
}

/// A job as `status.json` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct JobSummary {
    pub(crate) id: String,
    pub(crate) verb: String,
    pub(crate) origin: Origin,
    pub(crate) state: JobState,
    pub(crate) code: Option<Code>,
    pub(crate) sentence: String,
    pub(crate) from_version: String,
    pub(crate) from_commit: String,
    pub(crate) to_version: Option<String>,
    pub(crate) to_commit: Option<String>,
    pub(crate) started: u64,
    pub(crate) ended: Option<u64>,
    /// When the probation ends at the latest (wall time).
    pub(crate) probation_until: Option<u64>,
}

/// A refusal as `status.json` shows the last one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RefusalSummary {
    pub(crate) code: Code,
    pub(crate) sentence: String,
    pub(crate) at: u64,
}

/// `status.json` (design 4.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StatusFile {
    pub(crate) version: u32,
    pub(crate) helper_version: String,
    pub(crate) units: u32,
    pub(crate) switches: Switches,
    /// The index, with no user information.
    pub(crate) index: Option<String>,
    pub(crate) index_date: Option<String>,
    pub(crate) job: Option<JobSummary>,
    pub(crate) last_refusal: Option<RefusalSummary>,
}

/// The lock, held while it lives.
#[derive(Debug)]
pub(crate) struct Lock(File);

impl Lock {
    /// The locked file (tests: a copy of its descriptor stands for one a forked child holds).
    #[cfg(test)]
    pub(crate) fn file(&self) -> &File {
        &self.0
    }
}

impl Drop for Lock {
    /// REQ: OPS-903 (ADR-1125 point 17d) — released explicitly, not only by closing the
    /// descriptor: an `flock` belongs to the open file description, so a copy of the descriptor
    /// in a process forked from another thread between its `fork` and its `exec` (where
    /// `O_CLOEXEC` closes it) kept the lock after this one closed, and the next `install`, which
    /// does not wait for the lock, was `busy`. `LOCK_UN` releases it for every copy.
    fn drop(&mut self) {
        let _ = rustix::fs::flock(&self.0, rustix::fs::FlockOperation::Unlock);
    }
}

fn unwritable(e: impl std::fmt::Display) -> Refusal {
    Refusal::new(
        Code::StateUnwritable,
        format!("the helper's state cannot be written: {e}"),
    )
}

/// The opened, checked state directories.
#[derive(Debug)]
pub(crate) struct State {
    top: Dir,
    private: Dir,
}

impl State {
    /// REQ: OPS-903 — creates `/var/lib/wrendns-update` (`0755`) and `private/` (`0700`) where
    /// they are missing (`update-helper install`, T43.3, and `self-update`).
    pub(crate) fn allocate(paths: &Paths) -> std::io::Result<()> {
        use std::os::unix::fs::DirBuilderExt as _;
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true).mode(0o755).create(&paths.state)?;
        b.recursive(false).mode(0o700);
        match b.create(paths.private()) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => Err(e),
            _ => Ok(()),
        }
    }

    /// Opens the state through the trust walk: root's, not writable by others, and `private/`
    /// with no access for group or others. Anything else is `state_unwritable`.
    pub(crate) fn open(paths: &Paths) -> Result<Self, Refusal> {
        let top = super::trust::open_dir(&paths.trust_root, paths.owner, &paths.state)
            .map_err(unwritable)?
            .ok_or_else(|| unwritable("its directory does not exist"))?;
        let private = top
            .sub("private", paths.owner)
            .map_err(unwritable)?
            .ok_or_else(|| unwritable("private/ does not exist"))?;
        if private.mode().map_err(unwritable)? & 0o077 != 0 {
            return Err(unwritable("private/ is open to its group or others"));
        }
        Ok(Self { top, private })
    }

    fn take_lock(&self, name: &str, wait: Duration) -> Result<Lock, Refusal> {
        let f = self.private.open_lock(name).map_err(unwritable)?;
        let started = Instant::now();
        loop {
            match rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(Lock(f)),
                Err(rustix::io::Errno::WOULDBLOCK) if started.elapsed() < wait => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(rustix::io::Errno::WOULDBLOCK) => {
                    return Err(Refusal::new(Code::Busy, "another update action is running"));
                }
                Err(e) => return Err(unwritable(e)),
            }
        }
    }

    /// The helper's lock; `busy` when another instance holds it past `wait`.
    pub(crate) fn lock(&self, wait: Duration) -> Result<Lock, Refusal> {
        self.take_lock(LOCK, wait)
    }

    /// The counters' own short lock, so a request is counted even while a job holds the lock.
    pub(crate) fn count_lock(&self) -> Result<Lock, Refusal> {
        self.take_lock(COUNT_LOCK, Duration::from_secs(2))
    }

    fn read<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>, Refusal> {
        let unknown = |why: &str| Refusal::new(Code::StateUnknown, format!("private/{name} {why}"));
        let Some(f) = self.private.open_read(name).map_err(unwritable)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        f.take(STATE_MAX + 1)
            .read_to_end(&mut bytes)
            .map_err(unwritable)?;
        if bytes.len() as u64 > STATE_MAX {
            return Err(unknown("is larger than 256 KiB"));
        }
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| unknown("does not parse"))?;
        if value.get("version").and_then(serde_json::Value::as_u64)
            != Some(u64::from(STATE_VERSION))
        {
            return Err(unknown("has a format version this build does not know"));
        }
        serde_json::from_value(value)
            .map(Some)
            .map_err(|_| unknown("does not parse"))
    }

    fn write<T: Serialize>(&self, name: &str, value: &T) -> Result<(), Refusal> {
        let bytes = serde_json::to_vec_pretty(value).map_err(unwritable)?;
        self.private
            .write_atomic(name, &bytes, 0o600)
            .map_err(unwritable)
    }

    pub(crate) fn journal(&self) -> Result<Journal, Refusal> {
        Ok(self.read(JOURNAL)?.unwrap_or_default())
    }
    pub(crate) fn write_journal(&self, j: &Journal) -> Result<(), Refusal> {
        self.write(JOURNAL, j)
    }
    pub(crate) fn probation(&self) -> Result<Option<Probation>, Refusal> {
        self.read(PROBATION)
    }
    pub(crate) fn write_probation(&self, p: &Probation) -> Result<(), Refusal> {
        self.write(PROBATION, p)
    }
    pub(crate) fn clear_probation(&self) -> Result<(), Refusal> {
        self.private.unlink(PROBATION).map_err(unwritable)?;
        self.private.sync().map_err(unwritable)
    }
    pub(crate) fn counters(&self) -> Result<Counters, Refusal> {
        Ok(self.read(COUNTERS)?.unwrap_or_default())
    }
    pub(crate) fn write_counters(&self, c: &Counters) -> Result<(), Refusal> {
        self.write(COUNTERS, c)
    }

    /// The units version `update-helper install` recorded (0: none).
    pub(crate) fn units(&self) -> u32 {
        let Ok(Some(f)) = self.private.open_read(UNITS) else {
            return 0;
        };
        let mut s = String::new();
        let _ = f.take(32).read_to_string(&mut s);
        s.trim().parse().unwrap_or(0)
    }
    /// Records the units version written (T43.3's `update-helper install`).
    pub(crate) fn record_units(&self, v: u32) -> Result<(), Refusal> {
        self.private
            .write_atomic(UNITS, format!("{v}\n").as_bytes(), 0o600)
            .map_err(unwritable)
    }

    /// REQ: OPS-903 (design 4.3) — the root marker `disabled`, read through the checked state
    /// directory: anything at its name, a link included, or an error other than "not found"
    /// reads as set (fail closed).
    pub(crate) fn marker_set(&self) -> bool {
        self.top.present("disabled".as_ref())
    }

    /// REQ: OPS-904 (T43.3, design 4.3) — root's `update-helper disable` (`on`) and `enable`:
    /// the marker written (root `0644`, empty) or removed, the directory `fsync`ed.
    pub(crate) fn set_marker(&self, on: bool) -> Result<(), Refusal> {
        if on {
            self.top
                .write_atomic("disabled", b"", 0o644)
                .map_err(unwritable)
        } else {
            self.top.unlink("disabled").map_err(unwritable)?;
            self.top.sync().map_err(unwritable)
        }
    }

    /// The root marker as read: `None` when its presence cannot be read.
    pub(crate) fn marker_read(&self) -> Option<bool> {
        self.top.presence("disabled".as_ref())
    }

    /// The job marker `private/swapped` (the units' `ConditionPathExists=`).
    pub(crate) fn swapped(&self) -> bool {
        self.private.exists(SWAPPED)
    }
    pub(crate) fn set_swapped(&self, on: bool) -> Result<(), Refusal> {
        if on {
            self.private
                .write_atomic(SWAPPED, b"", 0o600)
                .map_err(unwritable)
        } else {
            self.private.unlink(SWAPPED).map_err(unwritable)?;
            self.private.sync().map_err(unwritable)
        }
    }

    /// `status.json`, root `0644`.
    pub(crate) fn write_status(&self, s: &StatusFile) -> Result<(), Refusal> {
        let bytes = serde_json::to_vec_pretty(s).map_err(unwritable)?;
        self.top
            .write_atomic(STATUS, &bytes, 0o644)
            .map_err(unwritable)
    }
    pub(crate) fn status(&self) -> Option<StatusFile> {
        let f = self.top.open_read(STATUS).ok()??;
        let mut bytes = Vec::new();
        f.take(STATE_MAX).read_to_end(&mut bytes).ok()?;
        serde_json::from_slice(&bytes).ok()
    }
}
