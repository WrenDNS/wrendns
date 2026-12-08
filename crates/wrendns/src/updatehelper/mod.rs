// SPDX-License-Identifier: AGPL-3.0-or-later
//! The update helper's core (REQ: OPS-903, OPS-004, NFR-005; T43.1, ADR-1124 points 3, 4, 6 to
//! 8 and 10; `docs/design/ui-updates.md` sections 4.3 to 4.9 and 9).
//!
//! One module fetches, verifies, stages, test-runs and swaps a release, for the root helper
//! (`wrendns update-helper`, whose sockets and units are T43.2 and T43.3) and for `wrendns
//! self-update` (the expected hash is an input: the signed index's for the helper, the signed
//! `SHA256SUMS` for `self-update`). It runs as root and decides which binary a node runs, so
//! it trusts only root's inputs: its own stamp, release key and channel ([`Build`]), systemd's
//! view of `wrendns.service` ([`Systemd`]), the configuration files that view names, read with
//! `O_NOFOLLOW` and checked on the descriptor ([`trust`]), the root marker, its own `0700`
//! state ([`state`]), and bytes from the network only after their signature or hash is
//! checked. The request a node sends carries one version string to compare with.
//!
//! The steps, the checks in their order and the probation are in [`install`] and [`job`]; the
//! CLI's swap (`self-update`, `--rollback`, `--close-probation`) in [`cli`]; the status with
//! its live `restore_mismatch` check in [`status`]. The trigger boundary (T43.2): the eight
//! embedded units ([`units`]), `update-helper serve`, `serve-job` and `recover` with the line
//! reader, the peer check and the verbs per socket ([`serve`]), the accounts ([`users`]) and
//! the children as `wrendns-upd` with their group kills and the sweep by user ID ([`child`]).
//! The one-time step (T43.3): root's `update-helper install|remove|status|disable|enable|
//! install-binary` writing the units and the user ([`setup`]). Left to later tasks: the node's
//! calls (T43.4).

// Some of the library calls (the status's report fields) get their callers in T43.4.
#![cfg_attr(not(test), allow(dead_code))]

pub(crate) mod child;
pub(crate) mod cli;
mod clock;
mod fetch;
pub(crate) mod index;
pub(crate) mod install;
pub(crate) mod job;
pub(crate) mod request;
pub(crate) mod serve;
pub(crate) mod setup;
pub(crate) mod sockets;
pub(crate) mod state;
pub(crate) mod status;
mod systemd;
mod testrun;
pub(crate) mod trust;
pub(crate) mod units;
pub(crate) mod unitview;
pub(crate) mod users;
pub(crate) mod version;

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

pub(crate) use clock::{Clock, SystemClock};
pub(crate) use fetch::{Fetch, FetchError, InProcess, Memory, Sink, StreamError};
pub(crate) use systemd::{NoSystemd, Systemctl, Systemd};
pub(crate) use testrun::{DirectRun, TestRun};

/// REQ: OPS-903 (ADR-1124 point 2) — the longest request line, newline included.
pub(crate) const REQUEST_MAX_BYTES: usize = 512;
/// REQ: OPS-903 (design 4.2) — the longest `expect` version string.
pub(crate) const VERSION_MAX_LEN: usize = 40;
/// REQ: OPS-903 (ADR-1124 point 5) — the bounds on what the fetch returns.
pub(crate) const INDEX_MAX: u64 = 256 * 1024;
pub(crate) const INDEX_SIG_MAX: u64 = 1024;
pub(crate) const ASSET_MAX: u64 = 128 * 1024 * 1024;
/// REQ: OPS-903 (ADR-1124 point 5) — the fetch's and the test run's time limits.
pub(crate) const FETCH_LIMIT: Duration = Duration::from_mins(10);
pub(crate) const TEST_RUN_LIMIT: Duration = Duration::from_secs(10);
/// REQ: OPS-903 (ADR-1124 point 4) — one `install` request a minute, 30 a day.
pub(crate) const REQUEST_GAP: Duration = Duration::from_secs(60);
pub(crate) const REQUESTS_PER_DAY: usize = 30;
/// REQ: OPS-903 (ADR-1124 point 4) — 6 jobs a day, 10 minutes apart.
pub(crate) const JOB_GAP: Duration = Duration::from_mins(10);
pub(crate) const JOBS_PER_DAY: usize = 6;
/// REQ: OPS-903 (ADR-1124 point 4) — the rolling window of both limits.
pub(crate) const DAY: Duration = Duration::from_hours(24);
/// REQ: OPS-903 (ADR-1124 point 7) — the start check's wait.
pub(crate) const START_CHECK_LIMIT: Duration = Duration::from_secs(180);
/// REQ: OPS-903 (ADR-1124 point 7, owner decision D8) — the probation, what `extend` adds, and
/// its cap from the start check.
pub(crate) const PROBATION: Duration = Duration::from_mins(90);
pub(crate) const PROBATION_CAP: Duration = Duration::from_hours(3);
/// REQ: OPS-903 (design 4.5) — `no_space`: less free space beside the binary than twice the
/// asset's size plus this margin.
pub(crate) const SPACE_MARGIN: u64 = 64 * 1024 * 1024;
/// REQ: OPS-903 (design 4.7) — the format version of the journal, the probation record, the
/// counters and `status.json`. A file with another version refuses installs (`state_unknown`).
pub(crate) const STATE_VERSION: u32 = 1;
/// REQ: OPS-903 (design 4.10, 7.3) — the helper-units version of the units embedded in this
/// binary ([`units`]); `update-helper install` (T43.3) records the version it writes with
/// [`state::State::record_units`]. Raised with every change to the units' text (design 7.3), so
/// a release that needs the new text is refused (`units_outdated`) on a node whose units are
/// older, and `update-helper install` restarts the sockets and the timer it finds running:
/// version 2 runs the services without `User=` (`CAP_SETUID` kept), `/run` read-only, and the
/// trigger limits at 6,000 in 60 s (ADR-1125 point 26); version 3 adds the restart of a socket
/// systemd stopped for its trigger limit (`OnFailure=` on both sockets, the restart timer and
/// service; ADR-1125 point 30).
pub(crate) const UNITS_VERSION: u32 = 3;
/// REQ: OPS-903 (design 4.6 step 0) — where `systemctl` may be, never found through `PATH`.
pub(crate) const SYSTEMCTL_PATHS: [&str; 2] = ["/usr/bin/systemctl", "/bin/systemctl"];
/// The node's unit and the recovery timer the installing instance starts (design 4.1).
pub(crate) const SERVICE: &str = "wrendns.service";
pub(crate) const RECOVER_TIMER: &str = "wrendns-update-recover.timer";
/// REQ: OPS-903 (ADR-1125 point 10) — how long a job verb or the CLI waits for the lock before
/// it answers `busy` (an `install` request does not wait).
pub(crate) const LOCK_WAIT: Duration = Duration::from_secs(10);
/// REQ: OPS-903 (ADR-1125 point 9) — the longest sentence a refusal carries into the journal,
/// `status.json`, the answer and the log: text from the network or from a file is cut here.
pub(crate) const SENTENCE_MAX: usize = 300;
/// REQ: OPS-903 (ADR-1125 point 10) — runs of the judgment in a row that may find systemd's
/// view unreadable before the probation restores: one failed `systemctl show` is read again.
pub(crate) const JUDGE_UNREADABLE_MAX: u32 = 3;
/// REQ: OPS-903 (ADR-1125 point 10) — the longest one `systemctl` call may take (above
/// systemd's default start and stop timeouts together); it is killed after it.
pub(crate) const SYSTEMCTL_LIMIT: Duration = Duration::from_mins(5);

/// Every code the helper answers with (ADR-1124 points 4, 7 and 8; design 4.5 and 4.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Code {
    BadRequest,
    RateLimited,
    Busy,
    StateUnknown,
    Disabled,
    NotNative,
    ConfigUntrusted,
    UnitMismatch,
    UnsafePrefix,
    UnsafeUser,
    StateUnwritable,
    UnitsOutdated,
    BadVersion,
    FetchFailed,
    BadSignature,
    ChannelMismatch,
    NotNewer,
    IndexMoved,
    TooOld,
    NoAsset,
    TooLarge,
    NoSpace,
    BadHash,
    WontRun,
    VersionMismatch,
    NoJob,
    NotInProbation,
    RestoreMismatch,
    StartFailed,
    ServiceFailed,
    RestoreFailed,
    /// An interrupted swap that recovery undid.
    Interrupted,
    /// A restore an operator asked for (`self-update --rollback`).
    Operator,
    /// A probation an operator closed (`self-update --close-probation`).
    ClosedByOperator,
    /// Committed by the cluster's guard (`commit`).
    Committed,
    /// Committed at the end of the probation with no judgment from the cluster.
    CommittedUnjudged,
    /// Root's own commands only (`update-helper install` and `remove`, ADR-1125 point 16): a
    /// `systemctl` call that changes units failed. Never in an answer to the node.
    SystemdFailed,
}

impl Code {
    /// The code as it is written in answers, `status.json` and the journal.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::BadRequest => "bad_request",
            Self::RateLimited => "rate_limited",
            Self::Busy => "busy",
            Self::StateUnknown => "state_unknown",
            Self::Disabled => "disabled",
            Self::NotNative => "not_native",
            Self::ConfigUntrusted => "config_untrusted",
            Self::UnitMismatch => "unit_mismatch",
            Self::UnsafePrefix => "unsafe_prefix",
            Self::UnsafeUser => "unsafe_user",
            Self::StateUnwritable => "state_unwritable",
            Self::UnitsOutdated => "units_outdated",
            Self::BadVersion => "bad_version",
            Self::FetchFailed => "fetch_failed",
            Self::BadSignature => "bad_signature",
            Self::ChannelMismatch => "channel_mismatch",
            Self::NotNewer => "not_newer",
            Self::IndexMoved => "index_moved",
            Self::TooOld => "too_old",
            Self::NoAsset => "no_asset",
            Self::TooLarge => "too_large",
            Self::NoSpace => "no_space",
            Self::BadHash => "bad_hash",
            Self::WontRun => "wont_run",
            Self::VersionMismatch => "version_mismatch",
            Self::NoJob => "no_job",
            Self::NotInProbation => "not_in_probation",
            Self::RestoreMismatch => "restore_mismatch",
            Self::StartFailed => "start_failed",
            Self::ServiceFailed => "service_failed",
            Self::RestoreFailed => "restore_failed",
            Self::Interrupted => "interrupted",
            Self::Operator => "operator",
            Self::ClosedByOperator => "closed_by_operator",
            Self::Committed => "committed",
            Self::CommittedUnjudged => "committed_unjudged",
            Self::SystemdFailed => "systemd_failed",
        }
    }
}

/// A refusal: the code and a sentence for a person (never a secret, never a URL's user part).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) code: Code,
    pub(crate) sentence: String,
}

impl Refusal {
    /// A refusal whose sentence is at most [`SENTENCE_MAX`] characters with no control
    /// characters, whatever text (a server's error, a file's name) went into it.
    pub(crate) fn new(code: Code, sentence: impl Into<String>) -> Self {
        Self {
            code,
            sentence: bounded(&sentence.into()),
        }
    }
}

/// REQ: OPS-903 (ADR-1125 point 9) — `s` with control characters replaced by spaces and cut
/// to [`SENTENCE_MAX`] characters.
pub(crate) fn bounded(s: &str) -> String {
    let mut out: String = s
        .chars()
        .take(SENTENCE_MAX)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if s.chars().nth(SENTENCE_MAX).is_some() {
        out.pop();
        out.push('…');
    }
    out
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.sentence)
    }
}

/// What the helper trusts about itself: the root-owned binary's stamp, key and channel.
#[derive(Debug, Clone)]
pub(crate) struct Build {
    pub(crate) version: String,
    pub(crate) commit: String,
    /// `stable`, `edge` or `dev` (a `dev` build refuses every install).
    pub(crate) channel: String,
    /// The target triple the index's `assets` are keyed by.
    pub(crate) target: String,
    /// The minisign public key releases are signed with.
    pub(crate) key: String,
    /// The channel's index URL when no file or unit sets `index_url`.
    pub(crate) default_index: String,
    /// The helper-units version this binary's units have.
    pub(crate) units: u32,
}

impl Build {
    /// This binary's own stamp and the built-in release key.
    pub(crate) fn this() -> Self {
        let releases = "https://github.com/nbacheller/wrendns/releases";
        let default_index = if crate::build_info::CHANNEL == "edge" {
            format!("{releases}/download/edge/releases.json")
        } else {
            format!("{releases}/latest/download/releases.json")
        };
        Self {
            version: crate::build_info::VERSION.into(),
            commit: crate::build_info::COMMIT.into(),
            channel: crate::build_info::CHANNEL.into(),
            target: crate::build_info::TARGET.into(),
            key: crate::selfupdate::RELEASE_KEY.into(),
            default_index,
            units: UNITS_VERSION,
        }
    }
}

/// Where the helper acts. Every path is absolute; the trust walks start at `trust_root` (`/`;
/// a test's own directory in tests) and expect `owner` (root, uid 0) to own what they check.
#[derive(Debug, Clone)]
pub(crate) struct Paths {
    /// `$PREFIX/bin`, holding `wrendns` and `wrendns.prev`.
    pub(crate) bin: PathBuf,
    /// `/var/lib/wrendns-update`.
    pub(crate) state: PathBuf,
    pub(crate) trust_root: PathBuf,
    pub(crate) owner: u32,
    /// The node's default configuration file and the pre-rename one (ADR-1028).
    pub(crate) default_config: PathBuf,
    pub(crate) legacy_config: PathBuf,
    /// The image this process runs (`/proc/self/exe`): an install is refused unless it is the
    /// file at `$PREFIX/bin/wrendns`, whose stamp every check compares with.
    pub(crate) running_exe: PathBuf,
    /// REQ: OPS-903 (design 4.9) — root's account files, read through the trust walk for the
    /// node's uid and `wrendns-upd` (`users.rs`).
    pub(crate) passwd: PathBuf,
    pub(crate) group: PathBuf,
    /// REQ: OPS-904 (T43.3, design 7.1) — where root's `update-helper install` writes the six
    /// units (`/etc/systemd/system`).
    pub(crate) units_dir: PathBuf,
}

impl Paths {
    /// The installed layout: `prefix_bin` from the unit's binary, the state in
    /// `/var/lib/wrendns-update`, root owning everything from `/` down.
    pub(crate) fn installed(prefix_bin: &Path) -> Self {
        Self {
            bin: prefix_bin.to_path_buf(),
            state: PathBuf::from("/var/lib/wrendns-update"),
            trust_root: PathBuf::from("/"),
            owner: 0,
            default_config: PathBuf::from("/etc/wrendns/wrendns.toml"),
            legacy_config: PathBuf::from(crate::legacy::LEGACY_CONFIG),
            running_exe: PathBuf::from("/proc/self/exe"),
            passwd: PathBuf::from("/etc/passwd"),
            group: PathBuf::from("/etc/group"),
            units_dir: PathBuf::from("/etc/systemd/system"),
        }
    }
    pub(crate) fn exe(&self) -> PathBuf {
        self.bin.join("wrendns")
    }
    pub(crate) fn prev(&self) -> PathBuf {
        self.bin.join("wrendns.prev")
    }
    pub(crate) fn old(&self) -> PathBuf {
        self.bin.join("wrendns.old")
    }
    pub(crate) fn staged(&self) -> PathBuf {
        self.bin.join(".wrendns.new")
    }
    pub(crate) fn private(&self) -> PathBuf {
        self.state.join("private")
    }
    pub(crate) fn marker(&self) -> PathBuf {
        self.state.join("disabled")
    }
    pub(crate) fn status_file(&self) -> PathBuf {
        self.state.join("status.json")
    }
    pub(crate) fn swapped(&self) -> PathBuf {
        self.private().join("swapped")
    }
}

/// The limits, named constants by default; tests shorten the waits and the size bounds.
#[derive(Debug, Clone)]
pub(crate) struct Limits {
    pub(crate) fetch: Duration,
    pub(crate) test_run: Duration,
    pub(crate) start_check: Duration,
    pub(crate) index_max: u64,
    pub(crate) sig_max: u64,
    pub(crate) asset_max: u64,
    pub(crate) space_margin: u64,
    pub(crate) lock_wait: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            fetch: FETCH_LIMIT,
            test_run: TEST_RUN_LIMIT,
            start_check: START_CHECK_LIMIT,
            index_max: INDEX_MAX,
            sig_max: INDEX_SIG_MAX,
            asset_max: ASSET_MAX,
            space_margin: SPACE_MARGIN,
            lock_wait: LOCK_WAIT,
        }
    }
}

/// The steps of the swap, for the crash tests (design 4.6 step 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SwapStep {
    PrevLinked,
    PrevRenamed,
    Marked,
    Renamed,
}

/// The helper: what it trusts, where it acts, and the outside world it talks to.
pub(crate) struct Helper<'a> {
    pub(crate) build: Build,
    pub(crate) paths: Paths,
    pub(crate) limits: Limits,
    pub(crate) systemd: &'a dyn Systemd,
    pub(crate) clock: &'a dyn Clock,
    pub(crate) fetch: &'a dyn Fetch,
    pub(crate) test_run: &'a dyn TestRun,
    /// The binary runs in a container (`/.dockerenv`, `/run/.containerenv`): `not_native`.
    pub(crate) in_container: bool,
    /// A test stops the swap after this step, as a crash would.
    #[cfg(test)]
    pub(crate) crash_after: std::cell::Cell<Option<SwapStep>>,
}

impl std::fmt::Debug for Helper<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Helper")
            .field("build", &self.build)
            .field("paths", &self.paths)
            .finish_non_exhaustive()
    }
}

impl Helper<'_> {
    /// True when the test asked the swap to stop after `step`.
    #[cfg(test)]
    pub(crate) fn crashes_after(&self, step: SwapStep) -> bool {
        self.crash_after.get() == Some(step)
    }
    #[cfg(not(test))]
    #[allow(clippy::unused_self)]
    pub(crate) fn crashes_after(&self, _step: SwapStep) -> bool {
        false
    }
}

/// REQ: OPS-904 — waits for `child` at most `limit` (killed past it): `self-update`'s wait on
/// the new binary's `update-helper install`.
pub(crate) fn wait_helper(
    child: &mut std::process::Child,
    limit: Duration,
) -> Option<std::io::Result<std::process::ExitStatus>> {
    systemd::wait_within(child, limit)
}

/// True when the binary runs in a container (design 4.5: `not_native`).
pub(crate) fn in_container() -> bool {
    Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists()
}

/// The URL with any user information removed (ADR-1124 point 8): what `status.json`, the
/// answers and the log show of `index_url`. An `index_url` with an `@` anywhere is refused
/// before it is shown (`check_index_url`); this stays as a second guard.
pub(crate) fn redact_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return "(not a URL)".into();
    };
    // Everything up to the last `@` is dropped, so a password with an unencoded `/` is never
    // shown (a path with an `@` loses its start, which is safe).
    let host_and_path = rest.rsplit_once('@').map_or(rest, |(_, h)| h);
    bounded(&format!("{scheme}://{host_and_path}"))
}

/// SHA-256 of `data` in lowercase hex.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    crate::selfupdate::sha256_hex(data)
}

#[cfg(test)]
mod tests;
