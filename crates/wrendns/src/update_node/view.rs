// SPDX-License-Identifier: AGPL-3.0-or-later
//! What the node knows of its update helper (REQ: OPS-903, CLU-902; T43.4, design 4.8, 6.2): the
//! helper's `status.json` (root `0644`, the node reads it and cannot write it), whether its socket
//! is there and answers, and the node's own switch. Read leniently: a field this build does not know
//! (a newer helper's) is skipped, a file that does not parse reads as no file, and nothing here ever
//! decides whether to install (the helper does, from root's inputs).

use std::path::Path;

use serde::Deserialize;

use crate::updatehelper::UNITS_VERSION;

/// REQ: OPS-903 (design 4.8) — the largest `status.json` the node reads.
pub(crate) const STATUS_MAX: u64 = 256 * 1024;

/// The helper's states as a node reports them (design 6.2, 8.2's `wrendns_update_helper{state}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HelperState {
    /// No helper socket on this node (no units, `--no-update-helper`, a container or Helm).
    Absent,
    /// The socket is there and the last connection was answered.
    Present,
    /// The socket is there and refuses connections (a stopped or failed socket unit).
    Unreachable,
    /// Updates from the UI are off on this node, by one of [`OffBy`].
    Off,
    /// The installed units are older than this build's.
    UnitsOutdated,
}

impl HelperState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Present => "present",
            Self::Unreachable => "unreachable",
            Self::Off => "off",
            Self::UnitsOutdated => "units_outdated",
        }
    }
}

/// The helper's own switches as `status.json` reports them (root's: the marker, the files'
/// `[updates] from_ui`, the unit's environment).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub(crate) struct Switches {
    pub(crate) marker: bool,
    pub(crate) file: bool,
    pub(crate) environment: bool,
}

/// The helper's job as `status.json` shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub(crate) struct JobView {
    pub(crate) id: String,
    pub(crate) origin: String,
    pub(crate) state: String,
    pub(crate) code: Option<String>,
    pub(crate) sentence: String,
    pub(crate) from_version: String,
    pub(crate) to_version: Option<String>,
    pub(crate) started: u64,
    pub(crate) ended: Option<u64>,
    pub(crate) probation_until: Option<u64>,
}

/// REQ: OPS-903 (ADR-1124 point 8) — the mid-job states: an update is under way.
pub(crate) const MID_JOB: [&str; 5] = [
    "downloading",
    "verifying",
    "installing",
    "waiting_ready",
    "probation",
];

impl JobView {
    /// The job is in a mid-job state (ADR-1124 point 8).
    pub(crate) fn mid_job(&self) -> bool {
        MID_JOB.contains(&self.state.as_str())
    }

    /// While in probation, when it is judged at the latest (Unix seconds).
    pub(crate) fn probation(&self) -> Option<u64> {
        (self.state == "probation")
            .then_some(self.probation_until)
            .flatten()
    }
}

/// The helper's last refusal as `status.json` shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub(crate) struct RefusalView {
    pub(crate) code: String,
    pub(crate) sentence: String,
    pub(crate) at: u64,
}

/// `status.json` as the node reads it (design 4.8).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub(crate) struct StatusView {
    pub(crate) version: u32,
    pub(crate) helper_version: String,
    pub(crate) units: u32,
    pub(crate) switches: Switches,
    pub(crate) index: Option<String>,
    pub(crate) index_date: Option<String>,
    pub(crate) job: Option<JobView>,
    pub(crate) last_refusal: Option<RefusalView>,
}

/// Reads `status.json`: `None` when it is missing, larger than [`STATUS_MAX`], unreadable or not
/// parsing (the node then knows nothing of the helper's job, which never allows anything).
pub(crate) fn read_status(path: &Path) -> Option<StatusView> {
    use std::io::Read as _;
    let f = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    f.take(STATUS_MAX + 1).read_to_end(&mut buf).ok()?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > STATUS_MAX {
        return None;
    }
    serde_json::from_slice(&buf).ok()
}

/// How the last connection to the main socket went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Probe {
    /// Not tried yet.
    Unknown,
    /// Answered.
    Answered,
    /// Refused, closed with no answer, or timed out.
    Failed,
}

/// Everything the node knows of its helper at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HelperView {
    pub(crate) state: HelperState,
    /// What turns updates from the UI off: `marker`, `file`, `environment` (root's), `ui` (the
    /// node-managed switch, not a lock).
    pub(crate) off_by: Vec<&'static str>,
    /// `[updates] from_ui` as this node runs it (the files, then its own stored entry).
    pub(crate) from_ui: bool,
    pub(crate) status: Option<StatusView>,
    /// The severe note the main socket's `status` gave (`restore_mismatch`).
    pub(crate) note: Option<String>,
}

impl HelperView {
    /// The helper's job, if `status.json` names one.
    pub(crate) fn job(&self) -> Option<&JobView> {
        self.status.as_ref().and_then(|s| s.job.as_ref())
    }

    /// While the helper reports a probation, when it is judged at the latest (Unix seconds).
    pub(crate) fn probation_until(&self) -> Option<u64> {
        self.job().and_then(JobView::probation)
    }
}

/// REQ: OPS-903, CLU-902 (design 6.2, 6.3) — the helper's state from what the node read: no socket
/// is `absent`; a socket whose last connection failed is `unreachable`; then any off switch, root's
/// or the node's own, is `off`; then units older than this build's are `units_outdated`.
pub(crate) fn derive(
    native: bool,
    socket_exists: bool,
    probe: Probe,
    status: Option<StatusView>,
    from_ui: bool,
    note: Option<String>,
) -> HelperView {
    let sw = status.as_ref().map(|s| s.switches).unwrap_or_default();
    let mut off_by = Vec::new();
    if sw.marker {
        off_by.push("marker");
    }
    if sw.file {
        off_by.push("file");
    }
    if sw.environment {
        off_by.push("environment");
    }
    if !from_ui {
        off_by.push("ui");
    }
    let state = if !native || !socket_exists {
        HelperState::Absent
    } else if probe == Probe::Failed {
        HelperState::Unreachable
    } else if !off_by.is_empty() {
        HelperState::Off
    } else if status.as_ref().is_some_and(|s| s.units < UNITS_VERSION) {
        HelperState::UnitsOutdated
    } else {
        HelperState::Present
    };
    HelperView {
        state,
        off_by,
        from_ui,
        status,
        note,
    }
}
