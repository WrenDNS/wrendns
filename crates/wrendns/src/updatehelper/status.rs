// SPDX-License-Identifier: AGPL-3.0-or-later
//! The status (REQ: OPS-903; design 4.7 "No usable previous binary", 4.8): the library call
//! behind the main socket's `status` and `update-helper status` (T43.2, T43.3). It reads
//! `status.json` and the journal and, while a job is open, checks `wrendns.prev` live: missing,
//! unreadable, not executable, or with a hash other than the journal's "from" is reported as
//! `restore_mismatch` with the severe note and the step to take. It changes no file.

use super::install::PREV;
use super::state::{JobState, State, StatusFile};
use super::trust::{hash_file, mode_of};
use super::{Code, Helper, Refusal};

/// The step the `restore_mismatch` note names.
pub(crate) const CLOSE_STEP: &str = "sudo wrendns self-update --close-probation";

/// A note the node turns into a health note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Note {
    pub(crate) code: Code,
    /// `update_restore_mismatch` (severe).
    pub(crate) health: &'static str,
    pub(crate) severity: &'static str,
    pub(crate) sentence: String,
    pub(crate) step: &'static str,
}

/// What `status` answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Report {
    pub(crate) file: Option<StatusFile>,
    pub(crate) job_state: Option<JobState>,
    pub(crate) units: u32,
    pub(crate) marker: bool,
    pub(crate) note: Option<Note>,
}

impl Helper<'_> {
    /// REQ: OPS-903 — the status, with the live check of `wrendns.prev` while a job is open.
    pub(crate) fn status(&self) -> Result<Report, Refusal> {
        let st = State::open(&self.paths)?;
        let journal = st.journal()?;
        let open = journal
            .open_job()
            .filter(|j| st.swapped() || !j.state.terminal());
        let note = open
            .filter(|j| {
                matches!(
                    j.state,
                    JobState::Installing | JobState::WaitingReady | JobState::Probation
                )
            })
            .and_then(|j| self.prev_problem(j.from_sha256.as_deref()))
            .map(|why| Note {
                code: Code::RestoreMismatch,
                health: "update_restore_mismatch",
                severity: "severe",
                sentence: format!(
                    "{why}, so nothing can be restored automatically; run {CLOSE_STEP} to keep the release this node runs"
                ),
                step: CLOSE_STEP,
            });
        Ok(Report {
            file: st.status(),
            job_state: journal.job.as_ref().map(|j| j.state),
            units: st.units(),
            marker: self.marker_set(),
            note,
        })
    }

    /// Why `wrendns.prev` cannot be restored, if it cannot.
    fn prev_problem(&self, from: Option<&str>) -> Option<String> {
        let Ok(Some(bin)) =
            super::trust::open_dir(&self.paths.trust_root, self.paths.owner, &self.paths.bin)
        else {
            return Some("the binary's directory cannot be opened".into());
        };
        let Ok(Some(f)) = bin.open_read(PREV) else {
            return Some("the previous binary is missing".into());
        };
        if mode_of(&f).map_or(true, |m| m & 0o111 == 0) {
            return Some("the previous binary is not executable".into());
        }
        match hash_file(f) {
            Err(_) => Some("the previous binary cannot be read".into()),
            Ok(h) if Some(h.as_str()) != from => {
                Some("the previous binary is not the one the journal names".into())
            }
            Ok(_) => None,
        }
    }
}
