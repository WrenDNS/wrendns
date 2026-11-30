// SPDX-License-Identifier: AGPL-3.0-or-later
//! The rollout record on disk (REQ: CLU-902; T43.5, ADR-1124 point 16, design 6.9):
//! `<cluster dir>/update-rollout.json` on every full member (`<data_dir>/update-rollout.json` on a
//! single node), the same fields the primary's heartbeat carries, written atomically. A file that
//! is too large, of another format or does not parse reads as none; one over the heartbeat's
//! bound (64 steps, 8 KiB) too.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use wrendns_cluster::wire::{UpdateRolloutMsg, UpdateStepMsg};

/// The file's name.
pub(crate) const FILE: &str = "update-rollout.json";
/// The format this build writes and reads.
const FORMAT: u32 = 1;
/// The largest file read (the record is at most 8 KiB on the wire; JSON is wordier).
const FILE_MAX: u64 = 64 * 1024;

/// Where the record lives: the cluster directory, or the data directory on a single node.
pub(crate) fn path(data_dir: &Path, clustered: bool) -> PathBuf {
    if clustered {
        wrendns_cluster::node::dir_of(data_dir).join(FILE)
    } else {
        data_dir.join(FILE)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct StepFile {
    number: u32,
    node_id: String,
    state: String,
    job_id: String,
    skipped: bool,
    code: String,
    primary: bool,
    ordered_s: u64,
    bake_from_s: u64,
    settle_from_s: u64,
    node_started_s: u64,
    handover_s: u64,
    settled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct RecordFile {
    format: u32,
    id: String,
    epoch: u64,
    rev: u64,
    state: String,
    current: u32,
    steps: Vec<StepFile>,
    target_version: String,
    target_commit: String,
    channel: String,
    by: String,
    entry: String,
    why: String,
    bake_secs: u32,
    reason: String,
    since_s: u64,
    started_s: u64,
    advanced_s: u64,
    dns_gap_acknowledged: bool,
}

fn to_file(r: &UpdateRolloutMsg) -> RecordFile {
    RecordFile {
        format: FORMAT,
        id: r.id.clone(),
        epoch: r.epoch,
        rev: r.rev,
        state: r.state.clone(),
        current: r.current,
        steps: r
            .steps
            .iter()
            .map(|s| StepFile {
                number: s.number,
                node_id: s.node_id.clone(),
                state: s.state.clone(),
                job_id: s.job_id.clone(),
                skipped: s.skipped,
                code: s.code.clone(),
                primary: s.primary,
                ordered_s: s.ordered_s,
                bake_from_s: s.bake_from_s,
                settle_from_s: s.settle_from_s,
                node_started_s: s.node_started_s,
                handover_s: s.handover_s,
                settled: s.settled,
            })
            .collect(),
        target_version: r.target_version.clone(),
        target_commit: r.target_commit.clone(),
        channel: r.channel.clone(),
        by: r.by.clone(),
        entry: r.entry.clone(),
        why: r.why.clone(),
        bake_secs: r.bake_secs,
        reason: r.reason.clone(),
        since_s: r.since_s,
        started_s: r.started_s,
        advanced_s: r.advanced_s,
        dns_gap_acknowledged: r.dns_gap_acknowledged,
    }
}

fn from_file(f: RecordFile) -> UpdateRolloutMsg {
    UpdateRolloutMsg {
        id: f.id,
        epoch: f.epoch,
        rev: f.rev,
        state: f.state,
        current: f.current,
        steps: f
            .steps
            .into_iter()
            .map(|s| UpdateStepMsg {
                number: s.number,
                node_id: s.node_id,
                state: s.state,
                job_id: s.job_id,
                skipped: s.skipped,
                code: s.code,
                primary: s.primary,
                ordered_s: s.ordered_s,
                bake_from_s: s.bake_from_s,
                settle_from_s: s.settle_from_s,
                node_started_s: s.node_started_s,
                handover_s: s.handover_s,
                settled: s.settled,
            })
            .collect(),
        target_version: f.target_version,
        target_commit: f.target_commit,
        channel: f.channel,
        by: f.by,
        entry: f.entry,
        why: f.why,
        bake_secs: f.bake_secs,
        reason: f.reason,
        since_s: f.since_s,
        started_s: f.started_s,
        advanced_s: f.advanced_s,
        dns_gap_acknowledged: f.dns_gap_acknowledged,
    }
}

/// REQ: CLU-902 (ADR-1124 point 16) — within the heartbeat's bound.
pub(crate) fn bounded(r: &UpdateRolloutMsg) -> bool {
    !r.id.is_empty() && r.within_bounds()
}

/// The record at `path`, if there is a readable one.
pub(crate) fn load(path: &Path) -> Option<UpdateRolloutMsg> {
    use std::io::Read as _;
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            tracing::warn!("{}: {e}", path.display());
            return None;
        }
    };
    let mut bytes = Vec::new();
    if let Err(e) = f.take(FILE_MAX + 1).read_to_end(&mut bytes) {
        tracing::warn!("{}: {e}", path.display());
        return None;
    }
    if bytes.len() as u64 > FILE_MAX {
        tracing::warn!("{}: larger than {FILE_MAX} bytes; ignored", path.display());
        return None;
    }
    match serde_json::from_slice::<RecordFile>(&bytes) {
        Ok(f) if f.format == FORMAT => Some(from_file(f)).filter(bounded),
        Ok(f) => {
            tracing::warn!(
                "{}: format {} is not one this build reads; ignored",
                path.display(),
                f.format
            );
            None
        }
        Err(e) => {
            tracing::warn!("{}: does not parse ({e}); ignored", path.display());
            None
        }
    }
}

/// Writes the record atomically (a temporary file, synced, renamed over the old one).
pub(crate) fn save(path: &Path, r: &UpdateRolloutMsg) -> std::io::Result<()> {
    let json = serde_json::to_vec_pretty(&to_file(r)).map_err(std::io::Error::other)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json)?;
    std::fs::File::open(&tmp)?.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// `(epoch, rev)`: the newer of two records is the one with the larger stamp.
pub(crate) fn stamp(r: &UpdateRolloutMsg) -> (u64, u64) {
    (r.epoch, r.rev)
}
