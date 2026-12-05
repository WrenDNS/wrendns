// SPDX-License-Identifier: AGPL-3.0-or-later
//! The small fsynced files beside the lease store (`docs/design/dhcp.md` section 4.5, rules 2, 6
//! and 7): the single-node record file, the first-start marker, the settle-deadline file and the
//! restore note. Each is written by write-temp, fsync, rename, fsync of the directory.
//!
//! REQ: OPS-008, CLU-903. None of them is in a configuration backup or a support package.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use wrendns_dhcp::types::{BootMs, DurMs, Gen, NodeId, NodeRecord, RecordHeads};

use super::DhcpStoreError;

/// File name of the lease store, in the data directory (a working name of the design).
pub const STORE_FILE: &str = "dhcp.db";
/// File name of the single-node record file. A single node has no cluster directory, so the file
/// sits in the data directory beside the store.
pub const RECORD_FILE: &str = "dhcp-record.json";
/// File name of the first-start marker.
pub const MARKER_FILE: &str = "dhcp-first-start";
/// File name of the settle-deadline file.
pub const SETTLE_FILE: &str = "dhcp-settle.json";
/// File name of the restore note a WrenDNS restore writes (rule 6: a restored node is "lost").
pub const RESTORE_NOTE_FILE: &str = "dhcp-restore-note";

/// Every DHCP file under one data directory.
#[derive(Clone, Debug)]
pub struct DhcpPaths {
    /// The lease store.
    pub store: PathBuf,
    /// The record file.
    pub record: PathBuf,
    /// The first-start marker.
    pub marker: PathBuf,
    /// The settle-deadline file.
    pub settle: PathBuf,
    /// The restore note.
    pub restore_note: PathBuf,
}

/// What the data directory shows at a start, taken BEFORE the store is opened (opening creates it).
/// The rules decide from it whether the node is at its real first start or has lost its store.
#[allow(clippy::struct_excessive_bools)] // four independent facts of the directory
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirstStartEvidence {
    /// The first-start marker is present.
    pub marker: bool,
    /// The lease store file exists and is not empty.
    pub store: bool,
    /// The record file exists.
    pub record: bool,
    /// A restore note exists.
    pub restore_note: bool,
}

impl DhcpPaths {
    /// The paths under `dir` (single-node layout: record and settle sit beside the store).
    pub fn in_dir(dir: &Path) -> Self {
        Self::in_dirs(dir, None)
    }

    /// REQ: CLU-903 (rule 2, rule 6) — cluster layout: when `cluster_dir` is `Some`, the serving
    /// record and settle-deadline files live in the cluster directory outside the lease store, so
    /// losing the lease store never loses the record or settle deadline.
    pub fn in_dirs(data_dir: &Path, cluster_dir: Option<&Path>) -> Self {
        let rec_dir = cluster_dir.unwrap_or(data_dir);
        DhcpPaths {
            store: data_dir.join(STORE_FILE),
            record: rec_dir.join(RECORD_FILE),
            marker: data_dir.join(MARKER_FILE),
            settle: rec_dir.join(SETTLE_FILE),
            restore_note: data_dir.join(RESTORE_NOTE_FILE),
        }
    }

    /// The record file handle.
    pub fn record_file(&self) -> RecordFile {
        RecordFile::new(&self.record)
    }

    /// The first-start marker handle.
    pub fn marker_file(&self) -> Marker {
        Marker::new(&self.marker)
    }

    /// The settle-deadline file handle.
    pub fn settle_file(&self) -> SettleFile {
        SettleFile::new(&self.settle)
    }

    /// What the directory shows now.
    pub fn evidence(&self) -> FirstStartEvidence {
        FirstStartEvidence {
            marker: self.marker.exists(),
            store: store_present(&self.store),
            record: self.record.exists(),
            restore_note: self.restore_note.exists(),
        }
    }

    /// Writes the restore note (a WrenDNS restore calls this; the node then waits Wl).
    pub fn write_restore_note(&self) -> Result<(), DhcpStoreError> {
        atomic_write(&self.restore_note, b"restored\n")
    }

    /// Removes the restore note once the runtime has used it.
    pub fn clear_restore_note(&self) -> Result<(), DhcpStoreError> {
        remove_synced(&self.restore_note)
    }
}

/// Whether a lease store exists at `path`: the file is not empty, or its WAL holds pages (a crash
/// before the first checkpoint leaves the main file empty).
pub fn store_present(path: &Path) -> bool {
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    let big = |p: &Path| std::fs::metadata(p).is_ok_and(|m| m.len() > 0);
    big(path) || big(Path::new(&wal))
}

/// Writes `bytes` to `path`: temp file (mode 0600), fsync, rename, fsync of the directory.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), DhcpStoreError> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    sync_dir(path)?;
    Ok(())
}

fn remove_synced(path: &Path) -> Result<(), DhcpStoreError> {
    match std::fs::remove_file(path) {
        Ok(()) => sync_dir(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(unix)]
fn sync_dir(path: &Path) -> Result<(), DhcpStoreError> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
    let dir = dir.unwrap_or_else(|| Path::new("."));
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

// A directory cannot be opened for sync on Windows; the target platforms of the node are Unix.
#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn sync_dir(_path: &Path) -> Result<(), DhcpStoreError> {
    Ok(())
}

/// The first-start marker (rule 6): the join writes it, the first start consumes it.
#[derive(Clone, Debug)]
pub struct Marker {
    path: PathBuf,
}

impl Marker {
    /// A handle for `path`.
    pub fn new(path: &Path) -> Self {
        Marker {
            path: path.to_owned(),
        }
    }

    /// Writes the marker.
    pub fn write(&self) -> Result<(), DhcpStoreError> {
        atomic_write(&self.path, b"first-start\n")
    }

    /// Whether the marker is there.
    pub fn present(&self) -> bool {
        self.path.exists()
    }

    /// Removes the marker; `true` when it was there.
    pub fn consume(&self) -> Result<bool, DhcpStoreError> {
        let was = self.present();
        remove_synced(&self.path)?;
        Ok(was)
    }
}

#[derive(Serialize, Deserialize)]
struct SettleDoc {
    until: i64,
    mark: i64,
}

/// The settle-deadline file (rule 6), a stored boot-clock deadline (rule 7) kept with its own
/// boot-clock mark so a start-up rewrite is crash-idempotent for both positive and negative
/// offsets.
#[derive(Clone, Debug)]
pub struct SettleFile {
    path: PathBuf,
}

impl SettleFile {
    /// A handle for `path`.
    pub fn new(path: &Path) -> Self {
        SettleFile {
            path: path.to_owned(),
        }
    }

    fn get(&self) -> Result<Option<SettleDoc>, DhcpStoreError> {
        match std::fs::read(&self.path) {
            Ok(b) => {
                let d: SettleDoc = serde_json::from_slice(&b)
                    .map_err(|e| DhcpStoreError::RecordUnreadable(format!("settle file: {e}")))?;
                Ok(Some(d))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(DhcpStoreError::RecordUnreadable(format!(
                "settle file: {e}"
            ))),
        }
    }

    fn put(&self, doc: &SettleDoc) -> Result<(), DhcpStoreError> {
        let bytes =
            serde_json::to_vec(doc).map_err(|e| DhcpStoreError::RecordUnreadable(e.to_string()))?;
        atomic_write(&self.path, &bytes)
    }

    /// Stores the deadline with the boot clock at `now` as its mark.
    pub fn write(&self, until: BootMs, now: BootMs) -> Result<(), DhcpStoreError> {
        self.put(&SettleDoc {
            until: until.get(),
            mark: now.get(),
        })
    }

    /// The stored deadline; `None` when there is no file.
    pub fn read(&self) -> Result<Option<BootMs>, DhcpStoreError> {
        Ok(self.get()?.map(|d| BootMs::new(d.until)))
    }

    /// The stored deadline and its boot-clock mark; `None` when there is no file.
    pub fn read_with_mark(&self) -> Result<Option<(BootMs, BootMs)>, DhcpStoreError> {
        Ok(self
            .get()?
            .map(|d| (BootMs::new(d.until), BootMs::new(d.mark))))
    }

    /// Moves the mark to `now`; the deadline stays unchanged. No file is no change.
    pub fn set_mark(&self, now: BootMs) -> Result<(), DhcpStoreError> {
        if let Some(mut d) = self.get()? {
            d.mark = now.get();
            self.put(&d)?;
        }
        Ok(())
    }

    /// Crash-idempotent start-up rewrite: shifts the deadline by `now - mark` and records `now`
    /// as the new mark atomically. Returns the offset applied, or `None` when no file exists.
    pub fn rewrite_to(&self, now: BootMs) -> Result<Option<DurMs>, DhcpStoreError> {
        if let Some(d) = self.get()? {
            let off = now.since(BootMs::new(d.mark));
            self.put(&SettleDoc {
                until: BootMs::new(d.until).plus(off).get(),
                mark: now.get(),
            })?;
            return Ok(Some(off));
        }
        Ok(None)
    }
}

type HeadTriple = (NodeId, u32, u64);

/// The record as stored: windows and removal times are boot-clock deadlines, so a mark and a
/// rewrite move them like every other stored time.
#[derive(Serialize, Deserialize)]
struct RecordDoc {
    format: u32,
    mark: i64,
    e: u64,
    v: u64,
    writer: NodeId,
    active: NodeId,
    set: BTreeSet<NodeId>,
    nonserving: BTreeSet<NodeId>,
    removed: BTreeSet<NodeId>,
    automatic: bool,
    voters: BTreeSet<NodeId>,
    mclt: i64,
    lease: i64,
    added: Vec<(NodeId, Vec<HeadTriple>)>,
    removed_wait: Vec<(NodeId, i64)>,
    mclt_win: Vec<(i64, i64)>,
    l_win: Vec<(i64, i64)>,
    heads: Vec<HeadTriple>,
}

fn heads_out(h: &RecordHeads) -> Vec<HeadTriple> {
    h.iter().map(|(g, n)| (g.owner, g.id, *n)).collect()
}

fn heads_in(v: &[HeadTriple]) -> RecordHeads {
    v.iter()
        .map(|(owner, id, n)| {
            (
                Gen {
                    owner: *owner,
                    id: *id,
                },
                *n,
            )
        })
        .collect()
}

fn doc_of(r: &NodeRecord, now: BootMs) -> RecordDoc {
    let at = |d: DurMs| now.plus(d).get();
    RecordDoc {
        format: 1,
        mark: now.get(),
        e: r.e,
        v: r.v,
        writer: r.writer,
        active: r.active,
        set: r.set.clone(),
        nonserving: r.nonserving.clone(),
        removed: r.removed.clone(),
        automatic: r.automatic,
        voters: r.voters.clone(),
        mclt: r.mclt,
        lease: r.lease,
        added: r.added.iter().map(|(n, h)| (*n, heads_out(h))).collect(),
        removed_wait: r.removed_wait.iter().map(|(n, d)| (*n, at(*d))).collect(),
        mclt_win: r.mclt_win.iter().map(|(m, d)| (*m, at(*d))).collect(),
        l_win: r.l_win.iter().map(|(m, d)| (*m, at(*d))).collect(),
        heads: heads_out(&r.heads),
    }
}

fn record_of(d: &RecordDoc) -> NodeRecord {
    let left = |t: i64| t.saturating_sub(d.mark).max(0);
    NodeRecord {
        e: d.e,
        v: d.v,
        writer: d.writer,
        active: d.active,
        set: d.set.clone(),
        nonserving: d.nonserving.clone(),
        removed: d.removed.clone(),
        automatic: d.automatic,
        voters: d.voters.clone(),
        mclt: d.mclt,
        lease: d.lease,
        added: d
            .added
            .iter()
            .map(|(n, h)| (*n, heads_in(h)))
            .collect::<BTreeMap<_, _>>(),
        removed_wait: d.removed_wait.iter().map(|(n, t)| (*n, left(*t))).collect(),
        mclt_win: d.mclt_win.iter().map(|(m, t)| (*m, left(*t))).collect(),
        l_win: d.l_win.iter().map(|(m, t)| (*m, left(*t))).collect(),
        heads: heads_in(&d.heads),
    }
}

/// A record read back: the record (windows as time left at `mark`) and the boot-clock mark it was
/// last written or marked at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordRead {
    /// The record.
    pub record: NodeRecord,
    /// The mark.
    pub mark: BootMs,
}

/// The single-node record file (rule 2).
#[derive(Clone, Debug)]
pub struct RecordFile {
    path: PathBuf,
}

impl RecordFile {
    /// A handle for `path`.
    pub fn new(path: &Path) -> Self {
        RecordFile {
            path: path.to_owned(),
        }
    }

    /// Whether the file exists.
    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    /// Writes the record, durable when this returns, with the boot clock at `now` as its mark.
    pub fn write(&self, rec: &NodeRecord, now: BootMs) -> Result<(), DhcpStoreError> {
        self.put(&doc_of(rec, now))
    }

    fn put(&self, doc: &RecordDoc) -> Result<(), DhcpStoreError> {
        let bytes =
            serde_json::to_vec(doc).map_err(|e| DhcpStoreError::RecordUnreadable(e.to_string()))?;
        atomic_write(&self.path, &bytes)
    }

    fn get(&self) -> Result<Option<RecordDoc>, DhcpStoreError> {
        match std::fs::read(&self.path) {
            Ok(b) => {
                let d: RecordDoc = serde_json::from_slice(&b)
                    .map_err(|e| DhcpStoreError::RecordUnreadable(e.to_string()))?;
                if d.format != 1 {
                    return Err(DhcpStoreError::RecordUnreadable(format!(
                        "unknown record format {}",
                        d.format
                    )));
                }
                Ok(Some(d))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(DhcpStoreError::RecordUnreadable(e.to_string())),
        }
    }

    /// Reads the record; `None` when there is no file, an error when it cannot be read.
    pub fn read(&self) -> Result<Option<RecordRead>, DhcpStoreError> {
        Ok(self.get()?.map(|d| RecordRead {
            mark: BootMs::new(d.mark),
            record: record_of(&d),
        }))
    }

    /// The mark alone.
    pub fn mark(&self) -> Result<Option<BootMs>, DhcpStoreError> {
        Ok(self.get()?.map(|d| BootMs::new(d.mark)))
    }

    /// Moves the mark to `now`; the windows keep their deadlines. No file is no change.
    pub fn set_mark(&self, now: BootMs) -> Result<(), DhcpStoreError> {
        if let Some(mut d) = self.get()? {
            d.mark = now.get();
            self.put(&d)?;
        }
        Ok(())
    }

    /// Crash-idempotent start-up rewrite: shifts every deadline by `now - mark` and records `now`
    /// as the new mark atomically. Returns the offset applied, or `None` when no file exists.
    pub fn rewrite_to(&self, now: BootMs) -> Result<Option<DurMs>, DhcpStoreError> {
        if let Some(mut d) = self.get()? {
            let offset = now.since(BootMs::new(d.mark));
            d.mark = now.get();
            for (_, t) in &mut d.removed_wait {
                *t = t.saturating_add(offset);
            }
            for (_, t) in d.mclt_win.iter_mut().chain(d.l_win.iter_mut()) {
                *t = t.saturating_add(offset);
            }
            self.put(&d)?;
            return Ok(Some(offset));
        }
        Ok(None)
    }
}
