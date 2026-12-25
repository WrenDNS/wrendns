//! Query-log ship mode (REQ: CLU-007; T5.8, ADR-055): store-and-forward to another node.
//!
//! A node with `[telemetry] mode = "ship"` writes its query log as usual, but bounded to
//! `[telemetry.ship] buffer_bytes`, and closes a segment part at least every `interval_secs`.
//! [`run`] delivers closed parts, oldest first, to the target node (the primary by default)
//! over the cluster channel in chunks. It deletes each part only once the target has verified
//! and stored the whole file. While the target is unreachable, parts wait in the buffer, and
//! the oldest give way when it's full.
//!
//! The receiver keeps them unchanged (the same columnar files, so nothing is re-encoded)
//! under `<data_dir>/qlog-nodes/<node-id>/`, with its own retention. Its query-log search
//! includes them, labelled with the node they came from. Every row lives in exactly one place
//! (the sender's buffer until delivered, then the receiver), so federated reads never count
//! a row twice.
//!
//! None of this is on the query path: the shipper is a background task, and the receiver
//! runs on blocking threads (CLU-004).

use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};
use wrendns_cluster::net::Cluster;
use wrendns_store::qlog::{SegmentId, list_segments, retention, segment_path};

/// The RPC that carries one chunk of a segment.
pub(crate) const KIND: &str = "qlog.put";
/// Bytes per chunk (well under the 1 MiB frame limit).
const CHUNK: usize = 512 * 1024;
/// Largest segment accepted (a part closes every few minutes; this is far beyond that).
const MAX_SEGMENT: u64 = 256 << 20;
/// How often the shipper looks for closed parts.
const EVERY: Duration = Duration::from_secs(15);
/// How long one chunk may take.
const CHUNK_DEADLINE: Duration = Duration::from_secs(30);

/// REQ: CLU-007 (T9.3) — the RPC that carries a node's recent per-minute counts.
pub(crate) const ROLLUP_KIND: &str = "rollup.put";
/// Minutes re-sent each time (covers late events and a target that was briefly away).
const ROLLUP_WINDOW_S: u64 = 30 * 60;

/// `[start u64][len u32][encoded Counts]...`, big-endian.
fn encode_minutes(rows: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (start, data) in rows {
        out.extend_from_slice(&start.to_be_bytes());
        out.extend_from_slice(&u32::try_from(data.len()).unwrap_or(0).to_be_bytes());
        out.extend_from_slice(data);
    }
    out
}

fn decode_minutes(mut b: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, String> {
    let mut rows = Vec::new();
    while !b.is_empty() {
        let start = b
            .get(..8)
            .and_then(|x| <[u8; 8]>::try_from(x).ok())
            .map(u64::from_be_bytes);
        let len = b
            .get(8..12)
            .and_then(|x| <[u8; 4]>::try_from(x).ok())
            .map(u32::from_be_bytes);
        let (Some(start), Some(len)) = (start, len) else {
            return Err("short minute".into());
        };
        let len = usize::try_from(len).map_err(|e| e.to_string())?;
        let data = b.get(12..12 + len).ok_or("short minute data")?;
        rows.push((start, data.to_vec()));
        b = &b[12 + len..];
        if rows.len() > 2 * 1440 {
            return Err("too many minutes".into());
        }
    }
    Ok(rows)
}

/// Stores minutes `peer` (its mTLS node ID) sent (T9.3).
pub(crate) fn receive_rollups(
    db: &wrendns_store::rollup::Rollups,
    peer: &str,
    body: &[u8],
) -> Result<Vec<u8>, String> {
    if !valid_node_id(peer) {
        return Err("bad node ID".into());
    }
    let rows = decode_minutes(body)?;
    db.put_shipped(peer, &rows).map_err(|e| e.to_string())?;
    Ok(b"ok".to_vec())
}

/// REQ: CLU-007 (T9.3) — a node in ship mode sends its recent per-minute counts to the same
/// target as its query log, so the dashboard keeps them after the node is gone (an
/// ephemeral pod restarts with an empty volume).
pub(crate) async fn run_rollups(
    cluster: Arc<Cluster>,
    db: Arc<wrendns_store::rollup::Rollups>,
    to: Option<String>,
    every: Duration,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            () = tokio::time::sleep(every) => {}
            r = stop.changed() => if r.is_err() || *stop.borrow() { return; },
        }
        let me = cluster.identity.meta.node_id.clone();
        let Some(t) = target(&cluster, to.as_deref()).filter(|t| *t != me) else {
            continue;
        };
        let now = now_s();
        let d = Arc::clone(&db);
        let rows = tokio::task::spawn_blocking(move || {
            d.range(
                wrendns_store::rollup::Level::Minute,
                now.saturating_sub(ROLLUP_WINDOW_S),
                now,
            )
        })
        .await;
        let Ok(Ok(rows)) = rows else { continue };
        if rows.is_empty() {
            continue;
        }
        let rows: Vec<(u64, Vec<u8>)> = rows
            .iter()
            .map(|(s, c)| (*s, wrendns_store::rollup::encode(c)))
            .collect();
        if let Err(e) = cluster
            .call(&t, ROLLUP_KIND, encode_minutes(&rows), CHUNK_DEADLINE)
            .await
        {
            debug!("rollup shipping: {e}");
        }
    }
}

/// Where a node keeps the query logs others ship to it.
pub(crate) fn shipped_root(data_dir: &str) -> PathBuf {
    Path::new(data_dir).join("qlog-nodes")
}

/// Shipped query logs present here: `(source node ID, its directory)`.
pub(crate) fn shipped_dirs(data_dir: &str) -> Vec<(String, PathBuf)> {
    let Ok(rd) = std::fs::read_dir(shipped_root(data_dir)) else {
        return Vec::new();
    };
    let mut v: Vec<(String, PathBuf)> = rd
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .filter_map(|e| Some((e.file_name().to_str()?.to_owned(), e.path())))
        .filter(|(id, _)| valid_node_id(id))
        .collect();
    v.sort();
    v
}

/// Node IDs are lowercase hex; anything else never becomes a path.
fn valid_node_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Shipping counters (for `/metrics`).
#[derive(Debug, Default)]
pub(crate) struct Stats {
    pub(crate) segments_shipped: AtomicU64,
    pub(crate) bytes_shipped: AtomicU64,
    pub(crate) errors: AtomicU64,
    /// Closed parts waiting to be delivered.
    pub(crate) pending: AtomicU64,
    pub(crate) segments_received: AtomicU64,
    pub(crate) last_error: Mutex<Option<String>>,
}

/// One chunk's description; the chunk's bytes follow it in the RPC body.
#[derive(Debug, Serialize, Deserialize)]
struct Chunk {
    hour: u64,
    node: u16,
    part: u32,
    offset: u64,
    total: u64,
    /// BLAKE3 of the whole file, hex.
    hash: String,
}

fn encode(c: &Chunk, data: &[u8]) -> Vec<u8> {
    let head = serde_json::to_vec(c).unwrap_or_default();
    let mut out = Vec::with_capacity(4 + head.len() + data.len());
    out.extend_from_slice(&u32::try_from(head.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&head);
    out.extend_from_slice(data);
    out
}

fn decode(body: &[u8]) -> Result<(Chunk, &[u8]), String> {
    let len = body
        .get(..4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(u32::from_be_bytes)
        .ok_or("short chunk")?;
    let len = usize::try_from(len).map_err(|e| e.to_string())?;
    let head = body.get(4..4 + len).ok_or("short chunk header")?;
    let c: Chunk = serde_json::from_slice(head).map_err(|e| format!("bad chunk header: {e}"))?;
    Ok((c, &body[4 + len..]))
}

/// Stores one chunk from `peer` (its mTLS node ID). Answers `done` once the whole file is
/// verified and in place, `more` before that.
pub(crate) fn receive(
    data_dir: &str,
    peer: &str,
    body: &[u8],
    retention_days: u32,
    retention_bytes: u64,
    stats: &Stats,
) -> Result<Vec<u8>, String> {
    if !valid_node_id(peer) {
        return Err("unexpected node ID".into());
    }
    let (c, data) = decode(body)?;
    if c.total > MAX_SEGMENT || c.offset + data.len() as u64 > c.total {
        return Err(format!(
            "segment too large or chunk out of range ({} bytes)",
            c.total
        ));
    }
    // REQ: CLU-007 (T10.7) — only hours this node keeps: a segment past retention, or more
    // than a day ahead of this node's clock, is acknowledged and dropped (retention would
    // delete it, and an error would make the sender retry it forever).
    let now_hour = now_s() / 3600;
    if c.hour > now_hour + 24
        || now_hour.saturating_sub(c.hour) > u64::from(retention_days.max(1)) * 24
    {
        debug!(
            node = peer,
            hour = c.hour,
            "shipped segment outside retention: dropped"
        );
        return Ok(b"done".to_vec());
    }
    let dir = shipped_root(data_dir).join(peer);
    let incoming = dir.join(".incoming");
    std::fs::create_dir_all(&incoming).map_err(|e| e.to_string())?;
    let tmp = incoming.join(format!("{}-{}-{}.seg.part", c.hour, c.node, c.part));
    let io = |e: io::Error| e.to_string();
    let mut f = if c.offset == 0 {
        // REQ: CLU-007 (T10.7) — a sender has a few segments in flight at most: unfinished
        // ones aren't counted by retention, so they'd otherwise fill the disk.
        let open = std::fs::read_dir(&incoming)
            .map_or(0, |d| d.flatten().filter(|e| e.path() != tmp).count());
        if open >= MAX_IN_FLIGHT {
            return Err(format!(
                "{open} segments from this node are still unfinished; finish or wait for them"
            ));
        }
        std::fs::File::create(&tmp).map_err(io)?
    } else {
        let f = std::fs::OpenOptions::new()
            .append(true)
            .open(&tmp)
            .map_err(io)?;
        let have = f.metadata().map_err(io)?.len();
        if have != c.offset {
            return Err(format!("expected offset {have}, got {}", c.offset));
        }
        f
    };
    f.write_all(data).map_err(io)?;
    if c.offset + (data.len() as u64) < c.total {
        return Ok(b"more".to_vec());
    }
    f.sync_all().map_err(io)?;
    drop(f);
    let mut bytes = Vec::new();
    std::fs::File::open(&tmp)
        .and_then(|mut f| f.read_to_end(&mut bytes))
        .map_err(io)?;
    if blake3::hash(&bytes).to_hex().as_str() != c.hash {
        let _ = std::fs::remove_file(&tmp);
        return Err("checksum mismatch; resend".into());
    }
    let dest = segment_path(&dir, c.hour, c.node, c.part);
    if let Some(p) = dest.parent() {
        std::fs::create_dir_all(p).map_err(io)?;
    }
    std::fs::rename(&tmp, &dest).map_err(io)?;
    stats.segments_received.fetch_add(1, Ordering::Relaxed);
    sweep_partials(data_dir, now_s());
    if let Err(e) = retention::enforce(&dir, now_hour, retention_days, retention_bytes, None) {
        warn!(node = peer, "shipped query log retention: {e}");
    }
    Ok(b"done".to_vec())
}

/// Unfinished segments a sender may have at once (it sends one at a time).
const MAX_IN_FLIGHT: usize = 4;

/// How long a half-received segment may wait for the rest of it.
const PARTIAL_MAX_AGE: Duration = Duration::from_hours(24);

/// REQ: CLU-007 (review 05-11) — at most once an hour, removes half-received segments
/// (`.incoming/*.part`) older than a day, under every sender: a transfer that stopped, or a
/// resolver pod that died mid-way (its node ID is never used again, so nothing retries it).
fn sweep_partials(data_dir: &str, now_s: u64) {
    static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let last = LAST.load(Ordering::Relaxed);
    if now_s.saturating_sub(last) < 3600
        || LAST
            .compare_exchange(last, now_s, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
    {
        return;
    }
    let removed = remove_partials(&shipped_root(data_dir), PARTIAL_MAX_AGE);
    if removed > 0 {
        info!(
            files = removed,
            "shipped query log: removed half-received segments older than a day"
        );
    }
}

/// Removes `<root>/<sender>/.incoming/*.part` files last written more than `max_age` ago.
fn remove_partials(root: &std::path::Path, max_age: Duration) -> usize {
    let Ok(senders) = std::fs::read_dir(root) else {
        return 0;
    };
    let mut removed = 0;
    for sender in senders.flatten() {
        let Ok(files) = std::fs::read_dir(sender.path().join(".incoming")) else {
            continue;
        };
        for f in files.flatten() {
            let path = f.path();
            let stale = f
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > max_age);
            if stale
                && path.extension().is_some_and(|e| e == "part")
                && std::fs::remove_file(&path).is_ok()
            {
                removed += 1;
            }
        }
    }
    removed
}

fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The node this node ships to: `to` (a node ID or site) or the primary, if reachable.
fn target(cluster: &Cluster, to: Option<&str>) -> Option<String> {
    match to {
        None => cluster.reachable_primary(),
        Some(t) => {
            let reachable = cluster.reachable_peers();
            cluster
                .members()
                .into_iter()
                .find(|m| (m.node_id == t || m.site == t) && reachable.contains(&m.node_id))
                .map(|m| m.node_id)
        }
    }
}

/// Closed parts, oldest first: every segment except the newest (the one being written).
fn closed(qlog: &Path) -> Vec<(SegmentId, PathBuf)> {
    let mut segs = list_segments(qlog).unwrap_or_default();
    segs.sort_by_key(|(id, _)| *id);
    segs.pop();
    segs
}

/// Delivers one segment; `Ok` once the receiver has it all.
async fn ship_one(cluster: &Cluster, to: &str, id: SegmentId, path: &Path) -> Result<u64, String> {
    let p = path.to_owned();
    let bytes = tokio::task::spawn_blocking(move || std::fs::read(p))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    let total = bytes.len() as u64;
    if total > MAX_SEGMENT {
        return Err(format!(
            "{} is too large to ship ({total} bytes)",
            path.display()
        ));
    }
    let hash = blake3::hash(&bytes).to_hex().to_string();
    let mut offset = 0usize;
    loop {
        let end = (offset + CHUNK).min(bytes.len());
        let c = Chunk {
            hour: id.hour,
            node: id.node,
            part: id.part,
            offset: offset as u64,
            total,
            hash: hash.clone(),
        };
        let reply = cluster
            .call(to, KIND, encode(&c, &bytes[offset..end]), CHUNK_DEADLINE)
            .await?;
        if reply == b"done" {
            return Ok(total);
        }
        if end >= bytes.len() {
            return Err("the receiver didn't confirm the whole file".into());
        }
        offset = end;
    }
}

/// Deletes a delivered part and the date directories it leaves empty.
fn remove(qlog: &Path, path: &Path) {
    if let Err(e) = std::fs::remove_file(path) {
        warn!("couldn't remove shipped segment {}: {e}", path.display());
        return;
    }
    let mut d = path.parent();
    for _ in 0..3 {
        let Some(p) = d else { break };
        if p == qlog || std::fs::remove_dir(p).is_err() {
            break;
        }
        d = p.parent();
    }
}

/// REQ: CLU-010, OBS-003 (T26.7, ADR-1122 section 2) — whether `target` announces that it reads
/// query-log segment version 2 (the `qlog_answers` feature of the version exchange). A target that is
/// not among the members yet has not reported: it does not.
fn target_reads_v2(cluster: &Cluster, target: &str) -> bool {
    cluster
        .members()
        .iter()
        .any(|m| m.node_id == target && reads_v2(&m.features))
}

/// Whether a build that announced `features` reads query-log segment version 2.
fn reads_v2(features: &[String]) -> bool {
    wrendns_cluster::gate::knows(features, wrendns_cluster::gate::Feature::QlogAnswers)
}

/// REQ: CLU-010 (ADR-1122 section 2) — whether a closed part of `version` may go to the target now.
/// The receiver files a part as it is and an older build reads only version 1, so a version 2 part
/// goes only to a target known to read it (`reads_v2` is `None` with no target to ask).
fn may_ship(version: u16, reads_v2: Option<bool>) -> bool {
    version < wrendns_store::qlog::format::VERSION || reads_v2 == Some(true)
}

/// REQ: CLU-010 (ADR-1122 section 2) — what the writer is told about its target: `Some(true)` when
/// the log stays on this node (the target is this node, or the primary with no other target: the
/// local reader reads version 2), the target's announcement when it is another node, and `None`
/// with no target (the last answer stands). `local` is "ship mode without a target, on the primary".
fn decide_reads_v2(
    target: Option<&str>,
    me: &str,
    local: bool,
    target_v2: impl Fn(&str) -> bool,
) -> Option<bool> {
    match target {
        Some(t) if t == me => Some(true),
        Some(t) => Some(target_v2(t)),
        None if local => Some(true),
        None => None,
    }
}

/// The version of the segment file at `path` (0 when it can't be read).
fn segment_version(path: &Path) -> u16 {
    let mut head = [0u8; 6];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .ok()
        .filter(|()| &head[..4] == wrendns_store::qlog::format::SEGMENT_MAGIC)
        .map_or(0, |()| u16::from_le_bytes([head[4], head[5]]))
}

/// The shipper: until `stop`, delivers closed parts of `qlog` to the target. `writer` is the
/// query-log writer's counters: it keeps writing version 1 until the target reads version 2 (or the log stays on this node).
pub(crate) async fn run(
    cluster: Arc<Cluster>,
    qlog: PathBuf,
    to: Option<String>,
    stats: Arc<Stats>,
    writer: Option<Arc<wrendns_store::qlog::Stats>>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    info!(
        to = to.as_deref().unwrap_or("the primary"),
        "query log ship mode: delivering closed parts"
    );
    let mut said_self = false;
    loop {
        let parts = closed(&qlog);
        stats.pending.store(parts.len() as u64, Ordering::Relaxed);
        let me = cluster.identity.meta.node_id.clone();
        let tgt = target(&cluster, to.as_deref());
        // REQ: CLU-010 (ADR-1122 section 2) — the next part is written in version 2 once the
        // target reads it; with no target known the last answer stands (version 1 at the start).
        let local = to.is_none() && cluster.is_primary();
        let reads_v2 =
            decide_reads_v2(tgt.as_deref(), &me, local, |t| target_reads_v2(&cluster, t));
        if let (Some(w), Some(v2)) = (&writer, reads_v2) {
            w.target_reads_v2.store(v2, Ordering::Relaxed);
        }
        match tgt {
            _ if parts.is_empty() => {}
            None if to.is_none() && cluster.is_primary() => {
                if !said_self {
                    info!(
                        "this node is the primary: its query log stays here (ship mode has no other target)"
                    );
                    said_self = true;
                }
            }
            None => debug!(
                "query log target unreachable; {} parts buffered",
                parts.len()
            ),
            Some(t) if t == me => {}
            Some(t) => {
                for (id, path) in parts {
                    // A part written in version 2 (before the target changed to an older build)
                    // waits: an older receiver would store it and not be able to read it.
                    if !may_ship(segment_version(&path), reads_v2) {
                        // The parts behind it (version 1 ones written after the switch) still go.
                        debug!("query log part {id:?} waits: its target does not read version 2");
                        continue;
                    }
                    match ship_one(&cluster, &t, id, &path).await {
                        Ok(n) => {
                            remove(&qlog, &path);
                            stats.segments_shipped.fetch_add(1, Ordering::Relaxed);
                            stats.bytes_shipped.fetch_add(n, Ordering::Relaxed);
                            stats.pending.fetch_sub(1, Ordering::Relaxed);
                        }
                        Err(e) => {
                            stats.errors.fetch_add(1, Ordering::Relaxed);
                            debug!("query log shipping paused: {e}");
                            *stats
                                .last_error
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner) = Some(e);
                            break;
                        }
                    }
                }
            }
        }
        tokio::select! {
            () = tokio::time::sleep(EVERY) => {}
            r = stop.changed() => if r.is_err() || *stop.borrow() { return; },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // REQ: CLU-007 (review 05-11) — half-received segments older than a day are removed under
    // every sender; fresh ones and other files stay.
    #[test]
    fn clu_007_stale_partial_segments_are_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let incoming = tmp.path().join("0123456789abcdef").join(".incoming");
        std::fs::create_dir_all(&incoming).unwrap();
        let stale = incoming.join("1-0-0.seg.part");
        let fresh = incoming.join("2-0-0.seg.part");
        let other = incoming.join("notes.txt");
        let two_days_ago = std::time::SystemTime::now() - 2 * PARTIAL_MAX_AGE;
        for p in [&stale, &fresh, &other] {
            std::fs::write(p, b"x").unwrap();
        }
        for p in [&stale, &other] {
            std::fs::File::options()
                .write(true)
                .open(p)
                .unwrap()
                .set_modified(two_days_ago)
                .unwrap();
        }
        assert_eq!(remove_partials(tmp.path(), PARTIAL_MAX_AGE), 1);
        assert!(!stale.exists() && fresh.exists() && other.exists());
    }

    // REQ: CLU-007 — a segment arrives in chunks, is verified, and lands under the sender's
    // node ID; a bad checksum or a hostile node ID never lands.
    #[test]
    fn clu_007_receiver_assembles_verifies_and_files_segments() {
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().to_str().unwrap();
        let stats = Stats::default();
        let file: Vec<u8> = (0..(CHUNK + 1000))
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let hash = blake3::hash(&file).to_hex().to_string();
        let chunk = |offset: usize, end: usize, hash: &str| {
            encode(
                &Chunk {
                    hour: now_s() / 3600,
                    node: 0,
                    part: 3,
                    offset: offset as u64,
                    total: file.len() as u64,
                    hash: hash.into(),
                },
                &file[offset..end],
            )
        };
        let put = |b: &[u8]| receive(dd, "abc123", b, 30, u64::MAX, &stats);
        assert_eq!(put(&chunk(0, CHUNK, &hash)).unwrap(), b"more");
        assert!(put(&chunk(10, 20, &hash)).is_err(), "out-of-order chunk");
        assert_eq!(put(&chunk(CHUNK, file.len(), &hash)).unwrap(), b"done");
        let dirs = shipped_dirs(dd);
        assert_eq!(dirs.len(), 1);
        assert_eq!(dirs[0].0, "abc123");
        let stored = std::fs::read(segment_path(&dirs[0].1, now_s() / 3600, 0, 3)).unwrap();
        assert_eq!(stored, file);
        // Wrong hash: refused, nothing filed.
        assert_eq!(put(&chunk(0, CHUNK, "00")).unwrap(), b"more");
        assert!(
            put(&chunk(CHUNK, file.len(), "00"))
                .unwrap_err()
                .contains("checksum")
        );
        assert!(receive(dd, "../etc", &chunk(0, 10, &hash), 30, u64::MAX, &stats).is_err());
        assert_eq!(stats.segments_received.load(Ordering::Relaxed), 1);
    }

    fn answer_ev(i: u64) -> wrendns_telemetry::QueryEvent {
        wrendns_telemetry::QueryEvent {
            ts_us: (now_s() / 3600) * 3_600_000_000 + i,
            client_ip: [1; 16],
            client_ref: 0,
            numbered: 0,
            group: 0,
            qtype: 1,
            qclass: 1,
            rcode: Some(0),
            status: wrendns_telemetry::Status::Forwarded,
            proto: wrendns_telemetry::Proto::Udp,
            flags: 0x8180,
            rule: None,
            upstream: 1,
            attempts: 1,
            t_total_us: 900,
            t_upstream_us: 800,
            resp_size: 60,
            answers: 1,
        }
    }

    /// Writes one closed part from a ship-mode builder (`ship`), with a row carrying an answer,
    /// and returns the data directory it wrote under.
    fn shipped_part(target_reads_v2: bool) -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("qlog");
        let mut b = wrendns_store::qlog::Builder::spawn(wrendns_store::qlog::Settings {
            dir: dir.clone(),
            node: 0,
            privacy: 0,
            flush_interval: Duration::from_secs(3600),
            fsync: false,
            retention_days: 30,
            retention_bytes: u64::MAX,
            rotate_after: Some(Duration::from_secs(300)),
            record_answers: true,
            ship: true,
        })
        .unwrap();
        // The shipper's decision, as `run` stores it from the target's announcement.
        b.stats()
            .target_reads_v2
            .store(target_reads_v2, Ordering::Relaxed);
        let mut m = [0u8; 16];
        m[10] = 0xFF;
        m[11] = 0xFF;
        m[12..].copy_from_slice(&[192, 0, 2, 7]);
        b.push_answer(&answer_ev(1), b"\x01a\x07example\x00", Some(m));
        drop(b);
        (tmp, dir)
    }

    // REQ: CLU-010, OBS-003 (T26.7, ADR-1122 section 2) — a node in ship mode writes segment
    // version 1 while its target does not announce `qlog_answers`: the part reaches an older receiver
    // (which files it as it is and reads only version 1) and its rows are readable there, with no
    // answer. A version 2 part waits for a target that reads it; the feature is in the version
    // exchange (an older build announces none).
    #[test]
    fn clu_010_qlog_v2_shipped_to_v1_receiver() {
        let old: Vec<String> = Vec::new();
        let new = wrendns_cluster::gate::own_features();
        assert!(!reads_v2(&old) && reads_v2(&new));
        // The old target: version 1 is written, may ship, and the receiver's search reads it.
        let (_keep, dir) = shipped_part(reads_v2(&old));
        let segs = list_segments(&dir).unwrap();
        assert_eq!(segs.len(), 1);
        let (id, path) = &segs[0];
        let bytes = std::fs::read(path).unwrap();
        assert_eq!(&bytes[..4], b"VQLG");
        // An older reader accepted exactly version 1 (`r.u16()? != VERSION`).
        assert_eq!(u16::from_le_bytes([bytes[4], bytes[5]]), 1);
        assert_eq!(segment_version(path), 1);
        assert!(may_ship(segment_version(path), Some(false)));
        let recv = tempfile::tempdir().unwrap();
        let dd = recv.path().to_str().unwrap();
        let hash = blake3::hash(&bytes).to_hex().to_string();
        let body = encode(
            &Chunk {
                hour: id.hour,
                node: id.node,
                part: id.part,
                offset: 0,
                total: bytes.len() as u64,
                hash,
            },
            &bytes,
        );
        let stats = Stats::default();
        assert_eq!(
            receive(dd, "abc123", &body, 30, u64::MAX, &stats).unwrap(),
            b"done"
        );
        let dirs = shipped_dirs(dd);
        let page = wrendns_store::qlog::search(
            &dirs[0].1,
            &wrendns_store::qlog::Filter::default(),
            10,
            None,
        )
        .unwrap();
        assert_eq!(page.rows.len(), 1, "the row is readable at the receiver");
        assert_eq!(page.rows[0].answer, None, "a version 1 part has no answer");
        // A target that reads version 2: the next part is version 2 and ships; to an old one it waits.
        let (_second, v2_dir) = shipped_part(reads_v2(&new));
        let p2 = list_segments(&v2_dir).unwrap().remove(0).1;
        assert_eq!(segment_version(&p2), 2);
        let page =
            wrendns_store::qlog::search(&v2_dir, &wrendns_store::qlog::Filter::default(), 10, None)
                .unwrap();
        assert_eq!(
            page.rows[0].answer.map(wrendns_telemetry::agg::client_text),
            Some("192.0.2.7".to_owned())
        );
        assert!(may_ship(2, Some(true)));
        assert!(
            !may_ship(2, Some(false)),
            "an old target is not sent version 2"
        );
        assert!(!may_ship(2, None), "nor with no target to ask");
        assert!(may_ship(1, None) && may_ship(1, Some(false)));
    }

    // REQ: CLU-010 (ADR-1122 section 2) - what the writer is told: a target announcing nothing keeps
    // version 1, an upgraded one gets version 2, a target that changes mid-stream follows, and a log
    // that stays here (the primary with no other target, or a target that is this node) is read by
    // this build, so it is version 2. A refused version 2 part does not hold the version 1 parts
    // behind it.
    #[test]
    fn clu_010_decide_reads_v2() {
        let old: Vec<String> = Vec::new();
        let new = wrendns_cluster::gate::own_features();
        let member = |t: &str| match t {
            "k8s-a" => reads_v2(&new),
            _ => reads_v2(&old),
        };
        assert_eq!(
            decide_reads_v2(Some("k8s-a"), "pi-01", false, member),
            Some(true)
        );
        assert_eq!(
            decide_reads_v2(Some("pi-02"), "pi-01", false, member),
            Some(false)
        );
        // Failover from an upgraded primary to one not yet upgraded: the answer follows.
        assert_eq!(
            decide_reads_v2(Some("pi-02"), "pi-01", false, member),
            Some(false)
        );
        assert_eq!(
            decide_reads_v2(Some("pi-01"), "pi-01", false, member),
            Some(true),
            "self"
        );
        assert_eq!(
            decide_reads_v2(None, "pi-01", true, member),
            Some(true),
            "primary"
        );
        assert_eq!(
            decide_reads_v2(None, "pi-01", false, member),
            None,
            "no target: unchanged"
        );
        // The parts a pass ships, in order, to an old target: version 2 waits, the rest go.
        let shipped: Vec<u16> = [1u16, 2, 1, 1]
            .into_iter()
            .filter(|v| may_ship(*v, Some(false)))
            .collect();
        assert_eq!(shipped, vec![1, 1, 1]);
    }

    // REQ: CLU-007 (T10.7) — a sender can't fill the disk with unfinished segments (a few in
    // flight at most), and a segment for an hour this node doesn't keep is acknowledged and
    // dropped (an error would stall the sender on it).
    #[test]
    fn clu_007_shipping_is_bounded() {
        let tmp = tempfile::tempdir().unwrap();
        let dd = tmp.path().to_str().unwrap();
        let stats = Stats::default();
        let start = |hour: u64, part: u32| {
            encode(
                &Chunk {
                    hour,
                    node: 0,
                    part,
                    offset: 0,
                    total: 100,
                    hash: "00".into(),
                },
                b"x",
            )
        };
        let hour = now_s() / 3600;
        let put = |b: &[u8]| receive(dd, "abc123", b, 7, u64::MAX, &stats);
        for part in 0..4 {
            assert_eq!(put(&start(hour, part)).unwrap(), b"more");
        }
        assert!(
            put(&start(hour, 4)).unwrap_err().contains("unfinished"),
            "a fifth in flight"
        );
        assert_eq!(
            put(&start(hour, 0)).unwrap(),
            b"more",
            "restarting one is fine"
        );
        assert_eq!(
            put(&start(hour - 8 * 24, 9)).unwrap(),
            b"done",
            "past retention"
        );
        assert_eq!(put(&start(hour + 48, 9)).unwrap(), b"done", "far ahead");
        assert_eq!(stats.segments_received.load(Ordering::Relaxed), 0);
        assert_eq!(shipped_dirs(dd).len(), 1);
    }

    #[test]
    fn clu_007_only_closed_parts_ship() {
        let tmp = tempfile::tempdir().unwrap();
        for part in 0..3 {
            let p = segment_path(tmp.path(), 490_000, 0, part);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, b"x").unwrap();
        }
        let c = closed(tmp.path());
        assert_eq!(
            c.iter().map(|(id, _)| id.part).collect::<Vec<_>>(),
            [0, 1],
            "the newest is still being written"
        );
    }

    /// REQ: CLU-007 (T9.3) — minutes survive the trip and land per node; damaged bodies
    /// are refused.
    #[test]
    fn clu_007_rollup_minutes_ship() {
        let db = wrendns_store::rollup::Rollups::in_memory().unwrap();
        let c = wrendns_telemetry::agg::Counts {
            total: 7,
            ..Default::default()
        };
        let rows = vec![
            (600, wrendns_store::rollup::encode(&c)),
            (660, wrendns_store::rollup::encode(&c)),
        ];
        let body = encode_minutes(&rows);
        assert_eq!(receive_rollups(&db, "abc123", &body).unwrap(), b"ok");
        assert!(receive_rollups(&db, "abc123", &body[..body.len() - 1]).is_err());
        assert!(receive_rollups(&db, "../etc", &body).is_err());
        let got = db.shipped_range(0, 10_000, &[]).unwrap();
        assert_eq!(
            got.iter().map(|(s, c)| (*s, c.total)).collect::<Vec<_>>(),
            vec![(600, 7), (660, 7)]
        );
        assert!(
            db.shipped_range(0, 10_000, &["abc123".to_owned()])
                .unwrap()
                .is_empty(),
            "a live node isn't counted twice"
        );
    }
}
