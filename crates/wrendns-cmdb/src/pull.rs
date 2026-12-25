// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.11a; design `docs/design/cmdb-companion.md` section 3.3) - the pull loop.
//!
//! The companion reads `GET /api/v1/observations?after=<epoch>.<seq>` every 60 seconds, and at
//! once while the node says there is more. A cursor the node cannot continue (410
//! `snapshot_required`: a restart, a failover, a ring that moved past it) is answered by paging
//! `GET /api/v1/observations/snapshot` and resuming from the snapshot's cursor. A record the
//! companion does not see in a complete snapshot is marked `gone` only at the second one.
//!
//! The loop only reads: the node's state changes by nothing but its last-pull time, and a
//! companion that is stopped costs it nothing. One transaction per page, so the companion writes
//! in a few batches an hour.

use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;

use crate::ingest::{self, Batch, Channel, Refused, Summary};
use crate::store::{Db, Result};

/// How often the loop pulls.
pub const INTERVAL: Duration = Duration::from_secs(60);
/// The most pages one `pull_once` reads (a node with more waiting is asked again at once).
const MAX_PAGES: usize = 10_000;

/// A page of observations, as `GET /api/v1/observations` answers.
#[derive(Debug, Clone, Deserialize)]
pub struct Page {
    pub producer: String,
    pub epoch: String,
    #[serde(default)]
    pub floor: u64,
    pub next: String,
    #[serde(default)]
    pub more: bool,
    #[serde(default)]
    pub items: Vec<Value>,
}

/// A page of the snapshot, as `GET /api/v1/observations/snapshot` answers.
#[derive(Debug, Clone, Deserialize)]
pub struct SnapPage {
    pub producer: String,
    pub epoch: String,
    pub cursor: String,
    #[serde(default)]
    pub next: Option<String>,
    #[serde(default)]
    pub items: Vec<Value>,
}

/// Why a read failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FeedError {
    /// 410 `snapshot_required`: take a snapshot.
    #[error("the cursor can't continue: take a snapshot")]
    SnapshotRequired,
    /// Another status, with the node's words.
    #[error("the node answered {0}: {1}")]
    Status(u16, String),
    /// The node could not be reached or its answer could not be read.
    #[error("{0}")]
    Transport(String),
}

/// The node's feed, read-only. The real one is [`crate::client::HttpFeed`]; tests give a fake.
#[allow(async_fn_in_trait)]
pub trait Feed {
    /// A page after `after` (`<epoch>.<seq>`); `None` asks from the start, which a node answers
    /// with `SnapshotRequired`.
    async fn page(&self, after: Option<&str>) -> std::result::Result<Page, FeedError>;
    /// A page of the snapshot; `after` is the previous page's `next`.
    async fn snapshot(&self, after: Option<&str>) -> std::result::Result<SnapPage, FeedError>;
}

/// What one `pull_once` did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pulled {
    pub pages: u64,
    pub summary: Summary,
    pub refused: u64,
    /// A snapshot was taken (and swept).
    pub snapshot: bool,
    /// Records marked gone by the sweep.
    pub gone: u64,
}

/// Why a pull stopped short.
#[derive(Debug, thiserror::Error)]
pub enum PullError {
    #[error("{0}")]
    Feed(#[from] FeedError),
    #[error("{0}")]
    Store(#[from] crate::store::Error),
}

const CURSOR: &str = "pull.cursor";
/// How long a snapshot that did not bring the missing bodies keeps the next one off.
const SNAPSHOT_BACKOFF_MS: i64 = 600_000;

fn add(into: &mut Summary, s: &Summary) {
    into.stored += s.stored;
    into.replaced += s.replaced;
    into.duplicate += s.duplicate;
    into.stale += s.stale;
    into.outbound_stored += s.outbound_stored;
    into.outbound_capped += s.outbound_capped;
    into.unknown_body += s.unknown_body;
    into.no_room += s.no_room;
    into.minted += s.minted;
    into.unlinked += s.unlinked;
}

/// The cursor the loop resumes from (none before the first pull).
pub fn cursor(db: &Db) -> Result<Option<String>> {
    db.read(|tx| tx.meta(CURSOR))
}

fn note(db: &Db, now_ms: i64, error: Option<&str>) -> Result<()> {
    db.write(|tx| {
        tx.set_meta("pull.last_ms", &now_ms.to_string())?;
        match error {
            None => {
                tx.set_meta("pull.last_ok_ms", &now_ms.to_string())?;
                tx.set_meta("pull.error", "")
            }
            Some(e) => tx.set_meta("pull.error", e),
        }
    })
}

/// One round of the loop against the node `peer`: pages after the cursor until the node has no
/// more, or a snapshot when the cursor is missing, cannot continue, or a `seen` named a body the
/// companion does not hold. `now_ms` is the clock, so a test fixes it.
pub async fn pull_once<F: Feed>(
    db: &Db,
    feed: &F,
    peer: &str,
    now_ms: i64,
) -> std::result::Result<Pulled, PullError> {
    let mut out = Pulled::default();
    let result = round(db, feed, peer, now_ms, &mut out).await;
    match &result {
        Ok(()) => note(db, now_ms, None)?,
        Err(e) => note(db, now_ms, Some(&e.to_string()))?,
    }
    result.map(|()| out)
}

async fn round<F: Feed>(
    db: &Db,
    feed: &F,
    peer: &str,
    now_ms: i64,
    out: &mut Pulled,
) -> std::result::Result<(), PullError> {
    // A snapshot asked for because a body is missing is not asked for again for ten minutes when
    // the one just taken did not bring it (a record the caps keep out, say): no snapshot every
    // tick without end.
    let blocked = db
        .read(|tx| tx.meta("pull.snap_block_until"))?
        .and_then(|v| v.parse::<i64>().ok())
        .is_some_and(|until| until > now_ms);
    let mut need_snapshot = cursor(db)?.is_none()
        || (!blocked && db.read(|tx| tx.meta("pull.need_snapshot"))?.as_deref() == Some("1"));
    let mut snapped = false;
    // The snapshot about to be taken is for a body that is missing, not for a cursor.
    let mut for_body = false;
    for _ in 0..MAX_PAGES {
        if need_snapshot {
            // One snapshot a round: a node that still sends what the companion does not hold is
            // asked again at the next tick, not in a loop.
            if snapped {
                db.write(|tx| {
                    tx.set_meta("pull.need_snapshot", "0")?;
                    tx.set_meta(
                        "pull.snap_block_until",
                        &(now_ms + SNAPSHOT_BACKOFF_MS).to_string(),
                    )
                })?;
                return Ok(());
            }
            snapshot(db, feed, peer, now_ms, out).await?;
            if for_body {
                // At most one such snapshot in ten minutes, whether or not it brought the body.
                db.write(|tx| {
                    tx.set_meta(
                        "pull.snap_block_until",
                        &(now_ms + SNAPSHOT_BACKOFF_MS).to_string(),
                    )
                })?;
            }
            need_snapshot = false;
            snapped = true;
            continue;
        }
        let after = cursor(db)?;
        match feed.page(after.as_deref()).await {
            Ok(p) => {
                out.pages += 1;
                let more = p.more;
                let (sum, refused) =
                    store_page(db, peer, now_ms, 0, p.items, Some((&p.next, &p.epoch)))?;
                add(&mut out.summary, &sum);
                out.refused += refused.len() as u64;
                if sum.unknown_body > 0 && !blocked {
                    // A `seen` of a body the companion does not hold (after a restore, a
                    // retention that dropped it): a snapshot brings every body again.
                    need_snapshot = true;
                    for_body = true;
                    continue;
                }
                if !more {
                    return Ok(());
                }
            }
            Err(FeedError::SnapshotRequired) => need_snapshot = true,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Stores a page in one transaction and moves the cursor with it.
fn store_page(
    db: &Db,
    peer: &str,
    now_ms: i64,
    snap: i64,
    items: Vec<Value>,
    cursor: Option<(&str, &str)>,
) -> Result<(Summary, Vec<Refused>)> {
    db.write(|tx| {
        let mut batch = Batch::start(tx, peer, now_ms, snap)?;
        let r = ingest::ingest_values(tx, &mut batch, items, Channel::Feed)?;
        if let Some((next, epoch)) = cursor {
            tx.set_meta(CURSOR, next)?;
            tx.set_meta("pull.epoch", epoch)?;
            if r.0.unknown_body == 0 {
                tx.set_meta("pull.need_snapshot", "0")?;
            }
        }
        if r.0.unknown_body > 0 {
            tx.set_meta("pull.need_snapshot", "1")?;
        }
        Ok(r)
    })
}

async fn snapshot<F: Feed>(
    db: &Db,
    feed: &F,
    peer: &str,
    now_ms: i64,
    out: &mut Pulled,
) -> std::result::Result<(), PullError> {
    let snap: i64 = db
        .read(|tx| tx.meta("snap.no"))?
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
        + 1;
    db.write(|tx| tx.set_meta("snap.no", &snap.to_string()))?;
    let mut after: Option<String> = None;
    let mut resume: Option<(String, String, String)> = None;
    loop {
        let p = feed.snapshot(after.as_deref()).await?;
        out.pages += 1;
        // The first page's cursor is where to resume once the last page is read.
        match &resume {
            None => resume = Some((p.cursor.clone(), p.epoch.clone(), p.producer.clone())),
            Some((_, epoch, producer)) if *epoch != p.epoch || *producer != p.producer => {
                // A failover or a restart in the middle: the pages are of two snapshots, and
                // neither is complete. Nothing is swept; the next tick starts again.
                return Err(FeedError::Transport(
                    "the producer changed while a snapshot was being read".into(),
                )
                .into());
            }
            Some(_) => {}
        }
        let (sum, refused) = store_page(db, peer, now_ms, snap, p.items, None)?;
        add(&mut out.summary, &sum);
        out.refused += refused.len() as u64;
        match p.next {
            Some(n) => after = Some(n),
            None => break,
        }
    }
    // Complete: sweep the records it did not carry, then resume from its cursor.
    let gone = db.write(|tx| {
        let g = ingest::sweep_at(tx, peer, snap, now_ms)?;
        if let Some((c, e, _)) = &resume {
            tx.set_meta(CURSOR, c)?;
            tx.set_meta("pull.epoch", e)?;
        }
        tx.set_meta("pull.need_snapshot", "0")?;
        tx.bump_meta("pull.snapshots", 1)?;
        Ok(g)
    })?;
    out.snapshot = true;
    out.gone += gone;
    Ok(())
}

/// The loop: pulls every [`INTERVAL`] (at once again while there is more), forever. A failed pull
/// is logged and tried again on the next tick; nothing here stops the process.
pub async fn run<F: Feed>(db: std::sync::Arc<Db>, feed: F, peer: String) {
    loop {
        let now = crate::now_ms();
        match pull_once(&db, &feed, &peer, now).await {
            Ok(p) => tracing::debug!(pages = p.pages, snapshot = p.snapshot, "pull ok"),
            Err(e) => tracing::warn!(error = %e, "pull failed"),
        }
        tokio::time::sleep(INTERVAL).await;
    }
}
