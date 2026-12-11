// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-920 (T31.11a; design `docs/design/cmdb-companion.md` section 6.5) - `wrendns-cmdb
//! rebuild`: empties every derived and latest-state table and replays the retained observations
//! in `(window, observed_at, obs_id)` order, with the decision log applied.
//!
//! A uid comes from the decision log: the record's first `mint` decision names it, so a rebuild
//! never mints a second uid for a record that had one, and the rebuilt CIs carry the same uids.
//! The merges of the decision log are applied after the replay, in the order they were made;
//! aliases are append-only and are never emptied.

use wrendns_observation::{Kind, ObsId, SourceSystem};

use crate::ingest::{self, Batch};
use crate::store::{Db, Result, Tx};

/// What a rebuild did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Observations replayed (a run counts as its first and last window).
    pub replayed: u64,
    pub cis: u64,
    pub crosswalk_rows: u64,
    /// Stored observations whose body could not be read back (skipped).
    pub unreadable: u64,
}

/// Rebuilds the derived and latest-state tables from the retained observations.
pub fn rebuild(db: &Db, now_ms: i64) -> Result<Report> {
    db.write(|tx| rebuild_in(tx, now_ms))
}

#[allow(clippy::too_many_lines)]
fn rebuild_in(tx: &Tx<'_>, now_ms: i64) -> Result<Report> {
    let mut rep = Report::default();
    tx.c.execute_batch(
        "DELETE FROM xwalk;
         DELETE FROM ci;
         DELETE FROM ci_ident;
         DELETE FROM site_xwalk WHERE method NOT IN ('manual', 'crosswalk');
         UPDATE source_record SET body = NULL, state = 'present', miss = 0, last_obs = 0,
                ci_category = NULL, ci_class = NULL, name = NULL;",
    )?;
    let windows: Vec<i64> = {
        let mut st = tx.c.prepare(
            "SELECT window FROM obs_window WHERE outbound = 0
             UNION SELECT first_window FROM obs_run
             UNION SELECT last_window FROM obs_run ORDER BY 1",
        )?;
        st.query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    let mut triple = tx.c.prepare_cached(
        "SELECT source_system, source_instance, source_record_id, origin, snap
         FROM source_record WHERE rid = ?1",
    )?;
    let mut batch = Batch::start(tx, "", now_ms, 0)?;
    for w in windows {
        // Rows of one window: the window rows, then the runs that start or end here. Each is
        // (observed_at, obs_id, rid, kind, body); the order is (observed_at, obs_id).
        struct Item {
            at: i64,
            id: Vec<u8>,
            rid: i64,
            gone: bool,
            body: String,
        }
        let mut items: Vec<Item> = Vec::new();
        {
            let mut st = tx.c.prepare_cached(
                "SELECT observed_at, obs_id, rid, kind, body FROM obs_window
                 WHERE window = ?1 AND outbound = 0",
            )?;
            for row in st.query_map([w], |r| {
                Ok(Item {
                    at: r.get(0)?,
                    id: r.get(1)?,
                    rid: r.get(2)?,
                    gone: r.get::<_, i64>(3)? == 2,
                    body: r.get(4)?,
                })
            })? {
                items.push(row?);
            }
            let mut st = tx.c.prepare_cached(
                "SELECT rid, gone, body FROM obs_run WHERE first_window = ?1 OR last_window = ?1",
            )?;
            for row in st.query_map([w], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })? {
                let (rid, gone, body) = row?;
                items.push(Item {
                    at: w.saturating_mul(1000),
                    id: Vec::new(),
                    rid,
                    gone: gone != 0,
                    body,
                });
            }
        }
        items.sort_by(|a, b| (a.at, &a.id).cmp(&(b.at, &b.id)));
        for it in items {
            let (system, instance, record, origin, snap): (String, String, String, String, i64) =
                triple.query_row([it.rid], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })?;
            let Some((mut obs, _ann)) = ingest::read_body(tx, &it.body)? else {
                rep.unreadable += 1;
                continue;
            };
            let Ok(ss) = SourceSystem::new(&system) else {
                rep.unreadable += 1;
                continue;
            };
            obs.source_system = ss;
            obs.source_instance = instance;
            obs.source_record_id = record;
            obs.observed_at = it.at;
            obs.window = w;
            // A body is present whatever the window row said: a `seen` rebuilds as a `full`.
            obs.kind = if it.gone { Kind::Gone } else { Kind::Full };
            obs.obs_id = ObsId::compute(
                obs.source_system.as_str(),
                &obs.source_instance,
                &obs.source_record_id,
                obs.observed_at,
            );
            ingest::update_state(tx, &mut batch, it.rid, &it.body, &obs, &origin, snap)?;
            rep.replayed += 1;
        }
    }
    drop(triple);
    // The merges, in the order they were made.
    let merges: Vec<(String, String)> = {
        let mut st =
            tx.c.prepare("SELECT uid, detail FROM decision WHERE kind = 'merge' ORDER BY id")?;
        st.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        })?
        .filter_map(std::result::Result::ok)
        .filter_map(|(into, d)| {
            let v: serde_json::Value = serde_json::from_str(&d?).ok()?;
            Some((into, v.get("from")?.as_str()?.to_owned()))
        })
        .collect()
    };
    for (into, from) in merges {
        crate::identity::move_rows(tx, &into, &from)?;
    }
    rep.cis =
        tx.c.query_row("SELECT COUNT(*) FROM ci", [], |r| r.get::<_, i64>(0))?
            .try_into()
            .unwrap_or(0);
    rep.crosswalk_rows =
        tx.c.query_row("SELECT COUNT(*) FROM xwalk", [], |r| r.get::<_, i64>(0))?
            .try_into()
            .unwrap_or(0);
    Ok(rep)
}

/// A snapshot of the tables a rebuild must reproduce: every crosswalk row and every alias.
pub fn identity_dump(db: &Db) -> Result<Vec<String>> {
    db.read(|tx| {
        let mut out = Vec::new();
        let mut st = tx.c.prepare(
            "SELECT 'x|' || uid || '|' || source_system || '|' || source_instance || '|' ||
                    source_record_id || '|' || method || '|' || authoritative FROM xwalk
             UNION ALL SELECT 'a|' || alias || '|' || uid || '|' || reverted FROM ci_alias
             UNION ALL SELECT 'c|' || uid || '|' || state FROM ci
             ORDER BY 1",
        )?;
        for row in st.query_map([], |r| r.get::<_, String>(0))? {
            out.push(row?);
        }
        Ok(out)
    })
}
