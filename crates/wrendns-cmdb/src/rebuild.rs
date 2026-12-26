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
pub(crate) fn rebuild_in(tx: &Tx<'_>, now_ms: i64) -> Result<Report> {
    let mut rep = Report::default();
    // What the sweep decided is kept through the rebuild: a record the snapshots marked gone, and
    // how many snapshots a record has missed, are not in any observation.
    let swept: Vec<(i64, String, i64)> = {
        let mut st = tx.c.prepare(
            "SELECT rid, state, miss FROM source_record WHERE state = 'gone' OR miss > 0",
        )?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?
    };
    tx.c.execute_batch(
        // Review ids are given out again, so a pending plan could name another item.
        "DELETE FROM agent_plan;
         DELETE FROM review_member;
         DELETE FROM review;
         DELETE FROM quarantine;
         DELETE FROM ci_reject;
         DELETE FROM ci_member_serial;
         DELETE FROM window_mac;
         DELETE FROM shared_mac;
         DELETE FROM xwalk;
         DELETE FROM ci;
         DELETE FROM ci_ident;
         DELETE FROM site_xwalk WHERE method NOT IN ('manual', 'crosswalk');
         UPDATE source_record SET last_obs = 0;",
    )?;
    seed_from_decisions(tx)?;
    replay_manual_decisions_pre(tx)?;
    // REQ: DSC-920 (T31.11b) - what the import of a node's CMDB wrote stays through a rebuild.
    crate::node_import::seed(tx)?;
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
    batch.replaying = true;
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
    // The replay of a run puts a synthetic time on a record; what it last really said stands.
    tx.c.execute(
        "UPDATE source_record SET last_obs = MAX(last_obs, last_seen)",
        [],
    )?;
    for (rid, state, miss) in swept {
        tx.c.execute(
            "UPDATE source_record SET state = ?2, miss = ?3 WHERE rid = ?1",
            rusqlite::params![rid, state, miss],
        )?;
        if state == "gone" {
            tx.c.execute(
                "UPDATE xwalk SET state = 'gone' WHERE state = 'active' AND EXISTS (
                   SELECT 1 FROM source_record s WHERE s.rid = ?1
                     AND s.source_system = xwalk.source_system
                     AND s.source_instance = xwalk.source_instance
                     AND s.source_record_id = xwalk.source_record_id)",
                [rid],
            )?;
        }
    }
    // The merges, in the order they were made (skipping any later reverted alias).
    let reverted: std::collections::BTreeSet<String> = {
        let mut st =
            tx.c.prepare("SELECT alias FROM ci_alias WHERE reverted = 1")?;
        st.query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<_>>()?
    };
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
        if !reverted.contains(&from) {
            crate::identity::move_rows(tx, &into, &from)?;
        }
    }
    // Confirmed name/class hints survive rebuilds.
    let confirms: Vec<(String, Option<String>, Option<String>)> = {
        let mut st = tx.c.prepare(
            "SELECT uid, detail FROM decision WHERE kind = 'confirm' AND uid IS NOT NULL ORDER BY id",
        )?;
        st.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        })?
        .filter_map(std::result::Result::ok)
        .filter_map(|(u, d)| {
            let v: serde_json::Value = serde_json::from_str(&d?).ok()?;
            Some((
                u,
                v.get("name").and_then(|x| x.as_str()).map(str::to_owned),
                v.get("class").and_then(|x| x.as_str()).map(str::to_owned),
            ))
        })
        .collect()
    };
    for (uid, name, class) in confirms {
        tx.c.execute(
            "UPDATE ci SET confirmed_name = COALESCE(?2, confirmed_name), confirmed_class = COALESCE(?3, confirmed_class)
             WHERE uid = ?1",
            rusqlite::params![uid, name, class],
        )?;
    }
    // REQ: DSC-904 (T31.14) - CI protection flags survive rebuilds.
    let protects: Vec<(String, i64)> = {
        let mut st = tx.c.prepare(
            "SELECT uid, detail FROM decision WHERE kind = 'protect' AND uid IS NOT NULL ORDER BY id",
        )?;
        st.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        })?
        .filter_map(std::result::Result::ok)
        .filter_map(|(u, d)| {
            let v: serde_json::Value = serde_json::from_str(&d?).ok()?;
            Some((u, i64::from(v.get("protected")?.as_bool()?)))
        })
        .collect()
    };
    for (uid, p) in protects {
        tx.c.execute(
            "UPDATE ci SET protected = ?2 WHERE uid = ?1",
            rusqlite::params![uid, p],
        )?;
    }
    // The aliases the import of a node's CMDB made, for a CI still held under the old uid.
    crate::node_import::replay_aliases(tx)?;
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

/// Replays authored non-merge decisions before observations replay so human links, unlinks,
/// mutes, splits, and quarantine decisions stand across a rebuild.
#[allow(clippy::too_many_lines)]
fn replay_manual_decisions_pre(tx: &Tx<'_>) -> Result<()> {
    struct Row {
        kind: String,
        uid: Option<String>,
        sys: Option<String>,
        inst: Option<String>,
        rec: Option<String>,
        method: Option<String>,
        by: String,
        at: i64,
        detail: Option<String>,
    }
    let rows: Vec<Row> = {
        let mut st = tx.c.prepare(
            "SELECT kind, uid, source_system, source_instance, source_record_id, method, by_who, at_ms, detail
             FROM decision
             WHERE kind IN ('link', 'unlink', 'mute', 'split', 'quarantine_accept', 'quarantine_split', 'quarantine_reject')
               AND COALESCE(method, '') <> 'migrated'
             ORDER BY id",
        )?;
        st.query_map([], |r| {
            Ok(Row {
                kind: r.get(0)?,
                uid: r.get(1)?,
                sys: r.get(2)?,
                inst: r.get(3)?,
                rec: r.get(4)?,
                method: r.get(5)?,
                by: r.get(6)?,
                at: r.get(7)?,
                detail: r.get(8)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    for r in rows {
        match r.kind.as_str() {
            "link" => {
                if let (Some(u), Some(s), Some(i), Some(id)) = (r.uid, r.sys, r.inst, r.rec) {
                    let m = r.method.as_deref().unwrap_or("manual");
                    tx.c.execute(
                        "DELETE FROM ci_reject WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3 AND (uid = ?4 OR uid = '*')",
                        rusqlite::params![s, i, id, u],
                    )?;
                    tx.c.execute(
                        "INSERT INTO xwalk (uid, source_system, source_instance, source_record_id, authoritative,
                                            method, first_seen, last_seen, state)
                         VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?6, 'active')
                         ON CONFLICT(source_system, source_instance, source_record_id) DO UPDATE SET
                           uid = excluded.uid, method = excluded.method, state = 'active'",
                        rusqlite::params![u, s, i, id, m, r.at],
                    )?;
                }
            }
            "unlink" | "quarantine_reject" => {
                if let (Some(u), Some(s), Some(i), Some(id)) = (r.uid, r.sys, r.inst, r.rec) {
                    tx.c.execute(
                        "INSERT OR REPLACE INTO ci_reject (source_system, source_instance, source_record_id, uid, at_ms, by_who)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        rusqlite::params![s, i, id, u, r.at, r.by],
                    )?;
                    tx.c.execute(
                        "UPDATE xwalk SET state = 'unlinked', method = 'manual'
                         WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3 AND uid = ?4",
                        rusqlite::params![s, i, id, u],
                    )?;
                }
            }
            "mute" => {
                if let (Some(s), Some(i), Some(id)) = (r.sys, r.inst, r.rec) {
                    tx.c.execute(
                        "INSERT OR REPLACE INTO ci_reject (source_system, source_instance, source_record_id, uid, at_ms, by_who)
                         VALUES (?1, ?2, ?3, '*', ?4, ?5)",
                        rusqlite::params![s, i, id, r.at, r.by],
                    )?;
                    let holder = r.uid.unwrap_or_default();
                    tx.c.execute(
                        "INSERT INTO xwalk (uid, source_system, source_instance, source_record_id, authoritative,
                                            method, first_seen, last_seen, state)
                         VALUES (?1, ?2, ?3, ?4, 0, 'review', ?5, ?5, 'muted')
                         ON CONFLICT(source_system, source_instance, source_record_id) DO UPDATE SET
                           state = 'muted', method = 'review'",
                        rusqlite::params![holder, s, i, id, r.at],
                    )?;
                }
            }
            "split" => {
                if let (Some(orig), Some(det)) = (r.uid, r.detail)
                    && let Ok(v) = serde_json::from_str::<serde_json::Value>(&det)
                    && let Some(new_uid) = v.get("new_uid").and_then(|x| x.as_str())
                {
                    tx.c.execute(
                        "INSERT OR IGNORE INTO ci (uid, state, created) VALUES (?1, 'active', ?2)",
                        rusqlite::params![new_uid, r.at],
                    )?;
                    if let Some(arr) = v.get("records").and_then(|x| x.as_array()) {
                        for item in arr {
                            if let (Some(s), Some(i), Some(id)) = (
                                item.get("source_system").and_then(|x| x.as_str()),
                                item.get("source_instance").and_then(|x| x.as_str()),
                                item.get("source_record_id").and_then(|x| x.as_str()),
                            ) {
                                tx.c.execute(
                                    "INSERT OR REPLACE INTO ci_reject (source_system, source_instance, source_record_id, uid, at_ms, by_who)
                                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                                    rusqlite::params![s, i, id, orig, r.at, r.by],
                                )?;
                                tx.c.execute(
                                    "INSERT INTO xwalk (uid, source_system, source_instance, source_record_id, authoritative,
                                                        method, first_seen, last_seen, state)
                                     VALUES (?1, ?2, ?3, ?4, 1, 'manual', ?5, ?5, 'active')
                                     ON CONFLICT(source_system, source_instance, source_record_id) DO UPDATE SET
                                       uid = excluded.uid, method = 'manual', state = 'active'",
                                    rusqlite::params![new_uid, s, i, id, r.at],
                                )?;
                            }
                        }
                    }
                }
            }
            "quarantine_split" => {
                if let (Some(new_uid), Some(s), Some(i), Some(id)) = (r.uid, r.sys, r.inst, r.rec) {
                    tx.c.execute(
                        "INSERT OR IGNORE INTO ci (uid, state, created) VALUES (?1, 'active', ?2)",
                        rusqlite::params![new_uid, r.at],
                    )?;
                    tx.c.execute(
                        "INSERT INTO xwalk (uid, source_system, source_instance, source_record_id, authoritative,
                                            method, first_seen, last_seen, state)
                         VALUES (?1, ?2, ?3, ?4, 1, 'review', ?5, ?5, 'active')
                         ON CONFLICT(source_system, source_instance, source_record_id) DO UPDATE SET
                           uid = excluded.uid, method = 'review', state = 'active'",
                        rusqlite::params![new_uid, s, i, id, r.at],
                    )?;
                }
            }
            "quarantine_accept" => {
                if let (Some(uid), Some(s), Some(i), Some(id), Some(det)) =
                    (r.uid, r.sys, r.inst, r.rec, r.detail)
                    && let Ok(v) = serde_json::from_str::<serde_json::Value>(&det)
                {
                    tx.c.execute(
                        "INSERT INTO xwalk (uid, source_system, source_instance, source_record_id, authoritative,
                                            method, first_seen, last_seen, state)
                         VALUES (?1, ?2, ?3, ?4, 1, 'review', ?5, ?5, 'active')
                         ON CONFLICT(source_system, source_instance, source_record_id) DO UPDATE SET
                           uid = excluded.uid, method = 'review', state = 'active'",
                        rusqlite::params![uid, s, i, id, r.at],
                    )?;
                    if let (Some(ck), Some(inc)) = (
                        v.get("conflict_kind").and_then(|x| x.as_str()),
                        v.get("incoming").and_then(|x| x.as_str()),
                    ) {
                        match ck {
                            "serial" => {
                                tx.c.execute(
                                    "DELETE FROM ci_ident WHERE uid = ?1 AND kind = 'serial'",
                                    [&uid],
                                )?;
                                tx.c.execute(
                                    "INSERT OR IGNORE INTO ci_ident (uid, kind, value) VALUES (?1, 'serial', ?2)",
                                    rusqlite::params![uid, inc],
                                )?;
                            }
                            "manufacturer" => {
                                tx.c.execute(
                                    "UPDATE ci SET manufacturer = ?2 WHERE uid = ?1",
                                    rusqlite::params![uid, inc],
                                )?;
                            }
                            "model" => {
                                tx.c.execute(
                                    "UPDATE ci SET model = ?2 WHERE uid = ?1",
                                    rusqlite::params![uid, inc],
                                )?;
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Puts back the CIs and crosswalk rows the decision log made, for every source record the store
/// still has, whether or not an observation of it is retained: retention and the disk cap drop
/// observations, never a uid (design section 4.1), so the merges replayed after still find
/// their CIs. A record's first `mint` decision names its uid.
fn seed_from_decisions(tx: &Tx<'_>) -> Result<()> {
    struct Seed {
        uid: String,
        at: i64,
        detail: Option<String>,
        key: (String, String, String),
        first: i64,
        last: i64,
        state: String,
        cat: Option<String>,
        class: Option<String>,
        name: Option<String>,
        body: Option<String>,
    }
    let seeds: Vec<Seed> = {
        let mut st = tx.c.prepare(
            "SELECT d.uid, d.at_ms, d.detail, s.source_system, s.source_instance, s.source_record_id,
                    s.first_seen, s.last_seen, s.state, s.ci_category, s.ci_class, s.name, s.body
             FROM decision d JOIN source_record s ON s.source_system = d.source_system
              AND s.source_instance = d.source_instance AND s.source_record_id = d.source_record_id
             WHERE d.kind = 'mint' AND d.uid IS NOT NULL ORDER BY d.id",
        )?;
        st.query_map([], |r| {
            Ok(Seed {
                uid: r.get(0)?,
                at: r.get(1)?,
                detail: r.get(2)?,
                key: (r.get(3)?, r.get(4)?, r.get(5)?),
                first: r.get(6)?,
                last: r.get(7)?,
                state: r.get(8)?,
                cat: r.get(9)?,
                class: r.get(10)?,
                name: r.get(11)?,
                body: r.get(12)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    for s in seeds {
        let authoritative = s
            .detail
            .as_deref()
            .and_then(|d| serde_json::from_str::<serde_json::Value>(d).ok())
            .and_then(|v| v.get("authoritative")?.as_bool())
            .unwrap_or(false);
        tx.c.execute(
            "INSERT OR IGNORE INTO ci (uid, category, class, name, state, created)
             VALUES (?1, ?2, ?3, ?4, 'active', ?5)",
            rusqlite::params![s.uid, s.cat, s.class, s.name, s.at],
        )?;
        tx.c.execute(
            "INSERT OR IGNORE INTO xwalk (uid, source_system, source_instance, source_record_id,
                    authoritative, method, first_seen, last_seen, state)
             VALUES (?1, ?2, ?3, ?4, ?5, 'minted', ?6, ?7, ?8)",
            rusqlite::params![
                s.uid,
                s.key.0,
                s.key.1,
                s.key.2,
                authoritative,
                s.first,
                s.last,
                if s.state == "gone" { "gone" } else { "active" }
            ],
        )?;
        // Its identity evidence and its stamped location come from the body it last had, kept
        // whether or not an observation of it is retained.
        if let Some(key) = &s.body
            && let Some((obs, _)) = crate::ingest::read_body(tx, key)?
        {
            crate::identity::index(tx, &s.uid, &obs)?;
            if let Some(loc) = &obs.location {
                crate::identity::note_site(
                    tx,
                    loc,
                    &s.key.0,
                    &s.key.1,
                    &crate::identity::site_of(&obs),
                    "stamped",
                    s.last,
                )?;
            }
        }
    }
    Ok(())
}

/// A snapshot of the tables a rebuild must reproduce: every crosswalk row and every alias.
pub fn identity_dump(db: &Db) -> Result<Vec<String>> {
    db.read(|tx| {
        let mut out = Vec::new();
        let mut st = tx.c.prepare(
            "SELECT 'x|' || uid || '|' || source_system || '|' || source_instance || '|' ||
                    source_record_id || '|' || method || '|' || authoritative || '|' || state FROM xwalk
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
