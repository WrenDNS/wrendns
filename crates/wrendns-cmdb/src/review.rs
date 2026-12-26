// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-920, DSC-921 (T31.12; ADR-1118 point 6; design `docs/design/cmdb-companion.md`
//! sections 5.1 step 5, 5.7, and 5.8) - the review queue and quarantine.
//!
//! Address reads for Step 5 (`name_addr_flag`) live here, never in [`crate::matching`]: the
//! address is evidence for a human reviewer, never a matching key.

use std::collections::BTreeSet;

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use wrendns_observation::Observation;

use crate::identity::{self, category_str};
use crate::matching::{MatchingSettings, PendingReview, QuarantineConflict};
use crate::store::{DAY, Result, Tx};

/// Maximum open quarantine rows (design section 5.7).
pub const QUARANTINE_CAP: i64 = 1_000;
/// Open review items without an observation expire after 30 days (design section 5.8).
pub const REVIEW_EXPIRY_DAYS: i64 = 30;

fn count_open_review(tx: &Tx<'_>) -> Result<i64> {
    Ok(tx.c.query_row(
        "SELECT COUNT(*) FROM review WHERE state = 'open'",
        [],
        |r| r.get(0),
    )?)
}

fn count_open_quarantine(tx: &Tx<'_>) -> Result<i64> {
    Ok(tx.c.query_row(
        "SELECT COUNT(*) FROM quarantine WHERE state = 'open'",
        [],
        |r| r.get(0),
    )?)
}

/// Inserts or updates a single review item, enforcing dedup by `(kind, record, reason)`,
/// dismiss-reopen-only-on-body-change, and the `review_cap` overflow counter.
#[allow(clippy::too_many_arguments)]
pub fn open_review_item(
    tx: &Tx<'_>,
    source_system: &str,
    source_instance: &str,
    source_record_id: &str,
    body_key: &str,
    rev: &PendingReview,
    observed_at: i64,
    cfg: &MatchingSettings,
) -> Result<bool> {
    let cands = serde_json::to_string(&rev.candidates).unwrap_or_else(|_| "[]".into());
    let existing: Option<(i64, String, Option<String>)> =
        tx.c.query_row(
            "SELECT id, state, last_body FROM review
             WHERE kind = 'single' AND source_system = ?1 AND source_instance = ?2
               AND source_record_id = ?3 AND reason = ?4",
            params![source_system, source_instance, source_record_id, rev.reason],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    if let Some((id, state, last_body)) = existing {
        if state == "dismissed" && last_body.as_deref() == Some(body_key) {
            return Ok(false);
        }
        if state == "resolved" && last_body.as_deref() == Some(body_key) {
            return Ok(false);
        }
        if state != "open" && count_open_review(tx)? >= cfg.review_cap {
            tx.bump_meta("review_overflow", 1)?;
            return Ok(false);
        }
        tx.c.execute(
            "UPDATE review SET candidates = ?2, detail = ?3, location = ?4, state = 'open',
                    last_seen = MAX(last_seen, ?5), last_body = ?6
             WHERE id = ?1",
            params![id, cands, rev.detail, rev.location, observed_at, body_key],
        )?;
        return Ok(true);
    }
    if count_open_review(tx)? >= cfg.review_cap {
        tx.bump_meta("review_overflow", 1)?;
        return Ok(false);
    }
    tx.c.execute(
        "INSERT INTO review (kind, reason, source_system, source_instance, source_record_id,
                             location, candidates, detail, state, first_seen, last_seen, last_body)
         VALUES ('single', ?1, ?2, ?3, ?4, ?5, ?6, ?7, 'open', ?8, ?8, ?9)",
        params![
            rev.reason,
            source_system,
            source_instance,
            source_record_id,
            rev.location,
            cands,
            rev.detail,
            observed_at,
            body_key
        ],
    )?;
    Ok(true)
}

/// Groups keyless address-only records by `(source_system, location)` into one review item with
/// members inside it (design section 5.8).
#[allow(clippy::too_many_arguments)]
pub fn open_address_group_member(
    tx: &Tx<'_>,
    source_system: &str,
    source_instance: &str,
    source_record_id: &str,
    name: Option<&str>,
    location: Option<&str>,
    body_key: &str,
    observed_at: i64,
    cfg: &MatchingSettings,
) -> Result<bool> {
    let loc_key = location.unwrap_or("");
    let existing_group: Option<(i64, String)> =
        tx.c.query_row(
            "SELECT id, state FROM review
             WHERE kind = 'address_group' AND source_system = ?1 AND source_instance = ?2
               AND source_record_id = ?3 AND reason = 'keyless_address_only'",
            params![source_system, "", loc_key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let group_id = if let Some((id, state)) = existing_group {
        let member: Option<(String, Option<String>)> = tx
            .c
            .query_row(
                "SELECT state, last_body FROM review_member
                 WHERE review_id = ?1 AND source_system = ?2 AND source_instance = ?3 AND source_record_id = ?4",
                params![id, source_system, source_instance, source_record_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((mstate, mbody)) = member
            && (mstate == "dismissed" || mstate == "resolved")
            && mbody.as_deref() == Some(body_key)
        {
            return Ok(false);
        }
        if state != "open" && count_open_review(tx)? >= cfg.review_cap {
            tx.bump_meta("review_overflow", 1)?;
            return Ok(false);
        }
        tx.c.execute(
            "UPDATE review SET state = 'open', last_seen = MAX(last_seen, ?2) WHERE id = ?1",
            params![id, observed_at],
        )?;
        id
    } else {
        if count_open_review(tx)? >= cfg.review_cap {
            tx.bump_meta("review_overflow", 1)?;
            return Ok(false);
        }
        let detail = if loc_key.is_empty() {
            format!("Grouped address-only records from {source_system}")
        } else {
            format!("Grouped address-only records from {source_system} in {loc_key}")
        };
        tx.c.execute(
            "INSERT INTO review (kind, reason, source_system, source_instance, source_record_id,
                                 location, candidates, detail, state, first_seen, last_seen)
             VALUES ('address_group', 'keyless_address_only', ?1, '', ?2, ?3, '[]', ?4, 'open', ?5, ?5)",
            params![source_system, loc_key, location, detail, observed_at],
        )?;
        tx.c.last_insert_rowid()
    };
    tx.c.execute(
        "INSERT INTO review_member (review_id, source_system, source_instance, source_record_id,
                                    name, last_body, first_seen, last_seen, state)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, 'open')
         ON CONFLICT(review_id, source_system, source_instance, source_record_id) DO UPDATE SET
           name = COALESCE(excluded.name, name),
           last_body = excluded.last_body,
           last_seen = MAX(last_seen, excluded.last_seen),
           state = 'open'",
        params![
            group_id,
            source_system,
            source_instance,
            source_record_id,
            name,
            body_key,
            observed_at
        ],
    )?;
    Ok(true)
}

/// Step 5 (design section 5.1 & 5.9): checks `obs_addr` ONLY to flag `name + address + location`
/// matches for a human reviewer. Never links, never merges, and lives outside `matching.rs`.
pub fn flag_name_addr(
    tx: &Tx<'_>,
    obs: &Observation,
    body_key: &str,
    candidates: &[String],
    location: Option<&str>,
    cfg: &MatchingSettings,
) -> Result<bool> {
    if candidates.is_empty() {
        return Ok(false);
    }
    let rec_ips: BTreeSet<String> = obs
        .addresses
        .iter()
        .filter(|a| (1..=3).contains(&a.class))
        .map(|a| a.ip.to_string())
        .collect();
    if rec_ips.is_empty() {
        return Ok(false);
    }
    let mut matched = Vec::new();
    let mut shared_ip: Option<String> = None;
    for uid in candidates {
        let mut st = tx.c.prepare_cached(
            "SELECT DISTINCT a.ip FROM xwalk x
             JOIN source_record s ON s.source_system = x.source_system
               AND s.source_instance = x.source_instance
               AND s.source_record_id = x.source_record_id
             JOIN obs_addr a ON a.body = s.body
             WHERE x.uid = ?1 AND x.state = 'active' AND a.class BETWEEN 1 AND 3",
        )?;
        let ips: Vec<String> = st
            .query_map([uid], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<_>>()?;
        if let Some(ip) = ips.into_iter().find(|ip| rec_ips.contains(ip)) {
            matched.push(uid.clone());
            if shared_ip.is_none() {
                shared_ip = Some(ip);
            }
        }
    }
    if !matched.is_empty() {
        let rev = PendingReview {
            reason: "name_addr_flag",
            candidates: matched,
            detail: format!(
                "Same name, location, and address ({}) as an existing CI (evidence only, never auto-linked)",
                shared_ip.unwrap_or_default()
            ),
            location: location.map(str::to_owned),
        };
        open_review_item(
            tx,
            obs.source_system.as_str(),
            &obs.source_instance,
            &obs.source_record_id,
            body_key,
            &rev,
            obs.observed_at,
            cfg,
        )?;
        return Ok(true);
    }
    Ok(false)
}

/// Opens or updates a quarantine row for a conflicting matched record, capped at 1,000 open rows.
pub fn open_quarantine(
    tx: &Tx<'_>,
    source_system: &str,
    source_instance: &str,
    source_record_id: &str,
    q: &QuarantineConflict,
    observed_at: i64,
) -> Result<bool> {
    let existing: Option<i64> = tx
        .c
        .query_row(
            "SELECT id FROM quarantine
             WHERE uid = ?1 AND source_system = ?2 AND source_instance = ?3 AND source_record_id = ?4",
            params![q.uid, source_system, source_instance, source_record_id],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(id) = existing {
        tx.c.execute(
            "UPDATE quarantine SET conflict_kind = ?2, existing_value = ?3, incoming_value = ?4,
                    detail = ?5, state = 'open', last_seen = MAX(last_seen, ?6)
             WHERE id = ?1",
            params![
                id,
                q.conflict_kind,
                q.existing_value,
                q.incoming_value,
                q.detail,
                observed_at
            ],
        )?;
        return Ok(true);
    }
    if count_open_quarantine(tx)? >= QUARANTINE_CAP {
        tx.bump_meta("quarantine_overflow", 1)?;
        return Ok(false);
    }
    tx.c.execute(
        "INSERT INTO quarantine (uid, source_system, source_instance, source_record_id,
                                 conflict_kind, existing_value, incoming_value, detail,
                                 state, first_seen, last_seen)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'open', ?9, ?9)",
        params![
            q.uid,
            source_system,
            source_instance,
            source_record_id,
            q.conflict_kind,
            q.existing_value,
            q.incoming_value,
            q.detail,
            observed_at
        ],
    )?;
    Ok(true)
}

/// Closes open review items and group members for a record whose matching condition resolved.
pub fn withdraw_for_record(
    tx: &Tx<'_>,
    source_system: &str,
    source_instance: &str,
    source_record_id: &str,
    now_ms: i64,
) -> Result<()> {
    tx.c.execute(
        "UPDATE review SET state = 'withdrawn', resolved_at = ?4, resolved_by = 'system', resolution = 'withdrawn'
         WHERE kind = 'single' AND state = 'open'
           AND source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3
           AND reason NOT IN ('fqdn_match', 'name_addr_flag', 'wren_app_claim')",
        params![source_system, source_instance, source_record_id, now_ms],
    )?;
    let groups: Vec<i64> = {
        let mut st = tx.c.prepare_cached(
            "SELECT review_id FROM review_member
             WHERE state = 'open' AND source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3",
        )?;
        st.query_map(
            params![source_system, source_instance, source_record_id],
            |r| r.get(0),
        )?
        .collect::<rusqlite::Result<_>>()?
    };
    tx.c.execute(
        "UPDATE review_member SET state = 'withdrawn'
         WHERE state = 'open' AND source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3",
        params![source_system, source_instance, source_record_id],
    )?;
    for gid in groups {
        close_group_if_empty(tx, gid, "withdrawn", "system", now_ms)?;
    }
    Ok(())
}

fn close_group_if_empty(
    tx: &Tx<'_>,
    group_id: i64,
    state: &str,
    by: &str,
    now_ms: i64,
) -> Result<()> {
    let left: i64 = tx.c.query_row(
        "SELECT COUNT(*) FROM review_member WHERE review_id = ?1 AND state = 'open'",
        [group_id],
        |r| r.get(0),
    )?;
    if left == 0 {
        tx.c.execute(
            "UPDATE review SET state = ?2, resolved_at = ?3, resolved_by = ?4, resolution = ?2
             WHERE id = ?1 AND state = 'open'",
            params![group_id, state, now_ms, by],
        )?;
    }
    Ok(())
}

/// Closes open review items and group members unobserved for 30 days as `'expired'`.
pub fn expire(tx: &Tx<'_>, now_ms: i64) -> Result<u64> {
    let cutoff = now_ms - REVIEW_EXPIRY_DAYS * DAY * 1000;
    let m = tx.c.execute(
        "UPDATE review_member SET state = 'expired' WHERE state = 'open' AND last_seen < ?1",
        [cutoff],
    )?;
    let groups: Vec<i64> = {
        let mut st = tx.c.prepare_cached(
            "SELECT id FROM review WHERE kind = 'address_group' AND state = 'open'",
        )?;
        st.query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    for gid in groups {
        close_group_if_empty(tx, gid, "expired", "system", now_ms)?;
    }
    let r = tx.c.execute(
        "UPDATE review SET state = 'expired', resolved_at = ?2, resolved_by = 'system', resolution = 'expired'
         WHERE state = 'open' AND last_seen < ?1",
        params![cutoff, now_ms],
    )?;
    Ok((m + r) as u64)
}

/// Request to resolve a review item (single or grouped).
#[derive(Debug, Clone, Deserialize)]
pub struct ResolveReviewInput {
    /// `link`, `create_ci`, `merge`, `split`, `not_a_device`, or `dismiss`.
    pub action: String,
    #[serde(default)]
    pub target_uid: Option<String>,
    #[serde(default)]
    pub secondary_uid: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
    /// Optional subset of group members (empty = all open members for a group).
    #[serde(default)]
    pub members: Vec<MemberRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberRef {
    pub source_system: String,
    pub source_instance: String,
    pub source_record_id: String,
}

/// Applies (or previews) a review resolution.
#[allow(clippy::too_many_lines)]
pub fn resolve_review(
    tx: &Tx<'_>,
    id: i64,
    input: &ResolveReviewInput,
    by: &str,
    now_ms: i64,
) -> Result<std::result::Result<serde_json::Value, (u16, String)>> {
    let row: Option<(String, String, String, String, String, String, String)> = tx
        .c
        .query_row(
            "SELECT kind, reason, source_system, source_instance, source_record_id, candidates, state
             FROM review WHERE id = ?1",
            [id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()?;
    let Some((kind, rev_reason, sys, inst, rec, cands_json, state)) = row else {
        return Ok(Err((404, format!("no review item {id}"))));
    };
    if state != "open" {
        return Ok(Err((409, format!("review item {id} is already {state}"))));
    }
    let cands: Vec<String> = serde_json::from_str(&cands_json).unwrap_or_default();
    let targets: Vec<MemberRef> = if kind == "address_group" {
        if input.members.is_empty() {
            let mut st = tx.c.prepare(
                "SELECT source_system, source_instance, source_record_id
                 FROM review_member WHERE review_id = ?1 AND state = 'open'
                 ORDER BY source_system, source_instance, source_record_id",
            )?;
            st.query_map([id], |r| {
                Ok(MemberRef {
                    source_system: r.get(0)?,
                    source_instance: r.get(1)?,
                    source_record_id: r.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?
        } else {
            // REQ: DSC-907 - an item resolves its own open records only.
            for m in &input.members {
                let open: bool = tx
                    .c
                    .query_row(
                        "SELECT 1 FROM review_member WHERE review_id = ?1 AND state = 'open'
                           AND source_system = ?2 AND source_instance = ?3 AND source_record_id = ?4",
                        params![id, m.source_system, m.source_instance, m.source_record_id],
                        |_| Ok(true),
                    )
                    .optional()?
                    .unwrap_or(false);
                if !open {
                    return Ok(Err((
                        422,
                        format!(
                            "{}:{}/{} is not an open member of review item {id}",
                            m.source_system, m.source_instance, m.source_record_id
                        ),
                    )));
                }
            }
            input.members.clone()
        }
    } else {
        vec![MemberRef {
            source_system: sys.clone(),
            source_instance: inst.clone(),
            source_record_id: rec.clone(),
        }]
    };
    let action = input.action.as_str();
    if !matches!(
        action,
        "link" | "create_ci" | "merge" | "split" | "not_a_device" | "dismiss"
    ) {
        return Ok(Err((
            422,
            format!(
                "unknown review action `{action}`: link, create_ci, merge, split, not_a_device, dismiss"
            ),
        )));
    }
    let target_uid = input.target_uid.clone().or_else(|| cands.first().cloned());
    if action == "link" && target_uid.is_none() {
        return Ok(Err((422, "link needs target_uid".into())));
    }
    if action == "merge"
        && (cands.len() < 2 && (input.target_uid.is_none() || input.secondary_uid.is_none()))
    {
        return Ok(Err((
            422,
            "merge needs target_uid and secondary_uid (or two candidates)".into(),
        )));
    }
    let why = input.reason.as_deref().unwrap_or(rev_reason.as_str());
    let mut created_uids = Vec::new();
    let mut affected = targets.len();
    if input.dry_run {
        return Ok(Ok(json!({
            "dry_run": true,
            "id": id,
            "action": action,
            "kind": kind,
            "affected_records": affected,
            "target_uid": target_uid,
            "secondary_uid": if action == "merge" {
                input.secondary_uid.as_ref().or_else(|| cands.get(1))
            } else {
                None
            },
            "candidates": cands,
            "records": targets,
            "reason": why,
        })));
    }
    match action {
        "link" => {
            let uid = identity::resolve(tx, target_uid.as_deref().unwrap_or_default())?;
            let exists: bool =
                tx.c.query_row("SELECT 1 FROM ci WHERE uid = ?1", [&uid], |_| Ok(true))
                    .optional()?
                    .unwrap_or(false);
            if !exists {
                return Ok(Err((404, format!("no CI `{uid}`"))));
            }
            for m in &targets {
                identity::manual_link(
                    tx,
                    &uid,
                    &m.source_system,
                    &m.source_instance,
                    &m.source_record_id,
                    "review",
                    by,
                    why,
                    now_ms,
                )?;
            }
        }
        "create_ci" => {
            for m in &targets {
                let body: Option<String> = tx
                    .c
                    .query_row(
                        "SELECT body FROM source_record WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3",
                        params![m.source_system, m.source_instance, m.source_record_id],
                        |r| r.get(0),
                    )
                    .optional()?
                    .flatten();
                let (cat, class, name, loc, mfr, model) = if let Some(b) = body
                    && let Some((obs, _)) = crate::ingest::read_body(tx, &b)?
                {
                    (
                        obs.ci_category.map(|c| category_str(c).to_owned()),
                        obs.ci_class,
                        obs.name,
                        obs.location,
                        obs.manufacturer,
                        obs.model,
                    )
                } else {
                    (
                        Some("device".into()),
                        Some("unknown".into()),
                        None,
                        None,
                        None,
                        None,
                    )
                };
                let uid = identity::mint_uid();
                tx.c.execute(
                    "INSERT INTO ci (uid, category, class, name, state, created, location, manufacturer, model)
                     VALUES (?1, ?2, ?3, ?4, 'active', ?5, ?6, ?7, ?8)",
                    params![uid, cat, class, name, now_ms, loc, mfr, model],
                )?;
                identity::decide(
                    tx,
                    now_ms,
                    "mint",
                    Some(&uid),
                    Some((&m.source_system, &m.source_instance, &m.source_record_id)),
                    Some("review"),
                    by,
                    Some(&json!({"reason": why}).to_string()),
                )?;
                identity::manual_link(
                    tx,
                    &uid,
                    &m.source_system,
                    &m.source_instance,
                    &m.source_record_id,
                    "review",
                    by,
                    why,
                    now_ms,
                )?;
                created_uids.push(uid);
            }
        }
        "merge" => {
            let into = input
                .target_uid
                .as_deref()
                .or_else(|| cands.first().map(String::as_str))
                .unwrap_or_default();
            let from = input
                .secondary_uid
                .as_deref()
                .or_else(|| cands.get(1).map(String::as_str))
                .unwrap_or_default();
            match identity::merge(tx, into, from, by, now_ms)? {
                Ok(winner) => {
                    identity::reindex_ci(tx, &winner)?;
                    affected = 2;
                }
                Err(e) => return Ok(Err((422, e.to_string()))),
            }
        }
        "split" => {
            if let Some(uid) = &target_uid {
                match identity::split(
                    tx,
                    uid,
                    &targets
                        .iter()
                        .map(|m| {
                            (
                                m.source_system.clone(),
                                m.source_instance.clone(),
                                m.source_record_id.clone(),
                            )
                        })
                        .collect::<Vec<_>>(),
                    by,
                    why,
                    now_ms,
                )? {
                    Ok(new_uid) => created_uids.push(new_uid),
                    Err(e) => return Ok(Err((422, e))),
                }
            }
        }
        "not_a_device" => {
            for m in &targets {
                identity::mark_muted(
                    tx,
                    &m.source_system,
                    &m.source_instance,
                    &m.source_record_id,
                    by,
                    why,
                    now_ms,
                )?;
            }
        }
        "dismiss" => {
            for m in &targets {
                identity::decide(
                    tx,
                    now_ms,
                    "review_dismiss",
                    None,
                    Some((&m.source_system, &m.source_instance, &m.source_record_id)),
                    Some("review"),
                    by,
                    Some(&json!({"review_id": id, "reason": why}).to_string()),
                )?;
            }
        }
        _ => {}
    }
    let next_state = if action == "dismiss" {
        "dismissed"
    } else {
        "resolved"
    };
    if kind == "address_group" {
        for m in &targets {
            tx.c.execute(
                "UPDATE review_member SET state = ?5
                 WHERE review_id = ?1 AND source_system = ?2 AND source_instance = ?3 AND source_record_id = ?4",
                params![
                    id,
                    m.source_system,
                    m.source_instance,
                    m.source_record_id,
                    next_state
                ],
            )?;
        }
        close_group_if_empty(tx, id, next_state, by, now_ms)?;
    } else {
        tx.c.execute(
            "UPDATE review SET state = ?2, resolved_at = ?3, resolved_by = ?4, resolution = ?5
             WHERE id = ?1",
            params![id, next_state, now_ms, by, action],
        )?;
    }
    Ok(Ok(json!({
        "dry_run": false,
        "id": id,
        "action": action,
        "affected_records": affected,
        "created_uids": created_uids,
    })))
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResolveQuarantineInput {
    /// `accept_replacement`, `split`, or `reject`.
    pub action: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
}

/// Applies (or previews) a quarantine resolution (design section 5.7).
#[allow(clippy::too_many_lines)]
pub fn resolve_quarantine(
    tx: &Tx<'_>,
    id: i64,
    input: &ResolveQuarantineInput,
    by: &str,
    now_ms: i64,
) -> Result<std::result::Result<serde_json::Value, (u16, String)>> {
    struct QuarantineRow {
        uid: String,
        sys: String,
        inst: String,
        rec: String,
        conflict_kind: String,
        existing_val: String,
        incoming_val: String,
        state: String,
    }
    let row: Option<QuarantineRow> =
        tx.c.query_row(
            "SELECT uid, source_system, source_instance, source_record_id,
                    conflict_kind, existing_value, incoming_value, state
             FROM quarantine WHERE id = ?1",
            [id],
            |r| {
                Ok(QuarantineRow {
                    uid: r.get(0)?,
                    sys: r.get(1)?,
                    inst: r.get(2)?,
                    rec: r.get(3)?,
                    conflict_kind: r.get(4)?,
                    existing_val: r.get(5)?,
                    incoming_val: r.get(6)?,
                    state: r.get(7)?,
                })
            },
        )
        .optional()?;
    let Some(QuarantineRow {
        uid,
        sys,
        inst,
        rec,
        conflict_kind,
        existing_val,
        incoming_val,
        state,
    }) = row
    else {
        return Ok(Err((404, format!("no quarantine item {id}"))));
    };
    if state != "open" {
        return Ok(Err((
            409,
            format!("quarantine item {id} is already {state}"),
        )));
    }
    let action = input.action.as_str();
    if !matches!(action, "accept_replacement" | "split" | "reject") {
        return Ok(Err((
            422,
            format!("unknown quarantine action `{action}`: accept_replacement, split, reject"),
        )));
    }
    let why = input.reason.as_deref().unwrap_or("");
    if input.dry_run {
        return Ok(Ok(json!({
            "dry_run": true,
            "id": id,
            "action": action,
            "uid": uid,
            "conflict_kind": conflict_kind,
            "existing_value": existing_val,
            "incoming_value": incoming_val,
        })));
    }
    let mut created_uid: Option<String> = None;
    match action {
        "accept_replacement" => {
            tx.c.execute(
                "UPDATE xwalk SET state = 'active', method = 'review', last_seen = MAX(last_seen, ?4)
                 WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3",
                params![sys, inst, rec, now_ms],
            )?;
            match conflict_kind.as_str() {
                "serial" => {
                    tx.c.execute(
                        "DELETE FROM ci_ident WHERE uid = ?1 AND kind = 'serial'",
                        [&uid],
                    )?;
                    tx.c.execute(
                        "INSERT OR IGNORE INTO ci_ident (uid, kind, value) VALUES (?1, 'serial', ?2)",
                        params![uid, incoming_val],
                    )?;
                }
                "manufacturer" => {
                    tx.c.execute(
                        "UPDATE ci SET manufacturer = ?2 WHERE uid = ?1",
                        params![uid, incoming_val],
                    )?;
                }
                "model" => {
                    tx.c.execute(
                        "UPDATE ci SET model = ?2 WHERE uid = ?1",
                        params![uid, incoming_val],
                    )?;
                }
                _ => {}
            }
            identity::decide(
                tx,
                now_ms,
                "quarantine_accept",
                Some(&uid),
                Some((&sys, &inst, &rec)),
                Some("review"),
                by,
                Some(
                    &json!({
                        "conflict_kind": conflict_kind,
                        "existing": existing_val,
                        "incoming": incoming_val,
                        "reason": why,
                    })
                    .to_string(),
                ),
            )?;
        }
        "split" => {
            let new_uid = identity::mint_uid();
            tx.c.execute(
                "INSERT INTO ci (uid, state, created) VALUES (?1, 'active', ?2)",
                params![new_uid, now_ms],
            )?;
            identity::manual_link(tx, &new_uid, &sys, &inst, &rec, "review", by, why, now_ms)?;
            identity::decide(
                tx,
                now_ms,
                "quarantine_split",
                Some(&new_uid),
                Some((&sys, &inst, &rec)),
                Some("review"),
                by,
                Some(&json!({"from": uid, "new_uid": new_uid, "reason": why}).to_string()),
            )?;
            identity::reindex_ci(tx, &uid)?;
            created_uid = Some(new_uid);
        }
        "reject" => {
            identity::unlink(tx, &uid, &sys, &inst, &rec, by, why, now_ms)?;
            identity::decide(
                tx,
                now_ms,
                "quarantine_reject",
                Some(&uid),
                Some((&sys, &inst, &rec)),
                Some("review"),
                by,
                Some(&json!({"reason": why}).to_string()),
            )?;
        }
        _ => {}
    }
    tx.c.execute(
        "UPDATE quarantine SET state = ?2, resolved_at = ?3, resolved_by = ?4 WHERE id = ?1",
        params![id, action, now_ms, by],
    )?;
    Ok(Ok(json!({
        "dry_run": false,
        "id": id,
        "action": action,
        "uid": uid,
        "new_uid": created_uid,
    })))
}
