// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-920 (T31.11a; design `docs/design/cmdb-companion.md` sections 4.1 to 4.3 and 5.1 step 1)
//! - uid minting, the crosswalk, the location crosswalk and permanent aliases.
//!
//! A uid is `ci_<32 hex>`, 128 random bits, minted only here, once per resolved CI, and stored in
//! the crosswalk at once, so ingesting the same records again is a crosswalk hit and adds
//! nothing, and a rebuild never mints a second uid for a record that had one (the decision log
//! holds each mint). Matching beyond the crosswalk hit (steps 2 to 5 of section 5.1) is T31.12's:
//! until then a record that no crosswalk row holds and that carries a MAC, a serial or a stable
//! key mints a CI of its own, and a record with none stays unlinked (the review queue is T31.12's).

use rusqlite::{OptionalExtension, params};
use wrendns_observation::{Kind, Observation, SerialRank};

use crate::store::{Result, Tx};

/// The most alias hops [`resolve`] follows (chains are flattened, so one is the norm).
const MAX_HOPS: usize = 8;

/// A fresh uid: `ci_` and 32 lower hex digits.
pub fn mint_uid() -> String {
    let bytes: [u8; 16] = rand::random();
    let mut s = String::with_capacity(35);
    s.push_str("ci_");
    for b in bytes {
        s.push(char::from(b"0123456789abcdef"[usize::from(b >> 4)]));
        s.push(char::from(b"0123456789abcdef"[usize::from(b & 15)]));
    }
    s
}

/// Whether `s` is a uid as [`mint_uid`] writes it.
pub fn is_uid(s: &str) -> bool {
    s.strip_prefix("ci_").is_some_and(|h| {
        h.len() == 32
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Whether the source is authoritative for the CI's identity by default (design section 4.2): the
/// registry and a person's own entries always; a router's, Home Assistant's or an SNMP agent's own
/// device record when it carries a stable key; nothing else (leases, neighbours, mDNS, queries,
/// imports, `wren_app`, and every external source unless its import mapping says so, which is
/// T31.12's source table).
pub fn default_authoritative(obs: &Observation) -> bool {
    match obs.source_system.as_str() {
        "wrendns_registry" | "manual" => true,
        "unifi" | "opnsense" | "home_assistant" | "snmp" => !obs.stable_keys.is_empty(),
        _ => false,
    }
}

/// The CI a crosswalk row names, with the row's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub uid: String,
    pub state: String,
}

/// Step 1: the crosswalk row of a source record.
pub fn lookup(tx: &Tx<'_>, system: &str, instance: &str, record: &str) -> Result<Option<Hit>> {
    Ok(tx
        .c
        .query_row(
            "SELECT uid, state FROM xwalk
             WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3",
            params![system, instance, record],
            |r| {
                Ok(Hit {
                    uid: r.get(0)?,
                    state: r.get(1)?,
                })
            },
        )
        .optional()?)
}

/// Follows alias rows to the CI that stands (a uid with no alias answers itself).
pub fn resolve(tx: &Tx<'_>, uid: &str) -> Result<String> {
    let mut cur = uid.to_owned();
    for _ in 0..MAX_HOPS {
        let next: Option<String> =
            tx.c.query_row(
                "SELECT uid FROM ci_alias WHERE alias = ?1 AND reverted = 0",
                [&cur],
                |r| r.get(0),
            )
            .optional()?;
        match next {
            Some(n) if n != cur => cur = n,
            _ => break,
        }
    }
    Ok(cur)
}

/// A row of the decision log.
#[allow(clippy::too_many_arguments)]
pub fn decide(
    tx: &Tx<'_>,
    now_ms: i64,
    kind: &str,
    uid: Option<&str>,
    record: Option<(&str, &str, &str)>,
    method: Option<&str>,
    by: &str,
    detail: Option<&str>,
) -> Result<i64> {
    let (s, i, r) = record.map_or((None, None, None), |(s, i, r)| (Some(s), Some(i), Some(r)));
    tx.c.execute(
        "INSERT INTO decision (at_ms, kind, uid, source_system, source_instance, source_record_id,
                               method, by_who, detail)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![now_ms, kind, uid, s, i, r, method, by, detail],
    )?;
    Ok(tx.c.last_insert_rowid())
}

/// Whether the source is authoritative for the CI's identity after applying `source_config`
/// overrides (`wren_app` is never authoritative, section 4.2).
pub fn effective_authoritative(tx: &Tx<'_>, obs: &Observation) -> Result<bool> {
    if obs.source_system.is_wren_app() {
        return Ok(false);
    }
    let ov: Option<Option<i64>> = tx
        .c
        .query_row(
            "SELECT authoritative FROM source_config WHERE source_system = ?1 AND source_instance = ?2",
            params![obs.source_system.as_str(), obs.source_instance],
            |r| r.get(0),
        )
        .optional()?;
    Ok(match ov.flatten() {
        Some(v) => v != 0,
        None => default_authoritative(obs),
    })
}

/// Whether `source_config` raises this source's non-member/non-module serials to identity rank
/// (`wren_app` can never be raised, section 5.3).
pub fn effective_identity_serials(tx: &Tx<'_>, obs: &Observation) -> Result<bool> {
    if obs.source_system.is_wren_app() {
        return Ok(false);
    }
    let ov: Option<Option<i64>> = tx
        .c
        .query_row(
            "SELECT identity_serials FROM source_config WHERE source_system = ?1 AND source_instance = ?2",
            params![obs.source_system.as_str(), obs.source_instance],
            |r| r.get(0),
        )
        .optional()?;
    Ok(ov.flatten().is_some_and(|v| v != 0))
}

/// The uid the decision log gave a source record the first time (a rebuild's source of uids).
pub(crate) fn decided_uid(
    tx: &Tx<'_>,
    system: &str,
    instance: &str,
    record: &str,
) -> Result<Option<String>> {
    Ok(tx
        .c
        .query_row(
            "SELECT uid FROM decision
             WHERE kind IN ('mint', 'link') AND source_system = ?1 AND source_instance = ?2
               AND source_record_id = ?3 AND uid IS NOT NULL
             ORDER BY id LIMIT 1",
            params![system, instance, record],
            |r| r.get(0),
        )
        .optional()?)
}

/// Whether a record carries something to identify a CI by (a MAC, a serial, a stack id or a stable
/// key); one that carries none is never minted into a CI (design section 5.1, last row).
pub fn has_key(obs: &Observation) -> bool {
    !obs.macs.is_empty()
        || !obs.serials.is_empty()
        || obs.stack_id.is_some()
        || !obs.stable_keys.is_empty()
}

/// What linking a record did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Linked {
    /// A crosswalk hit.
    Hit(String),
    /// A new CI was minted (or its uid taken back from the decision log on a rebuild).
    Minted(String),
    /// A person's "never match": the row stays unlinked.
    Unlinked,
    /// No row, and nothing to mint a CI from (a `seen` or `gone` of an unknown record, a record
    /// with no key, a `wren_app` report, which links through its registry device ID).
    None,
}

/// Step 1 of section 5.1 and the mint: finds the CI of `obs`' source record, or mints one.
///
/// `room` is how many more CIs the caps allow; at 0 a record that would mint is left unlinked.
pub fn link(tx: &Tx<'_>, obs: &Observation, now_ms: i64, room: &mut i64) -> Result<Linked> {
    let (s, i, r) = (
        obs.source_system.as_str(),
        obs.source_instance.as_str(),
        obs.source_record_id.as_str(),
    );
    if let Some(hit) = lookup(tx, s, i, r)? {
        if hit.state == "unlinked" || hit.state == "muted" {
            return Ok(Linked::Unlinked);
        }
        let state = if obs.kind == Kind::Gone {
            "gone"
        } else {
            "active"
        };
        tx.c.execute(
            "UPDATE xwalk SET last_seen = ?4, state = ?5
             WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3
               AND last_seen <= ?4",
            params![s, i, r, obs.observed_at, state],
        )?;
        return Ok(Linked::Hit(hit.uid));
    }
    // A wren_app report takes no part in matching and never mints a CI (section 3.1); a seen or
    // a gone has no body to mint from.
    if obs.source_system.is_wren_app() || obs.kind != Kind::Full || !has_key(obs) {
        return Ok(Linked::None);
    }
    let uid = if let Some(u) = decided_uid(tx, s, i, r)? {
        u
    } else {
        if *room <= 0 {
            return Ok(Linked::None);
        }
        *room -= 1;
        mint_uid()
    };
    tx.c.execute(
        "INSERT OR IGNORE INTO ci (uid, category, class, name, state, created)
         VALUES (?1, ?2, ?3, ?4, 'active', ?5)",
        params![
            uid,
            obs.ci_category.map(category_str),
            obs.ci_class,
            obs.name,
            now_ms
        ],
    )?;
    let authoritative = default_authoritative(obs);
    tx.c.execute(
        "INSERT INTO xwalk (uid, source_system, source_instance, source_record_id, authoritative,
                            method, first_seen, last_seen, state)
         VALUES (?1, ?2, ?3, ?4, ?5, 'minted', ?6, ?6, 'active')",
        params![uid, s, i, r, authoritative, obs.observed_at],
    )?;
    if decided_uid(tx, s, i, r)?.is_none() {
        decide(
            tx,
            now_ms,
            "mint",
            Some(&uid),
            Some((s, i, r)),
            Some("minted"),
            "system",
            Some(if authoritative {
                "{\"authoritative\":true}"
            } else {
                "{\"authoritative\":false}"
            }),
        )?;
    }
    Ok(Linked::Minted(uid))
}

pub(crate) fn category_str(c: wrendns_observation::CiCategory) -> &'static str {
    use wrendns_observation::CiCategory as C;
    match c {
        C::Device => "device",
        C::Interface => "interface",
        C::Network => "network",
        C::Node => "node",
        C::Service => "service",
        C::Upstream => "upstream",
    }
}

/// Adds the identity evidence of a full record to its CI's index: MACs, identity-bearing serials,
/// the stack id and the FQDN (an asset serial is never identity, section 5.2). The index is
/// derived: [`crate::rebuild`] builds it again from the bodies.
pub fn index(tx: &Tx<'_>, uid: &str, obs: &Observation) -> Result<()> {
    let put = |kind: &str, value: &str| -> Result<()> {
        tx.c.execute(
            "INSERT OR IGNORE INTO ci_ident (uid, kind, value) VALUES (?1, ?2, ?3)",
            params![uid, kind, value],
        )?;
        Ok(())
    };
    for m in &obs.macs {
        put("mac", &m.to_string())?;
    }
    for s in obs
        .serials
        .iter()
        .filter(|s| s.rank == SerialRank::Identity)
    {
        put("serial", &s.value)?;
    }
    if let Some(s) = &obs.stack_id {
        put("stack", s)?;
    }
    if let Some(f) = &obs.fqdn {
        put("fqdn", f)?;
    }
    Ok(())
}

// -- permanent aliases ----------------------------------------------------------------------------

/// Why a merge was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MergeError {
    #[error("no CI `{0}`")]
    Unknown(String),
    #[error("a CI is not merged into itself")]
    Same,
}

/// Merges `from` into `into` (design section 4.1): `into` stays; `from` becomes a **permanent**
/// alias of it, every read of `from` answers `into`, its crosswalk and identity rows move, and
/// alias chains are flattened (B into A, then A into C: B points at C). One decision row.
/// Returns the uid that stands.
pub fn merge(
    tx: &Tx<'_>,
    into: &str,
    from: &str,
    by: &str,
    now_ms: i64,
) -> Result<std::result::Result<String, MergeError>> {
    let a = resolve(tx, into)?;
    let b = resolve(tx, from)?;
    for u in [&a, &b] {
        let known: bool =
            tx.c.query_row("SELECT 1 FROM ci WHERE uid = ?1", [u], |_| Ok(true))
                .optional()?
                .unwrap_or(false);
        if !known {
            return Ok(Err(MergeError::Unknown(u.clone())));
        }
    }
    if a == b {
        return Ok(Err(MergeError::Same));
    }
    let detail = format!("{{\"from\":\"{b}\"}}");
    let id = decide(tx, now_ms, "merge", Some(&a), None, None, by, Some(&detail))?;
    tx.c.execute(
        "INSERT INTO ci_alias (alias, uid, at_ms, by_who, decision) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![b, a, now_ms, by, id],
    )?;
    tx.c.execute(
        "UPDATE ci_alias SET uid = ?1 WHERE uid = ?2 AND reverted = 0",
        params![a, b],
    )?;
    move_rows(tx, &a, &b)?;
    Ok(Ok(a))
}

/// What a merge does to the CIs' rows: B's crosswalk and identity rows move to A and B is
/// retired. A rebuild applies it again from the decision log.
pub(crate) fn move_rows(tx: &Tx<'_>, a: &str, b: &str) -> Result<()> {
    tx.c.execute("UPDATE xwalk SET uid = ?1 WHERE uid = ?2", params![a, b])?;
    tx.c.execute(
        "INSERT OR IGNORE INTO ci_ident (uid, kind, value)
         SELECT ?1, kind, value FROM ci_ident WHERE uid = ?2",
        params![a, b],
    )?;
    tx.c.execute("DELETE FROM ci_ident WHERE uid = ?1", [b])?;
    tx.c.execute(
        "INSERT OR IGNORE INTO ci_member_serial (uid, serial, last_window)
         SELECT ?1, serial, last_window FROM ci_member_serial WHERE uid = ?2",
        params![a, b],
    )?;
    tx.c.execute("DELETE FROM ci_member_serial WHERE uid = ?1", [b])?;
    tx.c.execute(
        "UPDATE quarantine SET uid = ?1 WHERE uid = ?2",
        params![a, b],
    )?;
    // REQ: DSC-904 (T31.14) - preserve protection and authored definitive-source state across merges.
    tx.c.execute(
        "UPDATE ci SET
           protected = CASE WHEN protected = 1 OR EXISTS (SELECT 1 FROM ci WHERE uid = ?2 AND protected = 1) THEN 1 ELSE 0 END,
           last_seen_ms = MAX(last_seen_ms, COALESCE((SELECT last_seen_ms FROM ci WHERE uid = ?2), 0)),
           days_seen = MIN(32, MAX(days_seen, COALESCE((SELECT days_seen FROM ci WHERE uid = ?2), 0))),
           last_seen_day = MAX(last_seen_day, COALESCE((SELECT last_seen_day FROM ci WHERE uid = ?2), -1)),
           has_presence_source = MAX(has_presence_source, COALESCE((SELECT has_presence_source FROM ci WHERE uid = ?2), 0))
         WHERE uid = ?1",
        params![a, b],
    )?;
    for tbl in [
        "ci_attr_pin",
        "ci_manual_attr",
        "conflict_mute",
        "conflict_macd_request",
        "macd_baseline",
        "macd_pending",
    ] {
        tx.c.execute(
            &format!("UPDATE OR IGNORE {tbl} SET uid = ?1 WHERE uid = ?2"),
            params![a, b],
        )?;
        tx.c.execute(&format!("DELETE FROM {tbl} WHERE uid = ?1"), [b])?;
    }
    tx.c.execute("UPDATE macd SET uid = ?1 WHERE uid = ?2", params![a, b])?;
    tx.c.execute(
        "UPDATE ci_attr_history SET uid = ?1 WHERE uid = ?2",
        params![a, b],
    )?;
    let has_override: bool =
        tx.c.query_row(
            "SELECT 1 FROM ci_override WHERE uid = ?1 LIMIT 1",
            [a],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if has_override {
        tx.c.execute("DELETE FROM ci_override WHERE uid = ?1", [b])?;
    } else {
        tx.c.execute(
            "UPDATE ci_override SET uid = ?1 WHERE uid = ?2",
            params![a, b],
        )?;
    }
    tx.c.execute("UPDATE ci SET state = 'retired' WHERE uid = ?1", [b])?;
    Ok(())
}

/// Rebuilds a single CI's derived identity index (`ci_ident`, `ci_member_serial`) and summary
/// attributes cleanly from its active non-held non-`wren_app` crosswalk rows.
pub fn reindex_ci(tx: &Tx<'_>, uid: &str) -> Result<()> {
    tx.c.execute("DELETE FROM ci_ident WHERE uid = ?1", [uid])?;
    tx.c.execute("DELETE FROM ci_member_serial WHERE uid = ?1", [uid])?;
    tx.c.execute(
        "UPDATE ci SET manufacturer = NULL, model = NULL, location = NULL, last_window = 0 WHERE uid = ?1",
        [uid],
    )?;
    let rows: Vec<(String, String, String, bool, String, i64)> = {
        let mut st = tx.c.prepare(
            "SELECT x.source_system, x.source_instance, x.source_record_id, x.authoritative, s.body, s.last_window
             FROM xwalk x
             JOIN source_record s ON s.source_system = x.source_system
               AND s.source_instance = x.source_instance
               AND s.source_record_id = x.source_record_id
             WHERE x.uid = ?1 AND x.state = 'active' AND x.source_system <> 'wren_app'
               AND s.body IS NOT NULL
             ORDER BY x.authoritative DESC, x.first_seen ASC, x.source_system ASC, x.source_instance ASC, x.source_record_id ASC",
        )?;
        st.query_map([uid], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get::<_, i64>(3)? != 0,
                r.get(4)?,
                r.get(5)?,
            ))
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    for (_sys, _inst, _rec, auth, body_key, _lw) in rows {
        if let Some((obs, _)) = crate::ingest::read_body(tx, &body_key)? {
            let raise = effective_identity_serials(tx, &obs)?;
            let ev = crate::matching::IdentityEvidence::from_observation(&obs, raise);
            let site_id = site_of(&obs);
            let ctx = crate::matching::RecordCtx::from_obs(
                &obs,
                &body_key,
                &site_id,
                auth,
                obs.observed_at,
            );
            let loc: Option<String> =
                tx.c.query_row(
                    "SELECT location FROM site_xwalk
                     WHERE source_system = ?1 AND source_instance = ?2 AND source_site_id = ?3",
                    params![ctx.source_system, ctx.source_instance, ctx.site_id],
                    |r| r.get(0),
                )
                .optional()?
                .or_else(|| obs.location.clone());
            crate::matching::index_evidence(tx, uid, &ev, &ctx, loc.as_deref())?;
        }
    }
    Ok(())
}

/// Manually links a source record to `uid` (method `manual` or `review`), writing a decision row
/// and reindexing the source's previous CI (if any) and target CI.
#[allow(clippy::too_many_arguments)]
pub fn manual_link(
    tx: &Tx<'_>,
    uid: &str,
    system: &str,
    instance: &str,
    record: &str,
    method: &str,
    by: &str,
    reason: &str,
    now_ms: i64,
) -> Result<()> {
    let target = resolve(tx, uid)?;
    let prev: Option<String> = tx
        .c
        .query_row(
            "SELECT uid FROM xwalk WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3",
            params![system, instance, record],
            |r| r.get(0),
        )
        .optional()?;
    tx.c.execute(
        "DELETE FROM ci_reject WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3 AND (uid = ?4 OR uid = '*')",
        params![system, instance, record, target],
    )?;
    tx.c.execute(
        "INSERT INTO xwalk (uid, source_system, source_instance, source_record_id, authoritative,
                            method, first_seen, last_seen, state)
         VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?6, 'active')
         ON CONFLICT(source_system, source_instance, source_record_id) DO UPDATE SET
           uid = excluded.uid, method = excluded.method, state = 'active', last_seen = MAX(last_seen, excluded.last_seen)",
        params![target, system, instance, record, method, now_ms],
    )?;
    decide(
        tx,
        now_ms,
        "link",
        Some(&target),
        Some((system, instance, record)),
        Some(method),
        by,
        Some(&serde_json::json!({"reason": reason}).to_string()),
    )?;
    if let Some(old) = prev
        && old != target
    {
        reindex_ci(tx, &old)?;
    }
    reindex_ci(tx, &target)?;
    crate::review::withdraw_for_record(tx, system, instance, record, now_ms)?;
    Ok(())
}

/// Unlinks a source record from `uid` so it never re-links automatically to that CI.
#[allow(clippy::too_many_arguments)]
pub fn unlink(
    tx: &Tx<'_>,
    uid: &str,
    system: &str,
    instance: &str,
    record: &str,
    by: &str,
    reason: &str,
    now_ms: i64,
) -> Result<()> {
    let target = resolve(tx, uid)?;
    tx.c.execute(
        "INSERT OR REPLACE INTO ci_reject (source_system, source_instance, source_record_id, uid, at_ms, by_who)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![system, instance, record, target, now_ms, by],
    )?;
    tx.c.execute(
        "UPDATE xwalk SET state = 'unlinked', method = 'manual', last_seen = MAX(last_seen, ?4)
         WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3 AND uid = ?5",
        params![system, instance, record, now_ms, target],
    )?;
    decide(
        tx,
        now_ms,
        "unlink",
        Some(&target),
        Some((system, instance, record)),
        Some("manual"),
        by,
        Some(&serde_json::json!({"reason": reason}).to_string()),
    )?;
    reindex_ci(tx, &target)?;
    Ok(())
}

/// Marks a source record as "not a device" (muted crosswalk row; kept visible on Sources).
pub fn mark_muted(
    tx: &Tx<'_>,
    system: &str,
    instance: &str,
    record: &str,
    by: &str,
    reason: &str,
    now_ms: i64,
) -> Result<()> {
    let existing: Option<String> = tx
        .c
        .query_row(
            "SELECT uid FROM xwalk WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3",
            params![system, instance, record],
            |r| r.get(0),
        )
        .optional()?;
    let holder = existing.clone().unwrap_or_default();
    tx.c.execute(
        "INSERT INTO xwalk (uid, source_system, source_instance, source_record_id, authoritative,
                            method, first_seen, last_seen, state)
         VALUES (?1, ?2, ?3, ?4, 0, 'review', ?5, ?5, 'muted')
         ON CONFLICT(source_system, source_instance, source_record_id) DO UPDATE SET
           state = 'muted', method = 'review', last_seen = MAX(last_seen, excluded.last_seen)",
        params![holder, system, instance, record, now_ms],
    )?;
    tx.c.execute(
        "INSERT OR REPLACE INTO ci_reject (source_system, source_instance, source_record_id, uid, at_ms, by_who)
         VALUES (?1, ?2, ?3, '*', ?4, ?5)",
        params![system, instance, record, now_ms, by],
    )?;
    decide(
        tx,
        now_ms,
        "mute",
        if holder.is_empty() {
            None
        } else {
            Some(&holder)
        },
        Some((system, instance, record)),
        Some("review"),
        by,
        Some(&serde_json::json!({"reason": reason}).to_string()),
    )?;
    if let Some(old) = existing
        && !old.is_empty()
    {
        reindex_ci(tx, &old)?;
    }
    Ok(())
}

/// Splits selected source records off `uid` onto a brand-new CI (design section 4.1). Never
/// reuses an alias.
pub fn split(
    tx: &Tx<'_>,
    uid: &str,
    records: &[(String, String, String)],
    by: &str,
    reason: &str,
    now_ms: i64,
) -> Result<std::result::Result<String, String>> {
    let orig = resolve(tx, uid)?;
    if records.is_empty() {
        return Ok(Err("split needs at least one source record".into()));
    }
    let exists: bool =
        tx.c.query_row("SELECT 1 FROM ci WHERE uid = ?1", [&orig], |_| Ok(true))
            .optional()?
            .unwrap_or(false);
    if !exists {
        return Ok(Err(format!("no CI `{orig}`")));
    }
    let new_uid = mint_uid();
    tx.c.execute(
        "INSERT INTO ci (uid, state, created) VALUES (?1, 'active', ?2)",
        params![new_uid, now_ms],
    )?;
    let refs_json: Vec<serde_json::Value> = records
        .iter()
        .map(|(s, i, r)| {
            serde_json::json!({"source_system": s, "source_instance": i, "source_record_id": r})
        })
        .collect();
    decide(
        tx,
        now_ms,
        "split",
        Some(&orig),
        None,
        Some("manual"),
        by,
        Some(
            &serde_json::json!({"new_uid": new_uid, "records": refs_json, "reason": reason})
                .to_string(),
        ),
    )?;
    for (s, i, r) in records {
        tx.c.execute(
            "INSERT OR REPLACE INTO ci_reject (source_system, source_instance, source_record_id, uid, at_ms, by_who)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![s, i, r, orig, now_ms, by],
        )?;
        tx.c.execute(
            "INSERT INTO xwalk (uid, source_system, source_instance, source_record_id, authoritative,
                                method, first_seen, last_seen, state)
             VALUES (?1, ?2, ?3, ?4, 1, 'manual', ?5, ?5, 'active')
             ON CONFLICT(source_system, source_instance, source_record_id) DO UPDATE SET
               uid = excluded.uid, method = 'manual', state = 'active', last_seen = MAX(last_seen, excluded.last_seen)",
            params![new_uid, s, i, r, now_ms],
        )?;
    }
    reindex_ci(tx, &orig)?;
    reindex_ci(tx, &new_uid)?;
    Ok(Ok(new_uid))
}

/// Undoes a merge by marking the alias row `reverted` and reviving `alias` as an active CI
/// (design section 4.1).
pub fn revert_alias(
    tx: &Tx<'_>,
    alias: &str,
    by: &str,
    reason: &str,
    now_ms: i64,
) -> Result<std::result::Result<String, String>> {
    let target: Option<String> =
        tx.c.query_row(
            "SELECT uid FROM ci_alias WHERE alias = ?1 AND reverted = 0",
            [alias],
            |r| r.get(0),
        )
        .optional()?;
    let Some(target) = target else {
        return Ok(Err(format!("no active alias `{alias}`")));
    };
    tx.c.execute("UPDATE ci_alias SET reverted = 1 WHERE alias = ?1", [alias])?;
    tx.c.execute("UPDATE ci SET state = 'active' WHERE uid = ?1", [alias])?;
    decide(
        tx,
        now_ms,
        "revert_merge",
        Some(&target),
        None,
        Some("manual"),
        by,
        Some(&serde_json::json!({"alias": alias, "reason": reason}).to_string()),
    )?;
    reindex_ci(tx, &target)?;
    reindex_ci(tx, alias)?;
    Ok(Ok(target))
}

// -- the location crosswalk (section 4.3) -----------------------------------------------------------

/// A location row's method and its confidence (design section 4.3): `manual` and `stamped` 100,
/// `crosswalk` 90, `address` 70.
pub fn site_confidence(method: &str) -> i64 {
    match method {
        "manual" | "stamped" => 100,
        "crosswalk" => 90,
        "address" => 70,
        _ => 0,
    }
}

/// Records that a source's site is a location. A `stamped` row (the node put the slug on the
/// record) never replaces a row a person made (`manual`, `crosswalk`).
pub fn note_site(
    tx: &Tx<'_>,
    location: &str,
    system: &str,
    instance: &str,
    site_id: &str,
    method: &str,
    now_ms: i64,
) -> Result<()> {
    let existing: Option<(String, String)> =
        tx.c.query_row(
            "SELECT location, method FROM site_xwalk
             WHERE source_system = ?1 AND source_instance = ?2 AND source_site_id = ?3",
            params![system, instance, site_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match existing {
        None => {
            tx.c.execute(
                "INSERT INTO site_xwalk (location, source_system, source_instance, source_site_id,
                                         method, confidence, first_seen, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
                params![
                    location,
                    system,
                    instance,
                    site_id,
                    method,
                    site_confidence(method),
                    now_ms
                ],
            )?;
            decide(
                tx,
                now_ms,
                "site",
                None,
                Some((system, instance, site_id)),
                Some(method),
                "system",
                Some(location),
            )?;
        }
        Some((loc, m)) => {
            let person = |m: &str| m == "manual" || m == "crosswalk";
            if person(&m) && !person(method) {
                tx.c.execute(
                    "UPDATE site_xwalk SET last_seen = ?4
                     WHERE source_system = ?1 AND source_instance = ?2 AND source_site_id = ?3",
                    params![system, instance, site_id, now_ms],
                )?;
            } else {
                tx.c.execute(
                    "UPDATE site_xwalk SET location = ?4, method = ?5, confidence = ?6, last_seen = ?7
                     WHERE source_system = ?1 AND source_instance = ?2 AND source_site_id = ?3",
                    params![system, instance, site_id, location, method, site_confidence(method), now_ms],
                )?;
                if loc != location {
                    decide(
                        tx,
                        now_ms,
                        "site",
                        None,
                        Some((system, instance, site_id)),
                        Some(method),
                        "system",
                        Some(location),
                    )?;
                }
            }
        }
    }
    Ok(())
}

/// The `attrs.site` of a record: the source's own name for its site (a UniFi site, an import's
/// site column), or empty when it names none.
pub fn site_of(obs: &Observation) -> String {
    obs.attrs
        .get("site")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned()
}
