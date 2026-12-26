// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918, DSC-920 (T31.11a; design `docs/design/cmdb-companion.md` sections 3.5, 6.1 and
//! 6.2) - what happens to an observation on its way in: the intake (`outbound` and `echo_of`
//! refused on `POST /api/v1/observations` and the file import), the window rule, the bodies, and
//! the latest state of the source record and its CI.
//!
//! **The window rule** (section 6.1). A source record has one window row per window; a later
//! observation in the same window replaces it, except a record that carries `outbound`: each
//! outbound correction is kept, in a row of its own keyed by its `obs_id`, so two corrections of
//! one record within one window never merge. A later ordinary observation of the record in that
//! window replaces only the ordinary row. At most [`OUTBOUND_CAP`] outbound rows are kept per
//! source record per window; past that they are counted, not stored. `outbound` and `echo_of`
//! are accepted only in records pulled from a paired node's feed ([`Channel::Feed`]).

use rusqlite::{OptionalExtension, params};
use serde_json::Value;
use wrendns_observation::{Kind, Observation};

use crate::identity;
use crate::store::{Result, Tx};

/// The most outbound rows kept per source record per window (design section 6.1).
pub const OUTBOUND_CAP: i64 = 64;
/// The longest observation window (`window_minutes` is 15 to 1,440).
pub const MAX_WINDOW_SECS: i64 = 1_440 * 60;
/// The caps of design section 8.4: CIs and source records.
pub const MAX_CIS: i64 = 65_536;
pub const MAX_SOURCE_RECORDS: i64 = 262_144;

/// Where a record came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    /// Pulled from a paired node's feed (its snapshot or its observation pages).
    Feed,
    /// `POST /api/v1/observations` or the file import: an external system or an import.
    Post,
}

/// Why a record was refused at the door.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Refused {
    /// Its position in the batch.
    pub index: usize,
    pub field: String,
    pub reason: String,
}

/// The fields of a record the observation type does not carry (they are added within the major
/// version by T44.4, design section 3.1): kept with the body of the record that has them.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Annotations {
    pub outbound: Option<Value>,
    pub echo_of: Option<Value>,
}

impl Annotations {
    /// Whether the record carries `outbound`.
    pub fn is_outbound(&self) -> bool {
        self.outbound.is_some()
    }

    fn any(&self) -> bool {
        self.outbound.is_some() || self.echo_of.is_some()
    }
}

/// Reads one record from JSON, as the channel allows. A record from [`Channel::Post`] is refused
/// when it carries `outbound` or `echo_of`, or when its source is not `external_<name>` or
/// `import`.
pub fn read_record(
    mut v: Value,
    channel: Channel,
    index: usize,
) -> std::result::Result<(Observation, Annotations), Refused> {
    let refuse = |field: &str, reason: &str| Refused {
        index,
        field: field.to_owned(),
        reason: reason.to_owned(),
    };
    let Some(map) = v.as_object_mut() else {
        return Err(refuse("", "a record is a JSON object"));
    };
    let ann = Annotations {
        outbound: map.remove("outbound").filter(|v| !v.is_null()),
        echo_of: map.remove("echo_of").filter(|v| !v.is_null()),
    };
    if channel == Channel::Post {
        for (name, present) in [
            ("outbound", ann.outbound.is_some()),
            ("echo_of", ann.echo_of.is_some()),
        ] {
            if present {
                return Err(refuse(
                    name,
                    "accepted only in records pulled from a paired node's feed",
                ));
            }
        }
    }
    let obs: Observation = serde_json::from_value(v).map_err(|e| Refused {
        index,
        field: String::new(),
        reason: e.to_string(),
    })?;
    // The claimed body hash of a full record from an external system or a file is checked, so a
    // wrong one cannot point the record at another record's body (the bodies are keyed by the
    // hash). A node's feed is not refused for it: a node newer than the companion may hash a
    // body with fields this build does not know, and the companion keys such a body by the hash
    // it computes itself (see `apply`).
    if channel == Channel::Post
        && obs.kind == Kind::Full
        && obs.body_hash != obs.compute_body_hash()
    {
        return Err(refuse(
            "body_hash",
            "does not match the normalised fields of the record",
        ));
    }
    // The window starts at or before the observation, at most a day (the longest window) back.
    let at_s = obs.observed_at.div_euclid(1000);
    if obs.window < 0 || obs.window > at_s || at_s - obs.window > MAX_WINDOW_SECS {
        return Err(refuse(
            "window",
            "starts after the observation, or more than 1,440 minutes before it",
        ));
    }
    if channel == Channel::Post {
        let s = obs.source_system.as_str();
        if !(obs.source_system.is_external() || s == "import") {
            return Err(refuse(
                "source_system",
                "this route takes `external_<name>` or `import`",
            ));
        }
    }
    Ok((obs, ann))
}

/// How one record went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A new window row.
    Stored,
    /// It replaced the window's ordinary row.
    Replaced,
    /// The same observation (`obs_id`) was already stored: nothing changed.
    Duplicate,
    /// A newer observation of the same window is already stored.
    Stale,
    /// A new outbound row.
    OutboundStored,
    /// The record already has [`OUTBOUND_CAP`] outbound rows in the window: counted only.
    OutboundCapped,
    /// A `seen` or `gone` for a body the store does not hold: a snapshot is needed.
    UnknownBody,
    /// The caps of design section 8.4 leave no room for a new source record.
    NoRoom,
}

/// Counts of one batch.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Summary {
    pub stored: u64,
    pub replaced: u64,
    pub duplicate: u64,
    pub stale: u64,
    pub outbound_stored: u64,
    pub outbound_capped: u64,
    pub unknown_body: u64,
    pub no_room: u64,
    pub minted: u64,
    /// Records that carried nothing to make a CI from (no MAC, serial or key): T31.12's review.
    pub unlinked: u64,
}

impl Summary {
    /// Adds an outcome.
    pub fn add(&mut self, o: Outcome) {
        match o {
            Outcome::Stored => self.stored += 1,
            Outcome::Replaced => self.replaced += 1,
            Outcome::Duplicate => self.duplicate += 1,
            Outcome::Stale => self.stale += 1,
            Outcome::OutboundStored => self.outbound_stored += 1,
            Outcome::OutboundCapped => self.outbound_capped += 1,
            Outcome::UnknownBody => self.unknown_body += 1,
            Outcome::NoRoom => self.no_room += 1,
        }
    }
}

/// One batch's context: who is ingesting and when.
#[derive(Debug, Clone)]
pub struct Batch<'a> {
    /// The node (or empty) the records were pulled from: a snapshot's sweep applies to its own.
    pub origin: &'a str,
    pub now_ms: i64,
    /// The snapshot number being taken, when a snapshot page is ingested.
    pub snap: i64,
    /// The CIs and the source records the caps still allow, counted once and used up as the
    /// batch goes.
    pub ci_room: i64,
    pub record_room: i64,
    /// True during `rebuild` replay so authored MACD and history rows are not mutated.
    pub replaying: bool,
}

impl<'a> Batch<'a> {
    /// A batch starting now, with the room the caps leave.
    pub fn start(tx: &Tx<'_>, origin: &'a str, now_ms: i64, snap: i64) -> Result<Self> {
        let cis: i64 =
            tx.c.query_row("SELECT COUNT(*) FROM ci", [], |r| r.get(0))?;
        let recs: i64 =
            tx.c.query_row("SELECT COUNT(*) FROM source_record", [], |r| r.get(0))?;
        Ok(Self {
            origin,
            now_ms,
            snap,
            ci_room: MAX_CIS - cis,
            record_room: MAX_SOURCE_RECORDS - recs,
            replaying: false,
        })
    }
}

/// The body JSON of a record as stored: the normalised record with the raw record, plus the
/// annotations the observation type does not carry.
fn body_json(obs: &Observation, ann: &Annotations) -> String {
    let mut v = serde_json::to_value(obs).unwrap_or(Value::Null);
    if let Some(m) = v.as_object_mut() {
        if let Some(o) = &ann.outbound {
            m.insert("outbound".to_owned(), o.clone());
        }
        if let Some(e) = &ann.echo_of {
            m.insert("echo_of".to_owned(), e.clone());
        }
    }
    v.to_string()
}

fn kind_code(k: Kind) -> i64 {
    match k {
        Kind::Full => 0,
        Kind::Seen => 1,
        Kind::Gone => 2,
    }
}

/// Stores one observation: its window row and body, and (for an ordinary record) the latest state
/// of its source record and the CI.
#[allow(clippy::too_many_lines)]
pub fn apply(
    tx: &Tx<'_>,
    batch: &mut Batch<'_>,
    obs: &Observation,
    ann: &Annotations,
) -> Result<Outcome> {
    let (system, instance, record) = (
        obs.source_system.as_str(),
        obs.source_instance.as_str(),
        obs.source_record_id.as_str(),
    );
    let rid: Option<i64> =
        tx.c.query_row(
            "SELECT rid FROM source_record
             WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3",
            params![system, instance, record],
            |r| r.get(0),
        )
        .optional()?;
    // A seen or a gone names a body by its hash: a record the store has never seen full cannot
    // be made from it.
    // A record that carries `outbound` or `echo_of` has a body of its own, keyed by its `obs_id`
    // (the prefix keeps it apart from a body keyed by its hash, and from the other kind).
    let body_key = if ann.is_outbound() {
        format!("o:{}", obs.obs_id)
    } else if ann.any() {
        format!("e:{}", obs.obs_id)
    } else if obs.kind == Kind::Full {
        // Keyed by the hash computed here, not the one claimed.
        obs.compute_body_hash().to_string()
    } else {
        obs.body_hash.to_string()
    };
    let body_exists = |key: &str| -> Result<bool> {
        Ok(tx
            .c
            .query_row("SELECT 1 FROM obs_body WHERE key = ?1", [key], |_| Ok(true))
            .optional()?
            .unwrap_or(false))
    };
    let mut body_key = body_key;
    let mut have_body = body_exists(&body_key)?;
    if obs.kind != Kind::Full && !have_body && !ann.any() {
        // A `seen` or `gone` names the hash its node computed. When a newer node's hash differs
        // from this build's, the full record that carried it left a mapping to the key its body
        // is stored under; only that exact body stands for it. Without a mapping the body is
        // unknown (a missed full), which asks for a snapshot rather than reusing an older body.
        let alias: Option<String> =
            tx.c.query_row(
                "SELECT key FROM body_alias WHERE claimed = ?1",
                [obs.body_hash.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(key) = alias
            && body_exists(&key)?
        {
            body_key = key;
            have_body = true;
        }
    }
    if obs.kind != Kind::Full {
        if ann.any() {
            // A `seen` that carries `outbound` or `echo_of` has no body to look for and none
            // to ask a snapshot for: it is counted and left.
            return Ok(Outcome::Stale);
        }
        if rid.is_none() && batch.record_room <= 0 {
            // The caps keep the record out: a snapshot would not change that.
            return Ok(Outcome::NoRoom);
        }
        if rid.is_none() || !have_body {
            return Ok(Outcome::UnknownBody);
        }
    }
    let rid =
        if let Some(r) = rid {
            r
        } else {
            if batch.record_room <= 0 {
                return Ok(Outcome::NoRoom);
            }
            batch.record_room -= 1;
            tx.c.execute(
            "INSERT INTO source_record (source_system, source_instance, source_record_id, origin,
                                        first_seen, last_seen, last_obs, snap)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5, 0, ?6)",
            params![system, instance, record, batch.origin, obs.observed_at, batch.snap],
        )?;
            tx.c.last_insert_rowid()
        };
    // A snapshot page counts the record as carried, whatever else happens to the row.
    if batch.snap > 0 && !ann.is_outbound() {
        tx.c.execute(
            "UPDATE source_record SET snap = ?2, miss = 0, origin = ?3,
                    state = CASE WHEN state = 'gone' THEN 'present' ELSE state END
             WHERE rid = ?1",
            params![rid, batch.snap, batch.origin],
        )?;
        // Carried by a complete snapshot: present, so its crosswalk row is active again.
        tx.c.execute(
            "UPDATE xwalk SET state = 'active'
             WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3
               AND state = 'gone'",
            params![system, instance, record],
        )?;
    }
    let id = obs.obs_id.0.to_vec();
    let outbound = ann.is_outbound();
    let mut replaced = false;
    // The window row first: a duplicate or a stale record changes nothing else.
    if outbound {
        let same: bool =
            tx.c.query_row(
                "SELECT 1 FROM obs_window WHERE obs_id = ?1 AND outbound = 1",
                [&id],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if same {
            return Ok(Outcome::Duplicate);
        }
        let n: i64 = tx.c.query_row(
            "SELECT COUNT(*) FROM obs_window WHERE rid = ?1 AND window = ?2 AND outbound = 1",
            params![rid, obs.window],
            |r| r.get(0),
        )?;
        if n >= OUTBOUND_CAP {
            tx.bump_meta("outbound_capped", 1)?;
            return Ok(Outcome::OutboundCapped);
        }
    } else {
        // The same observation under another window is the same observation.
        let same: bool =
            tx.c.query_row(
                "SELECT 1 FROM obs_window WHERE obs_id = ?1 AND outbound = 0",
                [&id],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if same {
            return Ok(Outcome::Duplicate);
        }
        // A window a compacted run already covers is history: a snapshot that sends the old
        // full again must not make a second row, which compaction would turn into a run that
        // overwrites the first (H1).
        if let Some(run_body) = crate::store::run_body_at(tx, rid, obs.window)? {
            return Ok(if run_body == body_key {
                Outcome::Duplicate
            } else {
                Outcome::Stale
            });
        }
        let existing: Option<(Vec<u8>, i64)> =
            tx.c.query_row(
                "SELECT obs_id, observed_at FROM obs_window
                 WHERE rid = ?1 AND window = ?2 AND outbound = 0",
                params![rid, obs.window],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((old_id, old_at)) = &existing {
            if *old_id == id {
                return Ok(Outcome::Duplicate);
            }
            // The newer observation of a window stands; the same instant is decided by the id,
            // so the same records in any order give the same rows.
            if (*old_at, old_id.as_slice()) > (obs.observed_at, id.as_slice()) {
                return Ok(Outcome::Stale);
            }
            tx.c.execute(
                "DELETE FROM obs_window WHERE rid = ?1 AND window = ?2 AND outbound = 0",
                params![rid, obs.window],
            )?;
            replaced = true;
        }
    }
    if obs.kind == Kind::Full {
        put_body(tx, &body_key, obs, ann, batch.now_ms)?;
        if !ann.any() && obs.body_hash.to_string() != body_key {
            tx.c.execute(
                "INSERT OR REPLACE INTO body_alias (claimed, key) VALUES (?1, ?2)",
                params![obs.body_hash.to_string(), body_key],
            )?;
        }
    } else {
        tx.c.execute(
            "UPDATE obs_body SET used_ms = MAX(used_ms, ?2) WHERE key = ?1",
            params![body_key, batch.now_ms],
        )?;
    }
    tx.c.execute(
        "INSERT INTO obs_window (obs_id, rid, window, kind, body, outbound, observed_at, ingested_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![id, rid, obs.window, kind_code(obs.kind), body_key, outbound, obs.observed_at, batch.now_ms],
    )?;
    if !outbound {
        update_state_with_flags(
            tx,
            batch,
            rid,
            &body_key,
            obs,
            batch.origin,
            batch.snap,
            ann.echo_of.is_some(),
        )?;
    } else if !batch.replaying {
        crate::macd::on_outbound(tx, obs, batch.now_ms)?;
    }
    Ok(if outbound {
        Outcome::OutboundStored
    } else if replaced {
        Outcome::Replaced
    } else {
        Outcome::Stored
    })
}

fn put_body(
    tx: &Tx<'_>,
    key: &str,
    obs: &Observation,
    ann: &Annotations,
    now_ms: i64,
) -> Result<()> {
    let stored = tx.packer.encode(&body_json(obs, ann));
    let n = tx.c.execute(
        "INSERT OR IGNORE INTO obs_body (key, body, first_ms, used_ms) VALUES (?1, ?2, ?3, ?3)",
        params![key, stored, now_ms],
    )?;
    if n == 0 {
        tx.c.execute(
            "UPDATE obs_body SET used_ms = MAX(used_ms, ?2) WHERE key = ?1",
            params![key, now_ms],
        )?;
        return Ok(());
    }
    // The addresses of a new body, for display and search only (never an identifier).
    for a in &obs.addresses {
        tx.c.execute(
            "INSERT OR IGNORE INTO obs_addr (body, ip, class) VALUES (?1, ?2, ?3)",
            params![key, a.ip.to_string(), a.class],
        )?;
    }
    Ok(())
}

/// The latest state of the source record, its location row and its CI. Used by [`apply`] and by a
/// rebuild (which replays the stored observations through it).
#[allow(clippy::too_many_lines)]
pub fn update_state(
    tx: &Tx<'_>,
    batch: &mut Batch<'_>,
    rid: i64,
    body_key: &str,
    obs: &Observation,
    origin: &str,
    snap: i64,
) -> Result<()> {
    update_state_with_flags(tx, batch, rid, body_key, obs, origin, snap, false)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn update_state_with_flags(
    tx: &Tx<'_>,
    batch: &mut Batch<'_>,
    rid: i64,
    body_key: &str,
    obs: &Observation,
    origin: &str,
    snap: i64,
    is_echo: bool,
) -> Result<()> {
    // Only the newest observation of a record sets its latest state (a late older one does not).
    let (last_obs, prev_body_key): (i64, Option<String>) = tx.c.query_row(
        "SELECT last_obs, body FROM source_record WHERE rid = ?1",
        [rid],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let newest = obs.observed_at >= last_obs;
    let prev_obs = if !batch.replaying
        && newest
        && !is_echo
        && !obs.source_system.is_wren_app()
        && let Some(pkey) = prev_body_key.as_deref()
    {
        read_body(tx, pkey)?.map(|(o, _)| o)
    } else {
        None
    };
    if newest {
        let state = if obs.kind == Kind::Gone {
            "gone"
        } else {
            "present"
        };
        tx.c.execute(
            "UPDATE source_record SET body = ?2, last_seen = MAX(last_seen, ?3), last_obs = ?3, state = ?4, miss = 0,
                    origin = ?5, snap = CASE WHEN ?6 > 0 THEN ?6 ELSE snap END,
                    ci_category = COALESCE(?7, ci_category), ci_class = COALESCE(?8, ci_class),
                    name = COALESCE(?9, name),
                    location = COALESCE(?10, location),
                    last_window = MAX(last_window, ?11),
                    first_seen = MIN(first_seen, ?3)
             WHERE rid = ?1",
            params![
                rid,
                body_key,
                obs.observed_at,
                state,
                origin,
                snap,
                obs.ci_category.map(|c| format!("{c:?}").to_lowercase()),
                obs.ci_class,
                obs.name,
                obs.location,
                obs.window,
            ],
        )?;
    }
    let site_id = identity::site_of(obs);
    if obs.kind == Kind::Full
        && let Some(loc) = &obs.location
    {
        identity::note_site(
            tx,
            loc,
            obs.source_system.as_str(),
            &obs.source_instance,
            &site_id,
            "stamped",
            batch.now_ms,
        )?;
    }
    let auth = identity::effective_authoritative(tx, obs)?;
    let raise_id_serial = identity::effective_identity_serials(tx, obs)?;
    let cfg = crate::matching::MatchingSettings::load(tx)?;
    let ev = crate::matching::IdentityEvidence::from_observation(obs, raise_id_serial);
    let ctx = crate::matching::RecordCtx::from_obs(obs, body_key, &site_id, auth, batch.now_ms);
    let outcome = crate::matching::match_observation(tx, &ev, &ctx, &cfg, &mut batch.ci_room)?;
    if outcome.withdraw_reviews {
        crate::review::withdraw_for_record(
            tx,
            obs.source_system.as_str(),
            &obs.source_instance,
            &obs.source_record_id,
            batch.now_ms,
        )?;
    }
    for rev in &outcome.reviews {
        crate::review::open_review_item(
            tx,
            obs.source_system.as_str(),
            &obs.source_instance,
            &obs.source_record_id,
            body_key,
            rev,
            obs.observed_at,
            &cfg,
        )?;
    }
    let flagged_name_addr = if outcome.name_candidates.is_empty() {
        false
    } else {
        crate::review::flag_name_addr(
            tx,
            obs,
            body_key,
            &outcome.name_candidates,
            outcome.location.as_deref(),
            &cfg,
        )?
    };
    if let Some(q) = &outcome.quarantine {
        crate::review::open_quarantine(
            tx,
            obs.source_system.as_str(),
            &obs.source_instance,
            &obs.source_record_id,
            q,
            obs.observed_at,
        )?;
    }
    if outcome.keyless_review && !flagged_name_addr && !outcome.is_wren_app {
        let is_addr_only =
            !obs.addresses.is_empty() || matches!(obs.source_system.as_str(), "mdns" | "queries");
        if is_addr_only {
            crate::review::open_address_group_member(
                tx,
                obs.source_system.as_str(),
                &obs.source_instance,
                &obs.source_record_id,
                obs.name.as_deref(),
                outcome.location.as_deref(),
                body_key,
                obs.observed_at,
                &cfg,
            )?;
        } else {
            let rev = crate::matching::PendingReview {
                reason: "keyless",
                candidates: Vec::new(),
                detail: "Record has no MAC, serial, stack id, or stable key".into(),
                location: outcome.location.clone(),
            };
            crate::review::open_review_item(
                tx,
                obs.source_system.as_str(),
                &obs.source_instance,
                &obs.source_record_id,
                body_key,
                &rev,
                obs.observed_at,
                &cfg,
            )?;
        }
    }
    if let Some(uid) = &outcome.uid
        && outcome.quarantine.is_none()
        && !outcome.is_wren_app
    {
        // Always update CI-level presence so rebuild reconstructs `last_seen_ms` / `days_seen`.
        crate::macd::record_presence(tx, uid, obs)?;
        if !batch.replaying && newest && !is_echo {
            crate::macd::on_observation(
                tx,
                uid,
                obs,
                prev_obs.as_ref(),
                outcome.minted,
                outcome.location.as_deref(),
                batch.now_ms,
            )?;
        }
    }
    Ok(())
}

/// Sweeps after a complete snapshot: a source record of `origin` the snapshot did not carry
/// (`snap` differs) has missed one more complete snapshot, and is `gone` at the second (design
/// section 3.3, ADR-924). A record the snapshot carried has `miss = 0`.
pub fn sweep(tx: &Tx<'_>, origin: &str, snap: i64) -> Result<u64> {
    sweep_at(tx, origin, snap, crate::now_ms())
}

/// [`sweep`] with an explicit clock for MACD reversion timestamps.
pub fn sweep_at(tx: &Tx<'_>, origin: &str, snap: i64, now_ms: i64) -> Result<u64> {
    tx.c.execute(
        "UPDATE source_record SET miss = miss + 1 WHERE origin = ?1 AND snap <> ?2 AND state = 'present'",
        params![origin, snap],
    )?;
    let gone: Vec<(String, String, String)> = {
        let mut st = tx.c.prepare(
            "SELECT source_system, source_instance, source_record_id FROM source_record
             WHERE origin = ?1 AND snap <> ?2 AND state = 'present' AND miss >= 2",
        )?;
        st.query_map(params![origin, snap], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    for (s, i, r) in &gone {
        tx.c.execute(
            "UPDATE source_record SET state = 'gone'
             WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3",
            params![s, i, r],
        )?;
        tx.c.execute(
            "UPDATE xwalk SET state = 'gone'
             WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3
               AND state = 'active'",
            params![s, i, r],
        )?;
        crate::macd::on_record_gone(tx, s, i, r, now_ms)?;
    }
    Ok(gone.len() as u64)
}

/// The envelope of a stored observation, read back for a rebuild or a display.
pub fn read_body(tx: &Tx<'_>, key: &str) -> Result<Option<(Observation, Annotations)>> {
    let Some(text) = tx.body_text(key)? else {
        return Ok(None);
    };
    let Ok(v) = serde_json::from_str::<Value>(&text) else {
        return Ok(None);
    };
    Ok(read_record(v, Channel::Feed, 0).ok())
}

/// A JSON object map of a request body's `items`, or the body itself when it is one record or an
/// array of them.
pub fn records_of(body: Value) -> Vec<Value> {
    match body {
        Value::Array(a) => a,
        Value::Object(mut m) => match m.remove("items") {
            Some(Value::Array(a)) => a,
            Some(other) => {
                m.insert("items".to_owned(), other);
                vec![Value::Object(m)]
            }
            None => vec![Value::Object(m)],
        },
        _ => Vec::new(),
    }
}

/// Reads and stores a batch, one transaction. Refused records are listed, the rest go in.
pub fn ingest_values(
    tx: &Tx<'_>,
    batch: &mut Batch<'_>,
    values: Vec<Value>,
    channel: Channel,
) -> Result<(Summary, Vec<Refused>)> {
    let mut sum = Summary::default();
    let mut refused = Vec::new();
    for (i, v) in values.into_iter().enumerate() {
        match read_record(v, channel, i) {
            Err(r) => refused.push(r),
            Ok((mut obs, ann)) => {
                obs.ingested_at = Some(batch.now_ms);
                let room = batch.ci_room;
                sum.add(apply(tx, batch, &obs, &ann)?);
                sum.minted += u64::try_from(room - batch.ci_room).unwrap_or(0);
                if obs.kind == Kind::Full
                    && !obs.source_system.is_wren_app()
                    && !identity::has_key(&obs)
                {
                    sum.unlinked += 1;
                }
            }
        }
    }
    Ok((sum, refused))
}
