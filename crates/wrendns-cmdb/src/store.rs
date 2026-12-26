// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918, DSC-920 (T31.11a; design `docs/design/cmdb-companion.md` sections 6.1 to 6.3) -
//! the companion's database: the tables of section 6.2 that T31.11a needs, the window rows,
//! bodies and runs, and their compaction, retention and disk cap.
//!
//! One file (`cmdb.db`, WAL, mode 0600) and one writer connection, on the shared SQLite base
//! (`wrendns-sqlite`). The store holds the mechanics; the window rule and the identity steps are
//! in [`crate::ingest`] and [`crate::identity`].

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use rusqlite::Connection;
use rusqlite::types::ValueRef;
use wrendns_sqlite::{Packer, Tuning};

/// The file under the data directory.
pub const FILE_NAME: &str = "cmdb.db";

/// Seconds in a day.
pub const DAY: i64 = 86_400;

/// Window rows older than this are collapsed into runs (design section 6.3).
pub const COMPACT_AFTER_DAYS: i64 = 7;
/// Runs older than this are deleted (design section 6.3).
pub const RUN_RETENTION_DAYS: i64 = 400;
/// An unreferenced body is kept at least this long (design section 6.3).
pub const BODY_RETENTION_DAYS: i64 = 90;
/// The disk cap's default, in MiB (`max_disk_mib`).
pub const DEFAULT_MAX_DISK_MIB: u64 = 1024;

/// The writer's page cache, in KiB (the idle RSS gate of design section 8.4 is 24 MiB).
const CACHE_KIB: i64 = 2048;
/// The page size of a new database.
const PAGE_SIZE: i64 = 4096;
/// The most a stored body inflates to (a record is capped well below it, 16 KiB of raw).
const BODY_INFLATE_MAX: usize = 256 * 1024;

/// Errors from the store.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cmdb database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("cmdb database: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Bad(String),
}

/// A result of this crate's store.
pub type Result<T> = std::result::Result<T, Error>;

/// The schema, applied in order; `meta.schema` records how many ran. T31.12 and later tasks append
/// their tables (`review`, `quarantine`, `precedence`, `macd`, ...) as later migrations.
const MIGRATIONS: &[&str] = &[
    // 1: the observation store, the CIs and the identity tables (T31.11a).
    "CREATE TABLE source_record (
        rid INTEGER PRIMARY KEY,
        source_system TEXT NOT NULL,
        source_instance TEXT NOT NULL,
        source_record_id TEXT NOT NULL,
        origin TEXT NOT NULL DEFAULT '',
        body TEXT,
        ci_category TEXT,
        ci_class TEXT,
        name TEXT,
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        last_obs INTEGER NOT NULL,
        state TEXT NOT NULL DEFAULT 'present',
        miss INTEGER NOT NULL DEFAULT 0,
        snap INTEGER NOT NULL DEFAULT 0,
        UNIQUE (source_system, source_instance, source_record_id)
    );
    CREATE TABLE obs_body (
        key TEXT PRIMARY KEY,
        body BLOB NOT NULL,
        first_ms INTEGER NOT NULL,
        used_ms INTEGER NOT NULL
    ) WITHOUT ROWID;
    CREATE TABLE obs_addr (
        body TEXT NOT NULL,
        ip TEXT NOT NULL,
        class INTEGER NOT NULL,
        PRIMARY KEY (body, ip)
    ) WITHOUT ROWID;
    CREATE TABLE obs_window (
        obs_id BLOB NOT NULL,
        rid INTEGER NOT NULL,
        window INTEGER NOT NULL,
        kind INTEGER NOT NULL,
        body TEXT NOT NULL,
        outbound INTEGER NOT NULL DEFAULT 0,
        observed_at INTEGER NOT NULL,
        ingested_at INTEGER NOT NULL,
        PRIMARY KEY (obs_id, outbound)
    ) WITHOUT ROWID;
    CREATE UNIQUE INDEX obs_window_ordinary ON obs_window (rid, window) WHERE outbound = 0;
    CREATE INDEX obs_window_by_rid ON obs_window (rid, window);
    CREATE TABLE obs_run (
        rid INTEGER NOT NULL,
        first_window INTEGER NOT NULL,
        last_window INTEGER NOT NULL,
        stride INTEGER NOT NULL DEFAULT 0,
        count INTEGER NOT NULL,
        body TEXT NOT NULL,
        gone INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (rid, first_window)
    ) WITHOUT ROWID;
    CREATE INDEX obs_run_by_last ON obs_run (last_window);
    CREATE TABLE ci (
        uid TEXT PRIMARY KEY,
        category TEXT,
        class TEXT,
        name TEXT,
        state TEXT NOT NULL DEFAULT 'active',
        created INTEGER NOT NULL
    ) WITHOUT ROWID;
    CREATE TABLE ci_alias (
        alias TEXT PRIMARY KEY,
        uid TEXT NOT NULL,
        at_ms INTEGER NOT NULL,
        by_who TEXT NOT NULL,
        decision INTEGER,
        reverted INTEGER NOT NULL DEFAULT 0
    ) WITHOUT ROWID;
    CREATE INDEX ci_alias_by_uid ON ci_alias (uid);
    CREATE TABLE xwalk (
        uid TEXT NOT NULL,
        source_system TEXT NOT NULL,
        source_instance TEXT NOT NULL,
        source_record_id TEXT NOT NULL,
        authoritative INTEGER NOT NULL DEFAULT 0,
        method TEXT NOT NULL,
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        state TEXT NOT NULL DEFAULT 'active',
        PRIMARY KEY (source_system, source_instance, source_record_id)
    ) WITHOUT ROWID;
    CREATE INDEX xwalk_by_uid ON xwalk (uid);
    CREATE TABLE site_xwalk (
        location TEXT NOT NULL,
        source_system TEXT NOT NULL,
        source_instance TEXT NOT NULL,
        source_site_id TEXT NOT NULL,
        method TEXT NOT NULL,
        confidence INTEGER NOT NULL,
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        PRIMARY KEY (source_system, source_instance, source_site_id)
    ) WITHOUT ROWID;
    CREATE TABLE ci_ident (
        uid TEXT NOT NULL,
        kind TEXT NOT NULL,
        value TEXT NOT NULL,
        PRIMARY KEY (uid, kind, value)
    ) WITHOUT ROWID;
    CREATE INDEX ci_ident_by_value ON ci_ident (kind, value);
    CREATE TABLE decision (
        id INTEGER PRIMARY KEY,
        at_ms INTEGER NOT NULL,
        kind TEXT NOT NULL,
        uid TEXT,
        source_system TEXT,
        source_instance TEXT,
        source_record_id TEXT,
        method TEXT,
        by_who TEXT NOT NULL,
        detail TEXT
    );
    CREATE INDEX decision_by_record ON decision (source_system, source_instance, source_record_id);",
    // 2: a node's own body hash, when it differs from the one this build computes (a newer node
    // hashing fields this build does not know), mapped to the key the body is stored under, so a
    // later `seen` or `gone` naming the node's hash finds exactly that body and nothing older.
    "CREATE TABLE body_alias (
        claimed TEXT PRIMARY KEY,
        key TEXT NOT NULL
    ) WITHOUT ROWID;",
    // 3: matching, quarantine, review queue, source config, and idempotency (T31.12; DSC-920, DSC-921).
    "ALTER TABLE ci ADD COLUMN location TEXT;
    ALTER TABLE ci ADD COLUMN manufacturer TEXT;
    ALTER TABLE ci ADD COLUMN model TEXT;
    ALTER TABLE ci ADD COLUMN randomised INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE ci ADD COLUMN confirmed_name TEXT;
    ALTER TABLE ci ADD COLUMN confirmed_class TEXT;
    ALTER TABLE ci ADD COLUMN last_window INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE source_record ADD COLUMN location TEXT;
    ALTER TABLE source_record ADD COLUMN last_window INTEGER NOT NULL DEFAULT 0;
    CREATE TABLE review (
        id INTEGER PRIMARY KEY,
        kind TEXT NOT NULL,
        reason TEXT NOT NULL,
        source_system TEXT NOT NULL,
        source_instance TEXT NOT NULL,
        source_record_id TEXT NOT NULL,
        location TEXT,
        candidates TEXT NOT NULL DEFAULT '[]',
        detail TEXT,
        state TEXT NOT NULL DEFAULT 'open',
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        last_body TEXT,
        resolved_at INTEGER,
        resolved_by TEXT,
        resolution TEXT,
        UNIQUE (kind, source_system, source_instance, source_record_id, reason)
    );
    CREATE INDEX review_by_state ON review (state, last_seen);
    CREATE INDEX review_by_reason ON review (reason, state);
    CREATE TABLE review_member (
        review_id INTEGER NOT NULL,
        source_system TEXT NOT NULL,
        source_instance TEXT NOT NULL,
        source_record_id TEXT NOT NULL,
        name TEXT,
        last_body TEXT,
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        state TEXT NOT NULL DEFAULT 'open',
        PRIMARY KEY (review_id, source_system, source_instance, source_record_id)
    ) WITHOUT ROWID;
    CREATE INDEX review_member_by_record ON review_member (source_system, source_instance, source_record_id);
    CREATE TABLE quarantine (
        id INTEGER PRIMARY KEY,
        uid TEXT NOT NULL,
        source_system TEXT NOT NULL,
        source_instance TEXT NOT NULL,
        source_record_id TEXT NOT NULL,
        conflict_kind TEXT NOT NULL,
        existing_value TEXT NOT NULL,
        incoming_value TEXT NOT NULL,
        detail TEXT,
        state TEXT NOT NULL DEFAULT 'open',
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        resolved_at INTEGER,
        resolved_by TEXT,
        UNIQUE (uid, source_system, source_instance, source_record_id)
    );
    CREATE INDEX quarantine_by_state ON quarantine (state, uid);
    CREATE TABLE ci_reject (
        source_system TEXT NOT NULL,
        source_instance TEXT NOT NULL,
        source_record_id TEXT NOT NULL,
        uid TEXT NOT NULL,
        at_ms INTEGER NOT NULL,
        by_who TEXT NOT NULL,
        PRIMARY KEY (source_system, source_instance, source_record_id, uid)
    ) WITHOUT ROWID;
    CREATE TABLE ci_member_serial (
        uid TEXT NOT NULL,
        serial TEXT NOT NULL,
        last_window INTEGER NOT NULL,
        PRIMARY KEY (uid, serial)
    ) WITHOUT ROWID;
    CREATE INDEX ci_member_serial_by_serial ON ci_member_serial (serial);
    CREATE TABLE window_mac (
        window INTEGER NOT NULL,
        mac TEXT NOT NULL,
        uid TEXT NOT NULL,
        location TEXT,
        PRIMARY KEY (window, mac, uid)
    ) WITHOUT ROWID;
    CREATE INDEX window_mac_by_wm ON window_mac (window, mac);
    CREATE TABLE shared_mac (
        mac TEXT PRIMARY KEY,
        first_window INTEGER NOT NULL,
        last_window INTEGER NOT NULL
    ) WITHOUT ROWID;
    CREATE TABLE source_config (
        source_system TEXT NOT NULL,
        source_instance TEXT NOT NULL,
        authoritative INTEGER,
        identity_serials INTEGER,
        updated_at INTEGER NOT NULL,
        updated_by TEXT NOT NULL,
        PRIMARY KEY (source_system, source_instance)
    ) WITHOUT ROWID;
    CREATE TABLE idempotency (
        key TEXT PRIMARY KEY,
        route TEXT NOT NULL,
        actor TEXT NOT NULL,
        body_hash TEXT NOT NULL,
        status INTEGER NOT NULL,
        response TEXT NOT NULL,
        at_ms INTEGER NOT NULL
    ) WITHOUT ROWID;",
    // 4: definitive sources, precedence, per-CI pins/overrides/manual values, conflict mutes,
    // and conflict-raised MACD requests (T31.14; DSC-904).
    "ALTER TABLE ci ADD COLUMN protected INTEGER NOT NULL DEFAULT 0;
    CREATE TABLE precedence (
        id INTEGER PRIMARY KEY,
        position INTEGER NOT NULL,
        ci_type TEXT NOT NULL,
        attribute TEXT NOT NULL,
        scope TEXT NOT NULL DEFAULT '',
        sources TEXT NOT NULL,
        silent TEXT NOT NULL DEFAULT 'next',
        hold_days INTEGER NOT NULL DEFAULT 7,
        updated_at INTEGER NOT NULL,
        updated_by TEXT NOT NULL,
        UNIQUE (ci_type, attribute, scope)
    );
    CREATE INDEX precedence_by_type_attr ON precedence (ci_type, attribute, position);
    CREATE TABLE ci_attr_pin (
        uid TEXT NOT NULL,
        attribute TEXT NOT NULL,
        source TEXT NOT NULL,
        accepted_values TEXT NOT NULL DEFAULT '[]',
        updated_at INTEGER NOT NULL,
        updated_by TEXT NOT NULL,
        PRIMARY KEY (uid, attribute)
    ) WITHOUT ROWID;
    CREATE TABLE ci_manual_attr (
        uid TEXT NOT NULL,
        attribute TEXT NOT NULL,
        value TEXT NOT NULL,
        protected INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL,
        updated_by TEXT NOT NULL,
        PRIMARY KEY (uid, attribute)
    ) WITHOUT ROWID;
    CREATE TABLE ci_override (
        uid TEXT NOT NULL,
        position INTEGER NOT NULL,
        source TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        updated_by TEXT NOT NULL,
        PRIMARY KEY (uid, position)
    ) WITHOUT ROWID;
    CREATE TABLE conflict_mute (
        id INTEGER PRIMARY KEY,
        uid TEXT NOT NULL,
        attribute TEXT NOT NULL,
        definitive_value TEXT NOT NULL DEFAULT '',
        reason TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        created_by TEXT NOT NULL,
        expires_at INTEGER,
        UNIQUE (uid, attribute)
    );
    CREATE INDEX conflict_mute_by_created ON conflict_mute (created_at, id);
    CREATE TABLE conflict_macd_request (
        id INTEGER PRIMARY KEY,
        uid TEXT NOT NULL,
        attribute TEXT NOT NULL,
        from_value TEXT,
        to_value TEXT,
        source TEXT NOT NULL,
        reason TEXT NOT NULL DEFAULT '',
        state TEXT NOT NULL DEFAULT 'requested',
        created_at INTEGER NOT NULL,
        created_by TEXT NOT NULL
    );
    CREATE INDEX conflict_macd_by_uid ON conflict_macd_request (uid, attribute, state);",
    // 5: MACD lifecycle, baselines, debounce queue, merged-value history, CI presence tracking,
    // and companion alert state (T31.15; DSC-905, DSC-926).
    "ALTER TABLE ci ADD COLUMN last_seen_ms INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE ci ADD COLUMN days_seen INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE ci ADD COLUMN last_seen_day INTEGER NOT NULL DEFAULT -1;
    ALTER TABLE ci ADD COLUMN has_presence_source INTEGER NOT NULL DEFAULT 0;
    CREATE TABLE macd (
        id INTEGER PRIMARY KEY,
        kind TEXT NOT NULL,
        uid TEXT NOT NULL,
        attribute TEXT,
        from_value TEXT,
        to_value TEXT,
        origin TEXT NOT NULL,
        source_key TEXT,
        observed INTEGER NOT NULL DEFAULT 0,
        state TEXT NOT NULL DEFAULT 'requested',
        closure_reason TEXT,
        reason TEXT NOT NULL DEFAULT '',
        requested_by TEXT NOT NULL DEFAULT '',
        agent_token_id TEXT,
        approver TEXT,
        comment TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        approved_at INTEGER,
        closed_at INTEGER
    );
    CREATE INDEX macd_by_state ON macd (state, created_at);
    CREATE INDEX macd_by_uid ON macd (uid, attribute, state);
    CREATE INDEX macd_by_agent ON macd (agent_token_id, created_at);
    CREATE TABLE macd_event (
        id INTEGER PRIMARY KEY,
        macd_id INTEGER NOT NULL,
        from_state TEXT,
        to_state TEXT NOT NULL,
        closure_reason TEXT,
        actor TEXT NOT NULL,
        comment TEXT,
        at_ms INTEGER NOT NULL
    );
    CREATE INDEX macd_event_by_macd ON macd_event (macd_id, id);
    CREATE TABLE macd_baseline (
        uid TEXT NOT NULL,
        attribute TEXT NOT NULL,
        source_key TEXT NOT NULL,
        value TEXT NOT NULL,
        norm_value TEXT NOT NULL,
        flagged INTEGER NOT NULL DEFAULT 0,
        flagged_macd_id INTEGER,
        updated_at INTEGER NOT NULL,
        PRIMARY KEY (uid, attribute, source_key)
    ) WITHOUT ROWID;
    CREATE TABLE macd_pending (
        uid TEXT NOT NULL,
        attribute TEXT NOT NULL,
        source_key TEXT NOT NULL,
        from_value TEXT,
        to_value TEXT NOT NULL,
        norm_value TEXT NOT NULL,
        first_seen_ms INTEGER NOT NULL,
        last_seen_ms INTEGER NOT NULL,
        batches INTEGER NOT NULL DEFAULT 1,
        PRIMARY KEY (uid, attribute, source_key)
    ) WITHOUT ROWID;
    CREATE TABLE ci_attr_history (
        id INTEGER PRIMARY KEY,
        uid TEXT NOT NULL,
        attribute TEXT NOT NULL,
        old_value TEXT,
        new_value TEXT,
        deciding_source TEXT NOT NULL,
        at_ms INTEGER NOT NULL
    );
    CREATE INDEX ci_attr_history_by_uid ON ci_attr_history (uid, at_ms DESC, id DESC);
    CREATE TABLE companion_alert (
        kind TEXT NOT NULL,
        subject TEXT NOT NULL,
        summary TEXT,
        count INTEGER,
        link TEXT,
        opened_ms INTEGER NOT NULL,
        last_sent_ms INTEGER NOT NULL DEFAULT 0,
        last_primary TEXT,
        last_epoch TEXT,
        needs_resend INTEGER NOT NULL DEFAULT 1,
        PRIMARY KEY (kind, subject)
    ) WITHOUT ROWID;
    INSERT INTO macd (
        kind, uid, attribute, from_value, to_value, origin, source_key,
        observed, state, reason, requested_by, created_at, updated_at
    )
    SELECT
        'change', uid, attribute, from_value, to_value, 'user:' || created_by, source,
        0, state, reason, created_by, created_at, created_at
    FROM conflict_macd_request;
    INSERT INTO macd_event (macd_id, from_state, to_state, actor, comment, at_ms)
    SELECT id, NULL, state, requested_by, 'migrated from conflict_macd_request', created_at
    FROM macd;
    DELETE FROM conflict_macd_request;",
    // 6: plan-only agent write queue (T31.16; DSC-907, AGT-007).
    "CREATE TABLE agent_plan (
        id TEXT PRIMARY KEY,
        tool TEXT NOT NULL,
        summary TEXT NOT NULL,
        action TEXT NOT NULL,
        target_uid TEXT,
        payload_json TEXT NOT NULL,
        preview_json TEXT NOT NULL,
        reason TEXT NOT NULL,
        requested_by TEXT NOT NULL,
        owner_key TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        state TEXT NOT NULL DEFAULT 'pending',
        decided_by TEXT,
        decided_at INTEGER,
        result_json TEXT
    ) WITHOUT ROWID;
    CREATE INDEX agent_plan_by_state ON agent_plan (state, created_at DESC);
    CREATE INDEX agent_plan_by_owner ON agent_plan (owner_key, created_at DESC);",
];

/// The primer of the stored bodies: the field names every record repeats (a raw-content
/// dictionary, no training), so a body of 600 bytes takes well under that on disk.
const BODY_PRIMER: &[u8] = b"{\"schema\":\"wrendns.observation/1\",\"obs_id\":\"\",\"source_system\":\"unifi\",\"source_instance\":\"\",\"collector\":\"\",\"source_record_id\":\"\",\"observed_at\":0,\"window\":0,\"kind\":\"full\",\"body_hash\":\"\",\"location\":\"\",\"ci_category\":\"device\",\"ci_class\":\"\",\"name\":\"\",\"name_kind\":\"client_name\",\"serials\":[{\"value\":\"\",\"rank\":\"identity\",\"role\":\"chassis\"}],\"stack_id\":\"\",\"macs\":[\"\"],\"addresses\":[{\"ip\":\"192.168.\",\"class\":1}],\"fqdn\":\"\",\"manufacturer\":\"\",\"model\":\"\",\"device_type\":\"\",\"os_name\":\"\",\"os_version\":\"\",\"firmware\":\"\",\"status\":\"OPERATIONAL\",\"last_seen\":0,\"parent\":{\"source_record_id\":\"\",\"relation\":\"connected_to\"},\"stable_keys\":[{\"kind\":\"\",\"value\":\"\"}],\"port\":\"\",\"attrs\":{\"vlan\":10,\"network\":\"\",\"ap\":\"\"},\"raw\":{}}";

/// The database.
#[derive(Debug)]
pub struct Db {
    path: PathBuf,
    w: Mutex<Connection>,
    packer: Packer,
}

/// What a write or read closure gets: the connection (inside one immediate transaction for a
/// write) and the body packer.
#[derive(Debug)]
pub struct Tx<'a> {
    pub c: &'a Connection,
    pub packer: &'a Packer,
}

impl Db {
    /// Opens (creating if needed) `path` and applies pending migrations.
    pub fn open(path: &Path) -> Result<Self> {
        wrendns_sqlite::create_private(path)?;
        let mut w = Connection::open(path)?;
        wrendns_sqlite::tune(
            &w,
            Tuning {
                page_size: PAGE_SIZE,
                cache_kib: CACHE_KIB,
            },
        )?;
        wrendns_sqlite::migrate(&mut w, MIGRATIONS)?;
        Ok(Self {
            path: path.to_path_buf(),
            w: Mutex::new(w),
            packer: Packer::new(BODY_PRIMER, 3, BODY_INFLATE_MAX),
        })
    }

    /// The file's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Runs `f` in one immediate transaction; a failure rolls everything back.
    pub fn write<T>(&self, f: impl FnOnce(&Tx<'_>) -> Result<T>) -> Result<T> {
        let mut conn = self.w.lock().unwrap_or_else(PoisonError::into_inner);
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let out = f(&Tx {
            c: &tx,
            packer: &self.packer,
        })?;
        tx.commit()?;
        Ok(out)
    }

    /// Runs `f` on the connection with no transaction of its own.
    pub fn read<T>(&self, f: impl FnOnce(&Tx<'_>) -> Result<T>) -> Result<T> {
        let conn = self.w.lock().unwrap_or_else(PoisonError::into_inner);
        f(&Tx {
            c: &conn,
            packer: &self.packer,
        })
    }

    /// `PRAGMA wal_checkpoint(TRUNCATE)`.
    pub fn checkpoint(&self) -> Result<bool> {
        let conn = self.w.lock().unwrap_or_else(PoisonError::into_inner);
        let busy: i64 = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
        Ok(busy == 0)
    }
}

impl Tx<'_> {
    /// The text of a stored body.
    pub fn body_text(&self, key: &str) -> Result<Option<String>> {
        use rusqlite::OptionalExtension;
        let v: Option<rusqlite::types::Value> = self
            .c
            .query_row("SELECT body FROM obs_body WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(v.map(|v| self.packer.decode_or(ValueRef::from(&v), "")))
    }

    /// A `meta` value.
    pub fn meta(&self, key: &str) -> Result<Option<String>> {
        use rusqlite::OptionalExtension;
        Ok(self
            .c
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    /// Sets a `meta` value.
    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        self.c.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [key, value],
        )?;
        Ok(())
    }

    /// Adds `by` to a numeric `meta` counter.
    pub fn bump_meta(&self, key: &str, by: i64) -> Result<()> {
        let now: i64 = self.meta(key)?.and_then(|v| v.parse().ok()).unwrap_or(0);
        self.set_meta(key, &now.saturating_add(by).to_string())
    }

    /// Bytes in use: the pages that hold data (the free list is not counted).
    pub fn used_bytes(&self) -> Result<i64> {
        let pages: i64 = self.c.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        let free: i64 = self
            .c
            .query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
        let size: i64 = self.c.query_row("PRAGMA page_size", [], |r| r.get(0))?;
        Ok(pages.saturating_sub(free).saturating_mul(size))
    }
}

// -- compaction, retention and the disk cap (design section 6.3) --------------------------------

/// What one run of [`maintain`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Maintained {
    /// Window rows collapsed into runs.
    pub compacted: u64,
    /// Runs deleted by retention or by the disk cap.
    pub runs_dropped: u64,
    /// Bodies deleted.
    pub bodies_dropped: u64,
    /// Whether the disk cap had to act.
    pub cap_hit: bool,
}

/// The body a compacted run says a source record had in `window`, when a run covers that window
/// (its windows are `first_window + i * stride`).
pub fn run_body_at(tx: &Tx<'_>, rid: i64, window: i64) -> Result<Option<String>> {
    use rusqlite::OptionalExtension;
    let row: Option<(String, i64, i64)> =
        tx.c.query_row(
            "SELECT body, first_window, stride FROM obs_run
             WHERE rid = ?1 AND first_window <= ?2 AND last_window >= ?2
             ORDER BY first_window DESC LIMIT 1",
            rusqlite::params![rid, window],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    Ok(row.and_then(|(body, first, stride)| {
        let hit = if stride == 0 {
            window == first
        } else {
            (window - first) % stride == 0
        };
        hit.then_some(body)
    }))
}

/// A run being built: (rid, first, last, stride, count, body, gone).
type Run = (i64, i64, i64, i64, i64, String, bool);

/// Collapses runs of window rows with the same body older than `cutoff_window` (Unix s) into
/// `obs_run` rows. A run answers "what did this source say in window W" exactly: its windows are
/// `first_window + i * stride` for `i < count`. Outbound rows are never compacted. A window a run
/// already covers is dropped, never turned into a second run, and a run is never replaced.
pub fn compact(tx: &Tx<'_>, cutoff_window: i64) -> Result<u64> {
    compact_with(tx, cutoff_window, false)
}

/// [`compact`], and with `keep_latest` the newest window row of every record stays a row: the
/// disk cap compacts everything else, but a changed observation of the current window must still
/// replace its row, not meet a run that covers it.
#[allow(clippy::too_many_lines)]
pub fn compact_with(tx: &Tx<'_>, cutoff_window: i64, keep_latest: bool) -> Result<u64> {
    struct Row {
        rid: i64,
        window: i64,
        body: String,
        gone: bool,
    }
    let newest_stays = "AND (?2 = 0 OR window < (SELECT MAX(w2.window) FROM obs_window w2
                                                  WHERE w2.rid = obs_window.rid AND w2.outbound = 0))";
    let rows: Vec<Row> = {
        let mut st = tx.c.prepare(&format!(
            "SELECT rid, window, body, kind FROM obs_window
             WHERE outbound = 0 AND window < ?1 {newest_stays} ORDER BY rid, window"
        ))?;
        let it = st.query_map(rusqlite::params![cutoff_window, keep_latest], |r| {
            Ok(Row {
                rid: r.get(0)?,
                window: r.get(1)?,
                body: r.get(2)?,
                gone: r.get::<_, i64>(3)? == 2,
            })
        })?;
        it.collect::<rusqlite::Result<_>>()?
    };
    if rows.is_empty() {
        return Ok(0);
    }
    let mut upsert = tx.c.prepare_cached(
        "INSERT OR REPLACE INTO obs_run (rid, first_window, last_window, stride, count, body, gone)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?;
    let mut cur: Option<Run> = None;
    let mut last_rid = -1;
    // The last window the record's earlier runs reach: a row at or before it is already history.
    let mut max_last = i64::MIN;
    for row in &rows {
        if row.rid != last_rid {
            if let Some(r) = cur.take() {
                upsert.execute(rusqlite::params![r.0, r.1, r.2, r.3, r.4, r.5, r.6])?;
            }
            last_rid = row.rid;
            max_last = tx.c.query_row(
                "SELECT COALESCE(MAX(last_window), -1) FROM obs_run WHERE rid = ?1",
                [row.rid],
                |r| r.get(0),
            )?;
            // Continue the run the record already has, when this row extends it.
            cur = {
                use rusqlite::OptionalExtension;
                tx.c.query_row(
                    "SELECT rid, first_window, last_window, stride, count, body, gone
                     FROM obs_run WHERE rid = ?1 ORDER BY last_window DESC LIMIT 1",
                    [row.rid],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get::<_, i64>(6)? != 0,
                        ))
                    },
                )
                .optional()?
            };
        }
        if row.window <= max_last {
            // A run of this record already reaches this window. When it covers it, the row is a
            // second copy (a snapshot sent an old full again) and is only dropped; a run is
            // never replaced by a shorter one (H1). A window in a gap of the runs becomes a run
            // of its own and never overwrites one.
            if run_body_at(tx, row.rid, row.window)?.is_none() {
                tx.c.execute(
                    "INSERT OR IGNORE INTO obs_run (rid, first_window, last_window, stride, count, body, gone)
                     VALUES (?1, ?2, ?2, 0, 1, ?3, ?4)",
                    rusqlite::params![row.rid, row.window, row.body, row.gone],
                )?;
            }
            continue;
        }
        let extends = cur.as_ref().is_some_and(|c| {
            c.5 == row.body
                && c.6 == row.gone
                && row.window > c.2
                && (c.4 == 1 || row.window - c.2 == c.3)
        });
        if extends {
            if let Some(c) = cur.as_mut() {
                if c.4 == 1 {
                    c.3 = row.window - c.2;
                }
                c.2 = row.window;
                c.4 += 1;
            }
        } else {
            if let Some(r) = cur.take() {
                upsert.execute(rusqlite::params![r.0, r.1, r.2, r.3, r.4, r.5, r.6])?;
            }
            cur = Some((
                row.rid,
                row.window,
                row.window,
                0,
                1,
                row.body.clone(),
                row.gone,
            ));
        }
    }
    if let Some(r) = cur.take() {
        upsert.execute(rusqlite::params![r.0, r.1, r.2, r.3, r.4, r.5, r.6])?;
    }
    drop(upsert);
    let n = tx.c.execute(
        &format!("DELETE FROM obs_window WHERE outbound = 0 AND window < ?1 {newest_stays}"),
        rusqlite::params![cutoff_window, keep_latest],
    )?;
    Ok(n as u64)
}

/// Deletes the bodies nothing refers to that were last used before `used_before` (Unix ms).
fn drop_orphan_bodies(tx: &Tx<'_>, used_before: i64) -> Result<u64> {
    let n = tx.c.execute(
        "DELETE FROM obs_body WHERE used_ms < ?1
           AND key NOT IN (SELECT body FROM obs_window)
           AND key NOT IN (SELECT body FROM obs_run)
           AND key NOT IN (SELECT body FROM source_record WHERE body IS NOT NULL)",
        [used_before],
    )?;
    tx.c.execute(
        "DELETE FROM obs_addr WHERE body NOT IN (SELECT key FROM obs_body)",
        [],
    )?;
    tx.c.execute(
        "DELETE FROM body_alias WHERE key NOT IN (SELECT key FROM obs_body)",
        [],
    )?;
    Ok(n as u64)
}

/// The daily upkeep: compaction after 7 days, retention (runs 400 days, bodies 90 days), review
/// queue 30-day expiry, old `window_mac` and `idempotency` pruning, and the disk cap. A decision,
/// an alias and a crosswalk row are never touched. `max_disk_mib` is the cap (`0` means none).
pub fn maintain(tx: &Tx<'_>, now_ms: i64, max_disk_mib: u64) -> Result<Maintained> {
    let secs = now_ms / 1000;
    crate::review::expire(tx, now_ms)?;
    crate::macd::tick(tx, now_ms)?;
    crate::plans::prune(tx, now_ms)?;
    tx.c.execute(
        "DELETE FROM conflict_mute WHERE expires_at IS NOT NULL AND expires_at <= ?1",
        [now_ms],
    )?;
    tx.c.execute(
        "DELETE FROM window_mac WHERE window < ?1",
        [secs - COMPACT_AFTER_DAYS * DAY],
    )?;
    tx.c.execute(
        "DELETE FROM idempotency WHERE at_ms < ?1",
        [now_ms - DAY * 1000],
    )?;
    tx.c.execute(
        "DELETE FROM idempotency WHERE key NOT IN (SELECT key FROM idempotency ORDER BY at_ms DESC LIMIT 2000)",
        [],
    )?;
    let mut out = Maintained {
        compacted: compact(tx, secs - COMPACT_AFTER_DAYS * DAY)?,
        ..Maintained::default()
    };
    out.runs_dropped = tx.c.execute(
        "DELETE FROM obs_run WHERE last_window < ?1",
        [secs - RUN_RETENTION_DAYS * DAY],
    )? as u64;
    // The outbound rows are not compacted (each is kept, design section 6.1); they go with the
    // runs, after the same 400 days.
    out.runs_dropped += tx.c.execute(
        "DELETE FROM obs_window WHERE outbound = 1 AND window < ?1",
        [secs - RUN_RETENTION_DAYS * DAY],
    )? as u64;
    out.bodies_dropped = drop_orphan_bodies(tx, now_ms - BODY_RETENTION_DAYS * DAY * 1000)?;
    if max_disk_mib == 0 {
        return Ok(out);
    }
    let cap = i64::try_from(max_disk_mib.saturating_mul(1 << 20)).unwrap_or(i64::MAX);
    if tx.used_bytes()? <= cap {
        return Ok(out);
    }
    // Over the cap: compact everything first, then drop the oldest runs, 500 at a time.
    out.cap_hit = true;
    out.compacted += compact_with(tx, secs + 1, true)?;
    while tx.used_bytes()? > cap {
        let n = tx.c.execute(
            "DELETE FROM obs_run WHERE (rid, first_window) IN
               (SELECT rid, first_window FROM obs_run ORDER BY last_window LIMIT 500)",
            [],
        )?;
        // With no run left the cap reclaims the oldest outbound rows too.
        let n = if n == 0 {
            tx.c.execute(
                "DELETE FROM obs_window WHERE outbound = 1 AND obs_id IN
                   (SELECT obs_id FROM obs_window WHERE outbound = 1 ORDER BY window LIMIT 500)",
                [],
            )?
        } else {
            n
        };
        if n == 0 {
            break;
        }
        out.runs_dropped += n as u64;
        out.bodies_dropped += drop_orphan_bodies(tx, now_ms)?;
    }
    Ok(out)
}
