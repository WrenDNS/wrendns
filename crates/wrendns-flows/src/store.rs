// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-001, ADR-102 (T48.1, ADR-1169) — SQLite rollup store reusing `wrendns-sqlite`
//! with the fixed retention windows of `docs/design/network-topology.md` §4.3.

use std::path::Path;
use std::time::Instant;

use rusqlite::{Connection, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use wrendns_sqlite::{Tuning, create_private, migrate, tune};

use crate::aggregate::FlushBatch;
use crate::model::PrivacyLevel;

/// Retention for `device_minute` rows: 24 hours.
pub const DEVICE_MINUTE_RETENTION_MINS: u32 = 24 * 60;
/// Retention for `device_dest_hour` rows: 24 hours (level 0 only).
pub const DEVICE_DEST_HOUR_RETENTION_HOURS: u32 = 24;
/// Retention for `device_hour` rows: 35 days.
pub const DEVICE_HOUR_RETENTION_HOURS: u32 = 35 * 24;
/// Retention for `network_hour` rows: 35 days.
pub const NETWORK_HOUR_RETENTION_HOURS: u32 = 35 * 24;

const FLOW_TUNING: Tuning = Tuning {
    page_size: 4096,
    cache_kib: 2048,
};

const MIGRATIONS: &[&str] = &[r"
CREATE TABLE device_minute (
    minute      INTEGER NOT NULL,
    device      TEXT    NOT NULL,
    bytes_in    INTEGER NOT NULL,
    bytes_out   INTEGER NOT NULL,
    packets_in  INTEGER NOT NULL,
    packets_out INTEGER NOT NULL,
    flows       INTEGER NOT NULL,
    estimated   INTEGER NOT NULL,
    PRIMARY KEY (minute, device)
) WITHOUT ROWID;

CREATE TABLE device_hour (
    hour        INTEGER NOT NULL,
    device      TEXT    NOT NULL,
    bytes_in    INTEGER NOT NULL,
    bytes_out   INTEGER NOT NULL,
    packets_in  INTEGER NOT NULL,
    packets_out INTEGER NOT NULL,
    flows       INTEGER NOT NULL,
    estimated   INTEGER NOT NULL,
    PRIMARY KEY (hour, device)
) WITHOUT ROWID;

CREATE TABLE device_dest_hour (
    hour        INTEGER NOT NULL,
    device      TEXT    NOT NULL,
    remote      TEXT    NOT NULL,
    proto       INTEGER NOT NULL,
    bytes_in    INTEGER NOT NULL,
    bytes_out   INTEGER NOT NULL,
    packets_in  INTEGER NOT NULL,
    packets_out INTEGER NOT NULL,
    flows       INTEGER NOT NULL,
    estimated   INTEGER NOT NULL,
    PRIMARY KEY (hour, device, remote, proto)
) WITHOUT ROWID;

CREATE TABLE network_hour (
    hour        INTEGER NOT NULL,
    bytes_in    INTEGER NOT NULL,
    bytes_out   INTEGER NOT NULL,
    packets_in  INTEGER NOT NULL,
    packets_out INTEGER NOT NULL,
    flows       INTEGER NOT NULL,
    estimated   INTEGER NOT NULL,
    PRIMARY KEY (hour)
) WITHOUT ROWID;
"];

/// Metrics from a single [`FlowStore::flush_batch`] call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlushStats {
    pub device_minute_rows: usize,
    pub device_dest_rows: usize,
    pub network_hour_rows: usize,
    pub duration_us: u64,
}

/// On-disk SQLite store (`0600`, WAL, `secure_delete`) for per-minute and per-hour summaries.
pub struct FlowStore {
    conn: Connection,
}

impl std::fmt::Debug for FlowStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlowStore").finish_non_exhaustive()
    }
}

impl FlowStore {
    /// Open or create `flows.db` at `path` with mode `0600` and apply migrations.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(StoreError::Io)?;
        }
        create_private(path).map_err(StoreError::Io)?;
        let mut conn = Connection::open(path).map_err(StoreError::Sqlite)?;
        tune(&conn, FLOW_TUNING).map_err(StoreError::Sqlite)?;
        migrate(&mut conn, MIGRATIONS).map_err(StoreError::Sqlite)?;
        Ok(Self { conn })
    }

    /// Borrow the underlying connection (for read-only tests and inspection).
    pub const fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Persist `batch` in one immediate transaction and prune expired rows per §4.3.
    #[allow(clippy::too_many_lines)]
    pub fn flush_batch(
        &mut self,
        batch: &FlushBatch,
        now_minute: u32,
    ) -> Result<FlushStats, StoreError> {
        let start = Instant::now();
        let now_hour = now_minute / 60;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(StoreError::Sqlite)?;

        {
            let mut stmt_dm = tx
                .prepare_cached(
                    "INSERT INTO device_minute
                        (minute, device, bytes_in, bytes_out, packets_in, packets_out, flows, estimated)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(minute, device) DO UPDATE SET
                        bytes_in    = bytes_in + excluded.bytes_in,
                        bytes_out   = bytes_out + excluded.bytes_out,
                        packets_in  = packets_in + excluded.packets_in,
                        packets_out = packets_out + excluded.packets_out,
                        flows       = flows + excluded.flows,
                        estimated   = MAX(estimated, excluded.estimated)",
                )
                .map_err(StoreError::Sqlite)?;
            let mut stmt_dev_hour = tx
                .prepare_cached(
                    "INSERT INTO device_hour
                        (hour, device, bytes_in, bytes_out, packets_in, packets_out, flows, estimated)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(hour, device) DO UPDATE SET
                        bytes_in    = bytes_in + excluded.bytes_in,
                        bytes_out   = bytes_out + excluded.bytes_out,
                        packets_in  = packets_in + excluded.packets_in,
                        packets_out = packets_out + excluded.packets_out,
                        flows       = flows + excluded.flows,
                        estimated   = MAX(estimated, excluded.estimated)",
                )
                .map_err(StoreError::Sqlite)?;

            for (key, agg) in &batch.device_minute {
                let device = key.device.to_sql_key();
                let est = i64::from(agg.estimated);
                let bi = to_i64(agg.bytes_in);
                let bo = to_i64(agg.bytes_out);
                let pi = to_i64(agg.packets_in);
                let po = to_i64(agg.packets_out);
                let fl = i64::from(agg.flows);
                stmt_dm
                    .execute(params![
                        i64::from(key.minute),
                        device,
                        bi,
                        bo,
                        pi,
                        po,
                        fl,
                        est
                    ])
                    .map_err(StoreError::Sqlite)?;
                stmt_dev_hour
                    .execute(params![
                        i64::from(key.minute / 60),
                        device,
                        bi,
                        bo,
                        pi,
                        po,
                        fl,
                        est
                    ])
                    .map_err(StoreError::Sqlite)?;
            }

            let mut stmt_dest = tx
                .prepare_cached(
                    "INSERT INTO device_dest_hour
                        (hour, device, remote, proto, bytes_in, bytes_out, packets_in, packets_out, flows, estimated)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                     ON CONFLICT(hour, device, remote, proto) DO UPDATE SET
                        bytes_in    = bytes_in + excluded.bytes_in,
                        bytes_out   = bytes_out + excluded.bytes_out,
                        packets_in  = packets_in + excluded.packets_in,
                        packets_out = packets_out + excluded.packets_out,
                        flows       = flows + excluded.flows,
                        estimated   = MAX(estimated, excluded.estimated)",
                )
                .map_err(StoreError::Sqlite)?;

            for (hour, local, remote, proto, agg) in &batch.device_dest_hour {
                stmt_dest
                    .execute(params![
                        i64::from(*hour),
                        local.to_string(),
                        remote.to_string(),
                        i64::from(*proto),
                        to_i64(agg.bytes_in),
                        to_i64(agg.bytes_out),
                        to_i64(agg.packets_in),
                        to_i64(agg.packets_out),
                        i64::from(agg.flows),
                        i64::from(agg.estimated)
                    ])
                    .map_err(StoreError::Sqlite)?;
            }

            let mut stmt_net = tx
                .prepare_cached(
                    "INSERT INTO network_hour
                        (hour, bytes_in, bytes_out, packets_in, packets_out, flows, estimated)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(hour) DO UPDATE SET
                        bytes_in    = bytes_in + excluded.bytes_in,
                        bytes_out   = bytes_out + excluded.bytes_out,
                        packets_in  = packets_in + excluded.packets_in,
                        packets_out = packets_out + excluded.packets_out,
                        flows       = flows + excluded.flows,
                        estimated   = MAX(estimated, excluded.estimated)",
                )
                .map_err(StoreError::Sqlite)?;

            for (hour, agg) in &batch.network_hour {
                stmt_net
                    .execute(params![
                        i64::from(*hour),
                        to_i64(agg.bytes_in),
                        to_i64(agg.bytes_out),
                        to_i64(agg.packets_in),
                        to_i64(agg.packets_out),
                        i64::from(agg.flows),
                        i64::from(agg.estimated)
                    ])
                    .map_err(StoreError::Sqlite)?;
            }
        }

        // Fixed retention pruning (§4.3).
        let min_dm = i64::from(now_minute.saturating_sub(DEVICE_MINUTE_RETENTION_MINS));
        let min_dest = i64::from(now_hour.saturating_sub(DEVICE_DEST_HOUR_RETENTION_HOURS));
        let min_dev_hour = i64::from(now_hour.saturating_sub(DEVICE_HOUR_RETENTION_HOURS));
        let min_nh = i64::from(now_hour.saturating_sub(NETWORK_HOUR_RETENTION_HOURS));

        tx.execute("DELETE FROM device_minute WHERE minute < ?1", [min_dm])
            .map_err(StoreError::Sqlite)?;
        tx.execute("DELETE FROM device_dest_hour WHERE hour < ?1", [min_dest])
            .map_err(StoreError::Sqlite)?;
        tx.execute("DELETE FROM device_hour WHERE hour < ?1", [min_dev_hour])
            .map_err(StoreError::Sqlite)?;
        tx.execute("DELETE FROM network_hour WHERE hour < ?1", [min_nh])
            .map_err(StoreError::Sqlite)?;

        tx.commit().map_err(StoreError::Sqlite)?;

        let duration_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        Ok(FlushStats {
            device_minute_rows: batch.device_minute.len(),
            device_dest_rows: batch.device_dest_hour.len(),
            network_hour_rows: batch.network_hour.len(),
            duration_us,
        })
    }

    /// Delete tables finer than `new_level` permits (`docs/design/network-topology.md` §4.3).
    pub fn enforce_privacy_raise(&mut self, new_level: PrivacyLevel) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(StoreError::Sqlite)?;
        match new_level {
            PrivacyLevel::Level0 => {}
            PrivacyLevel::Level1 | PrivacyLevel::Level2 => {
                tx.execute_batch(
                    "DELETE FROM device_dest_hour;
                     DELETE FROM device_minute;
                     DELETE FROM device_hour;",
                )
                .map_err(StoreError::Sqlite)?;
            }
        }
        tx.commit().map_err(StoreError::Sqlite)?;
        Ok(())
    }

    /// Total disk bytes used by the SQLite database file plus `-wal` and `-shm` sidecars.
    pub fn disk_bytes(path: &Path) -> u64 {
        let mut total = std::fs::metadata(path).map_or(0, |m| m.len());
        let wal = path.with_extension("db-wal");
        if wal != *path {
            total = total.saturating_add(std::fs::metadata(&wal).map_or(0, |m| m.len()));
        }
        let mut raw_wal = path.as_os_str().to_os_string();
        raw_wal.push("-wal");
        let raw_wal_path = std::path::PathBuf::from(raw_wal);
        if raw_wal_path != wal {
            total = total.saturating_add(std::fs::metadata(&raw_wal_path).map_or(0, |m| m.len()));
        }
        total
    }
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// Errors raised by [`FlowStore`].
#[derive(Debug)]
pub enum StoreError {
    Io(std::io::Error),
    Sqlite(rusqlite::Error),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "flow store I/O error: {e}"),
            Self::Sqlite(e) => write!(f, "flow store SQLite error: {e}"),
        }
    }
}

impl std::error::Error for StoreError {}
