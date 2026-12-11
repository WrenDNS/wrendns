// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.11a; ADR-1118 note (a) of 2026-11-30; design `docs/design/cmdb-companion.md`
//! section 8.3) - the SQLite base shared by `wrendns-store` (the node) and `wrendns-cmdb` (the
//! companion), moved here from the store's private helpers without a change of behaviour:
//!
//! - [`create_private`]: the file is made with mode 0600 before SQLite makes it (the WAL and the
//!   shared-memory file take their mode from it);
//! - [`tune`]: WAL, `synchronous = NORMAL`, memory temp store, `secure_delete`, a page size for a
//!   new file and a page cache;
//! - [`migrate`]: ordered migrations, the count kept in `meta.schema`;
//! - [`Packer`]: a column stored as zstd with a primer dictionary (ADR-1023), plain text when it
//!   did not shrink, and read back either way.
//!
//! The crate depends on no other part of WrenDNS. Its public items: the four above and the two
//! constants of [`Tuning`].

use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};

/// How a connection is tuned.
#[derive(Debug, Clone, Copy)]
pub struct Tuning {
    /// The page size of a new file (an existing file keeps its own).
    pub page_size: i64,
    /// The page cache, in KiB.
    pub cache_kib: i64,
}

/// Creates the file with mode 0600 before SQLite does (the WAL and the shared-memory file take
/// their mode from it). An existing file keeps its mode.
pub fn create_private(path: &Path) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).map(|_| ())
}

/// Tunes a connection: a 5-second busy timeout, WAL, `synchronous = NORMAL`, the temp store in
/// memory, the page cache, and `secure_delete` (REQ: API-014: a rewritten or deleted row's old
/// bytes are overwritten, so nothing sensitive stays in unused space).
pub fn tune(conn: &Connection, t: Tuning) -> rusqlite::Result<()> {
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.pragma_update(None, "page_size", t.page_size)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    conn.pragma_update(None, "cache_size", -t.cache_kib)?;
    conn.pragma_update(None, "secure_delete", "ON")?;
    Ok(())
}

/// Applies the migrations that have not run, in order, each in one immediate transaction; the
/// count that ran is `meta.schema`.
pub fn migrate(conn: &mut Connection, migrations: &[&str]) -> rusqlite::Result<()> {
    conn.execute(
        "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
        [],
    )?;
    loop {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let done: usize = tx
            .query_row("SELECT value FROM meta WHERE key = 'schema'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let Some(sql) = migrations.get(done) else {
            break;
        };
        tx.execute_batch(sql)?;
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('schema', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [done.saturating_add(1).to_string()],
        )?;
        tx.commit()?;
    }
    Ok(())
}

struct Codec {
    comp: zstd::bulk::Compressor<'static>,
    decomp: zstd::bulk::Decompressor<'static>,
}

/// A column stored zstd-compressed with a primer of the names it repeats in every row (a
/// raw-content dictionary, no training). A text value is plain (a row written before this form,
/// or one that did not shrink) and is read as it is.
pub struct Packer {
    codec: Mutex<Option<Codec>>,
    max_inflate: usize,
}

impl std::fmt::Debug for Packer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Packer")
            .field("max_inflate", &self.max_inflate)
            .finish_non_exhaustive()
    }
}

impl Packer {
    /// A packer with `primer` and a zstd `level`; `max_inflate` bounds what a stored value can
    /// inflate to. A primer or level zstd refuses leaves a packer that stores plain text.
    pub fn new(primer: &[u8], level: i32, max_inflate: usize) -> Self {
        let codec = (|| {
            Some(Codec {
                comp: zstd::bulk::Compressor::with_dictionary(level, primer).ok()?,
                decomp: zstd::bulk::Decompressor::with_dictionary(primer).ok()?,
            })
        })();
        Self {
            codec: Mutex::new(codec),
            max_inflate,
        }
    }

    /// `text` as stored: a blob when compressing made it smaller, else the text.
    pub fn encode(&self, text: &str) -> SqlValue {
        let packed = {
            let mut g = self.codec.lock().unwrap_or_else(PoisonError::into_inner);
            g.as_mut().and_then(|c| c.comp.compress(text.as_bytes()).ok())
        };
        match packed {
            Some(b) if b.len() < text.len() => SqlValue::Blob(b),
            _ => SqlValue::Text(text.to_owned()),
        }
    }

    /// The text of a stored value; `{}` for a value that does not decode.
    pub fn decode(&self, v: ValueRef<'_>) -> String {
        self.decode_or(v, "{}")
    }

    /// The text of a stored value; `fallback` for a value that does not decode.
    pub fn decode_or(&self, v: ValueRef<'_>, fallback: &str) -> String {
        match v {
            ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned(),
            ValueRef::Blob(b) => {
                let out = {
                    let mut g = self.codec.lock().unwrap_or_else(PoisonError::into_inner);
                    g.as_mut()
                        .and_then(|c| c.decomp.decompress(b, self.max_inflate).ok())
                };
                out.map_or_else(
                    || fallback.to_owned(),
                    |o| String::from_utf8_lossy(&o).into_owned(),
                )
            }
            _ => fallback.to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ: DSC-918 - a packed value reads back, a plain text value reads as it is, and a value
    /// that does not shrink is stored as text.
    #[test]
    fn packer_round_trips() {
        let p = Packer::new(b"{\"name\":\"\",\"model\":\"\"}", 3, 1 << 16);
        let long = format!("{{\"name\":\"{}\"}}", "a".repeat(400));
        let stored = p.encode(&long);
        assert!(matches!(stored, SqlValue::Blob(_)));
        let v = rusqlite::types::Value::from(stored);
        assert_eq!(p.decode(ValueRef::from(&v)), long);
        let short = p.encode("{}");
        assert!(matches!(short, SqlValue::Text(_)));
        assert_eq!(p.decode(ValueRef::Text(b"{\"a\":1}")), "{\"a\":1}");
        assert_eq!(p.decode(ValueRef::Null), "{}");
    }

    /// REQ: DSC-918 - migrations run once, in order, and a second open runs none.
    #[test]
    fn migrate_runs_each_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.db");
        create_private(&path).unwrap();
        let mut c = Connection::open(&path).unwrap();
        tune(
            &c,
            Tuning {
                page_size: 4096,
                cache_kib: 64,
            },
        )
        .unwrap();
        let m = ["CREATE TABLE a (x INTEGER)", "CREATE TABLE b (y INTEGER)"];
        migrate(&mut c, &m).unwrap();
        migrate(&mut c, &m).unwrap();
        let n: i64 = c
            .query_row("SELECT value FROM meta WHERE key = 'schema'", [], |r| {
                r.get::<_, String>(0).map(|s| s.parse().unwrap())
            })
            .unwrap();
        assert_eq!(n, 2);
        let mode: String = c
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(m, 0o600);
        }
    }
}
