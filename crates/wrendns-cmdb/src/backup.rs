// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-920, DSC-918 (T31.11b, T31.11 criterion (6); ADR-1118 point 7, ADR-1005 section 7;
//! design `docs/design/cmdb-companion.md` section 6.4) - `wrendns-cmdb backup` and `restore`.
//!
//! A backup holds the authored tables always (`decision`, `ci_alias`, the crosswalk rows that are
//! not the system's own mints, and the location crosswalk rows a person or the crosswalk made),
//! and with `--with-observations` the observations too (`source_record`, `obs_body`, `obs_addr`,
//! `obs_window`, `obs_run`, `body_alias`). The data identifies people's devices, so a backup is
//! **always** encrypted with a passphrase; there is no unencrypted form.
//!
//! The file: the line `WRENDNS-CMDB-BACKUP`, one line of header JSON (the format, the key
//! derivation, the cipher, the nonce, whether observations are in it, the schema), then the
//! ciphertext. The same construction as the node's own backup (`wrendns backup`, ADR-903 section
//! 8): Argon2id v1.3 from the passphrase with a 16-byte random salt and the cost of Argon2's
//! defaults (m = 19 MiB, t = 2, p = 1), ChaCha20-Poly1305 with a 12-byte random nonce. The
//! associated data is the two first lines exactly, so a header changed without the passphrase
//! fails like a wrong passphrase. The plaintext is the tables as JSON lines, zstd-compressed.
//!
//! Restore checks the whole file before it writes anything, loads the authored tables, then the
//! observations in the backup, and rebuilds the derived tables from them. A backup without
//! observations leaves the pull cursor empty, so the companion takes a fresh snapshot from the
//! node at its next pull (`restore --snapshot` takes it at once).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ring::aead;
use ring::rand::SystemRandom;
use rusqlite::types::{Value as SqlValue, ValueRef};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::store::{Db, Tx};

/// The first line of every backup.
pub const MAGIC: &str = "WRENDNS-CMDB-BACKUP";
/// The header's `format`.
pub const FORMAT: &str = "wrendns-cmdb-backup";
/// The header's `version`.
pub const VERSION: u32 = 1;
/// A passphrase is at least this many characters (the node's rule, ADR-903 section 8).
pub const MIN_PASSPHRASE_CHARS: usize = 12;
const KDF_NAME: &str = "argon2id";
const AEAD_NAME: &str = "chacha20-poly1305";
const KDF_M_KIB: u32 = 19_456;
const KDF_T: u32 = 2;
const KDF_P: u32 = 1;
/// What restore runs at most (the node's bounds, ADR-903 section 8 and ADR-965).
const MAX_M_KIB: u32 = 256 * 1024;
const MAX_T: u32 = 10;
const MAX_P: u32 = 8;
const SALT_LEN: usize = 16;
/// The most bytes of header restore reads.
const MAX_HEADER: usize = 4096;
/// The most a backup's plaintext inflates to.
const MAX_PLAIN: u64 = 4 << 30;
/// What every failed decryption says: a wrong passphrase and a damaged or changed file are the
/// same to the cipher, and the message tells nothing more.
pub const WRONG: &str = "wrong passphrase, or the backup is damaged or was changed";

/// The tables always in a backup, with the rows that count as authored.
const AUTHORED: &[(&str, &str)] = &[
    ("decision", ""),
    ("ci_alias", ""),
    ("xwalk", "WHERE method IN ('manual', 'review', 'migrated')"),
    ("site_xwalk", "WHERE method IN ('manual', 'crosswalk')"),
    ("source_config", ""),
    ("precedence", ""),
    ("ci_attr_pin", ""),
    ("ci_manual_attr", ""),
    ("ci_override", ""),
    ("conflict_mute", ""),
    ("conflict_macd_request", ""),
    ("macd", ""),
    ("macd_event", ""),
    ("macd_baseline", ""),
    ("ci_attr_history", ""),
];
/// The tables required even in older schema v1–v3 backups so they still restore cleanly.
const CORE_AUTHORED: &[&str] = &["decision", "ci_alias", "xwalk", "site_xwalk"];
/// The tables a backup carries with `--with-observations`, in the order restore loads them.
const OBSERVATIONS: &[&str] = &[
    "source_record",
    "obs_body",
    "obs_addr",
    "obs_window",
    "obs_run",
    "body_alias",
];
/// The `meta` keys a backup carries (a tenant an admin accepted, the import's marks, settings).
const META_PREFIXES: &[&str] = &["signin.tenant.", "node_import.", "settings."];

/// Why a backup or a restore failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BackupError {
    #[error("{0}")]
    Message(String),
    /// The cipher refused the file: [`WRONG`].
    #[error("{WRONG}")]
    Wrong,
}

impl From<crate::store::Error> for BackupError {
    fn from(e: crate::store::Error) -> Self {
        Self::Message(e.to_string())
    }
}

impl From<rusqlite::Error> for BackupError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Message(format!("the store: {e}"))
    }
}

fn msg(m: impl Into<String>) -> BackupError {
    BackupError::Message(m.into())
}

/// The key derivation, as the header records it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Kdf {
    pub alg: String,
    pub version: u32,
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
    /// Hex.
    pub salt: String,
}

/// The header line.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub format: String,
    pub version: u32,
    pub kdf: Kdf,
    pub aead: String,
    /// Hex, 12 bytes.
    pub nonce: String,
    pub with_observations: bool,
    /// The store's schema (how many migrations ran) when the backup was made.
    pub schema: i64,
    pub created_ms: i64,
}

/// What a backup or a restore held.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub with_observations: bool,
    /// Rows per table, in table order.
    pub tables: Vec<(String, u64)>,
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// The passphrase rule.
pub fn check_passphrase(p: &str) -> Result<(), BackupError> {
    if p.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(msg(format!(
            "the passphrase must be at least {MIN_PASSPHRASE_CHARS} characters"
        )));
    }
    Ok(())
}

/// A recorded cost restore will run: bounded, with a salt and a known algorithm. A header is
/// data; it does not get to pick any cost.
fn check_kdf(k: &Kdf) -> Result<Vec<u8>, BackupError> {
    if k.alg != KDF_NAME || k.version != 0x13 {
        return Err(msg(
            "the backup's key derivation is not one this build knows",
        ));
    }
    if k.m_kib == 0 || k.t == 0 || k.p == 0 || k.m_kib > MAX_M_KIB || k.t > MAX_T || k.p > MAX_P {
        return Err(msg(format!(
            "the backup asks for a key derivation this build does not run (at most {} MiB, {MAX_T} passes and {MAX_P} lanes)",
            MAX_M_KIB / 1024
        )));
    }
    match unhex(&k.salt) {
        Some(s) if (8..=64).contains(&s.len()) => Ok(s),
        _ => Err(msg("the backup's key derivation has no usable salt")),
    }
}

fn derive(pass: &str, k: &Kdf) -> Result<Zeroizing<[u8; 32]>, BackupError> {
    let salt = check_kdf(k)?;
    let params = Params::new(k.m_kib, k.t, k.p, Some(32)).map_err(|e| msg(e.to_string()))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pass.as_bytes(), &salt, &mut *out)
        .map_err(|e| msg(e.to_string()))?;
    Ok(out)
}

fn cipher(key: &[u8; 32]) -> Result<aead::LessSafeKey, BackupError> {
    aead::UnboundKey::new(&aead::CHACHA20_POLY1305, key)
        .map(aead::LessSafeKey::new)
        .map_err(|_| msg("the backup cipher could not start"))
}

/// The column names of `table`, as the store has them.
fn columns(tx: &Tx<'_>, table: &str) -> Result<Vec<String>, BackupError> {
    let mut st = tx.c.prepare(&format!("PRAGMA table_info({table})"))?;
    let cols = st
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(cols)
}

fn to_json(v: ValueRef<'_>) -> Value {
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => json!(i),
        ValueRef::Real(f) => json!(f),
        ValueRef::Text(t) => Value::String(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => json!({ "b64": B64.encode(b) }),
    }
}

fn from_json(v: &Value) -> Result<SqlValue, BackupError> {
    Ok(match v {
        Value::Null => SqlValue::Null,
        Value::Bool(b) => SqlValue::Integer(i64::from(*b)),
        Value::Number(n) => n.as_i64().map_or_else(
            || SqlValue::Real(n.as_f64().unwrap_or_default()),
            SqlValue::Integer,
        ),
        Value::String(s) => SqlValue::Text(s.clone()),
        Value::Object(o) => match o.get("b64").and_then(Value::as_str) {
            Some(b) if o.len() == 1 => SqlValue::Blob(
                B64.decode(b)
                    .map_err(|_| msg("a value in the backup is not base64"))?,
            ),
            _ => return Err(msg("a value in the backup is not one this build reads")),
        },
        Value::Array(_) => return Err(msg("a value in the backup is not one this build reads")),
    })
}

/// The plaintext: each table as a `{"table", "cols"}` line and one array per row.
fn dump(tx: &Tx<'_>, with_observations: bool) -> Result<(Vec<u8>, Counts), BackupError> {
    let mut out = Vec::new();
    let mut counts = Counts {
        with_observations,
        tables: Vec::new(),
    };
    let mut tables: Vec<(&str, &str)> = AUTHORED.to_vec();
    if with_observations {
        tables.extend(OBSERVATIONS.iter().map(|t| (*t, "")));
    }
    for (table, filter) in tables {
        let cols = columns(tx, table)?;
        let line = json!({ "table": table, "cols": cols });
        out.extend_from_slice(line.to_string().as_bytes());
        out.push(b'\n');
        let mut st = tx.c.prepare(&format!("SELECT * FROM {table} {filter}"))?;
        let n = cols.len();
        let mut rows = st.query([])?;
        let mut count = 0u64;
        while let Some(r) = rows.next()? {
            let mut row = Vec::with_capacity(n);
            for i in 0..n {
                row.push(to_json(r.get_ref(i)?));
            }
            out.extend_from_slice(Value::Array(row).to_string().as_bytes());
            out.push(b'\n');
            count += 1;
        }
        counts.tables.push((table.to_owned(), count));
    }
    // The meta keys that are authored.
    let mut st = tx.c.prepare("SELECT key, value FROM meta ORDER BY key")?;
    let metas: Vec<(String, String)> = st
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?
        .into_iter()
        .filter(|(k, _): &(String, String)| META_PREFIXES.iter().any(|p| k.starts_with(p)))
        .collect();
    out.extend_from_slice(
        json!({"table": "meta", "cols": ["key", "value"]})
            .to_string()
            .as_bytes(),
    );
    out.push(b'\n');
    for (k, v) in &metas {
        out.extend_from_slice(json!([k, v]).to_string().as_bytes());
        out.push(b'\n');
    }
    counts.tables.push(("meta".into(), metas.len() as u64));
    Ok((out, counts))
}

fn schema_of(tx: &Tx<'_>) -> Result<i64, BackupError> {
    Ok(tx
        .meta("schema")?
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0))
}

/// Makes a backup of `db`: the whole file's bytes.
pub fn create(
    db: &Db,
    passphrase: &str,
    with_observations: bool,
    now_ms: i64,
) -> Result<(Vec<u8>, Counts), BackupError> {
    check_passphrase(passphrase)?;
    let (plain, counts, schema) = db.read(|tx| {
        let (p, c) =
            dump(tx, with_observations).map_err(|e| crate::store::Error::Bad(e.to_string()))?;
        let s = schema_of(tx).map_err(|e| crate::store::Error::Bad(e.to_string()))?;
        Ok((Zeroizing::new(p), c, s))
    })?;
    let mut compressed = Zeroizing::new(
        zstd::stream::encode_all(&plain[..], 3).map_err(|e| msg(format!("compressing: {e}")))?,
    );
    drop(plain);
    let rng = SystemRandom::new();
    let salt: [u8; SALT_LEN] = ring::rand::generate(&rng)
        .map_err(|_| msg("no random numbers"))?
        .expose();
    let nonce: [u8; aead::NONCE_LEN] = ring::rand::generate(&rng)
        .map_err(|_| msg("no random numbers"))?
        .expose();
    let header = Header {
        format: FORMAT.into(),
        version: VERSION,
        kdf: Kdf {
            alg: KDF_NAME.into(),
            version: 0x13,
            m_kib: KDF_M_KIB,
            t: KDF_T,
            p: KDF_P,
            salt: hex(&salt),
        },
        aead: AEAD_NAME.into(),
        nonce: hex(&nonce),
        with_observations,
        schema,
        created_ms: now_ms,
    };
    let head = format!(
        "{MAGIC}\n{}\n",
        serde_json::to_string(&header).map_err(|e| msg(e.to_string()))?
    );
    let file = seal(
        head,
        &header.kdf,
        nonce,
        std::mem::take(&mut *compressed),
        passphrase,
    )?;
    Ok((file, counts))
}

/// Seals the compressed plaintext under the two first lines `head` (the associated data).
fn seal(
    head: String,
    kdf: &Kdf,
    nonce: [u8; aead::NONCE_LEN],
    mut buf: Vec<u8>,
    passphrase: &str,
) -> Result<Vec<u8>, BackupError> {
    let key = derive(passphrase, kdf)?;
    cipher(&key)?
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(head.as_bytes()),
            &mut buf,
        )
        .map_err(|_| msg("the backup could not be sealed"))?;
    let mut file = head.into_bytes();
    file.extend_from_slice(&buf);
    Ok(file)
}

/// For tests: a file sealed with the real construction from any first line, header JSON and
/// plaintext, so the tag verifies and only the semantic checks can refuse it.
#[cfg(test)]
pub(crate) fn seal_raw(
    magic: &str,
    header: &Value,
    plain: &[u8],
    passphrase: &str,
) -> Result<Vec<u8>, BackupError> {
    let kdf: Kdf = serde_json::from_value(header["kdf"].clone()).map_err(|e| msg(e.to_string()))?;
    let nonce: [u8; aead::NONCE_LEN] = header["nonce"]
        .as_str()
        .and_then(unhex)
        .and_then(|n| n.try_into().ok())
        .ok_or_else(|| msg("nonce"))?;
    let compressed = zstd::stream::encode_all(plain, 3).map_err(|e| msg(e.to_string()))?;
    seal(
        format!("{magic}\n{header}\n"),
        &kdf,
        nonce,
        compressed,
        passphrase,
    )
}

/// For tests: the plaintext of a backup (what [`seal_raw`] would seal again).
#[cfg(test)]
pub(crate) fn open_raw(file: &[u8], passphrase: &str) -> Result<(Value, Vec<u8>), BackupError> {
    let (h, p) = open(file, passphrase)?;
    Ok((
        serde_json::to_value(&h).map_err(|e| msg(e.to_string()))?,
        p.to_vec(),
    ))
}

/// Reads a backup's header without the passphrase (what `restore` would load).
pub fn header_of(file: &[u8]) -> Result<(Header, usize), BackupError> {
    let magic = format!("{MAGIC}\n");
    let rest = file
        .strip_prefix(magic.as_bytes())
        .ok_or_else(|| msg("this is not a CMDB companion backup"))?;
    let end = rest
        .iter()
        .take(MAX_HEADER)
        .position(|b| *b == b'\n')
        .ok_or_else(|| msg("the backup's header is missing or too long"))?;
    let header: Header = serde_json::from_slice(&rest[..end])
        .map_err(|_| msg("the backup's header is not readable"))?;
    if header.format != FORMAT || header.version != VERSION || header.aead != AEAD_NAME {
        return Err(msg(format!(
            "the backup's format is not `{FORMAT}` version {VERSION} with {AEAD_NAME}"
        )));
    }
    Ok((header, magic.len() + end + 1))
}

/// Opens a backup: the plaintext, or [`BackupError::Wrong`].
fn open(file: &[u8], passphrase: &str) -> Result<(Header, Zeroizing<Vec<u8>>), BackupError> {
    let (header, at) = header_of(file)?;
    let nonce: [u8; aead::NONCE_LEN] = unhex(&header.nonce)
        .and_then(|n| n.try_into().ok())
        .ok_or_else(|| msg("the backup's nonce is not 12 bytes"))?;
    let key = derive(passphrase, &header.kdf)?;
    let mut buf = Zeroizing::new(file[at..].to_vec());
    let plain_len = cipher(&key)?
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(&file[..at]),
            &mut buf,
        )
        .map_err(|_| BackupError::Wrong)?
        .len();
    buf.truncate(plain_len);
    let mut plain = Zeroizing::new(Vec::new());
    zstd::stream::Decoder::new(&buf[..])
        .map_err(|e| msg(format!("the backup does not inflate: {e}")))?
        .take(MAX_PLAIN + 1)
        .read_to_end(&mut plain)
        .map_err(|e| msg(format!("the backup does not inflate: {e}")))?;
    if plain.len() as u64 > MAX_PLAIN {
        return Err(msg("the backup inflates to more than 4 GiB"));
    }
    Ok((header, plain))
}

/// One table's rows from the plaintext.
struct Table {
    name: String,
    cols: Vec<String>,
    rows: Vec<Vec<SqlValue>>,
}

fn parse(plain: &[u8], with_observations: bool) -> Result<Vec<Table>, BackupError> {
    let allowed: BTreeSet<&str> = AUTHORED
        .iter()
        .map(|(t, _)| *t)
        .chain(OBSERVATIONS.iter().copied())
        .chain(std::iter::once("meta"))
        .collect();
    let text = std::str::from_utf8(plain).map_err(|_| msg("the backup is not UTF-8 inside"))?;
    let mut out: Vec<Table> = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let v: Value =
            serde_json::from_str(line).map_err(|_| msg("a line in the backup is not JSON"))?;
        match v {
            Value::Object(o) => {
                let name = o
                    .get("table")
                    .and_then(Value::as_str)
                    .filter(|t| allowed.contains(t))
                    .ok_or_else(|| msg("the backup names a table this build does not restore"))?;
                if !with_observations && OBSERVATIONS.contains(&name) {
                    return Err(msg(
                        "the backup holds observations its header does not name",
                    ));
                }
                if out.iter().any(|t| t.name == name) {
                    return Err(msg("the backup names a table twice"));
                }
                let cols: Vec<String> = o
                    .get("cols")
                    .and_then(Value::as_array)
                    .ok_or_else(|| msg("a table in the backup has no columns"))?
                    .iter()
                    .map(|c| c.as_str().map(str::to_owned))
                    .collect::<Option<_>>()
                    .ok_or_else(|| msg("a column name in the backup is not text"))?;
                out.push(Table {
                    name: name.to_owned(),
                    cols,
                    rows: Vec::new(),
                });
            }
            Value::Array(a) => {
                let t = out
                    .last_mut()
                    .ok_or_else(|| msg("a row in the backup comes before its table"))?;
                if a.len() != t.cols.len() {
                    return Err(msg(format!(
                        "a row of `{}` has {} values for {} columns",
                        t.name,
                        a.len(),
                        t.cols.len()
                    )));
                }
                t.rows
                    .push(a.iter().map(from_json).collect::<Result<_, _>>()?);
            }
            _ => return Err(msg("a line in the backup is neither a table nor a row")),
        }
    }
    for t in CORE_AUTHORED {
        if !out.iter().any(|x| x.name == *t) {
            return Err(msg(format!("the backup has no `{t}` table")));
        }
    }
    Ok(out)
}

/// What restore found in the store before it wrote.
fn is_empty(tx: &Tx<'_>) -> Result<bool, BackupError> {
    let n: i64 = tx.c.query_row(
        "SELECT (SELECT COUNT(*) FROM decision) + (SELECT COUNT(*) FROM source_record)
              + (SELECT COUNT(*) FROM ci) + (SELECT COUNT(*) FROM ci_alias)",
        [],
        |r| r.get(0),
    )?;
    Ok(n == 0)
}

/// Every table restore may empty, children before parents (there are no foreign keys, but the
/// order is the reverse of the load).
const WIPE: &[&str] = &[
    "idempotency",
    "agent_plan",
    "companion_alert",
    "ci_attr_history",
    "macd_pending",
    "macd_baseline",
    "macd_event",
    "macd",
    "conflict_macd_request",
    "conflict_mute",
    "ci_override",
    "ci_manual_attr",
    "ci_attr_pin",
    "precedence",
    "source_config",
    "shared_mac",
    "window_mac",
    "ci_member_serial",
    "ci_reject",
    "quarantine",
    "review_member",
    "review",
    "body_alias",
    "obs_run",
    "obs_window",
    "obs_addr",
    "obs_body",
    "source_record",
    "ci_ident",
    "site_xwalk",
    "xwalk",
    "ci_alias",
    "ci",
    "decision",
];

/// Restores `file` into `db`. The store must be empty unless `force`, which empties it first.
/// Everything is checked before the one transaction that writes.
pub fn restore(
    db: &Db,
    file: &[u8],
    passphrase: &str,
    force: bool,
    now_ms: i64,
) -> Result<Counts, BackupError> {
    let (header, plain) = open(file, passphrase)?;
    let tables = parse(&plain, header.with_observations)?;
    drop(plain);
    let r = db.write(|tx| {
        restore_in(tx, &header, &tables, force, now_ms)
            .map_err(|e| crate::store::Error::Bad(e.to_string()))
    });
    match r {
        Ok(c) => Ok(c),
        Err(crate::store::Error::Bad(m)) => Err(msg(m)),
        Err(e) => Err(e.into()),
    }
}

fn restore_in(
    tx: &Tx<'_>,
    header: &Header,
    tables: &[Table],
    force: bool,
    now_ms: i64,
) -> Result<Counts, BackupError> {
    let schema = schema_of(tx)?;
    if header.schema > schema {
        return Err(msg(format!(
            "the backup was made by a newer companion (schema {} here {schema}): upgrade this one first",
            header.schema
        )));
    }
    if !is_empty(tx)? {
        if !force {
            return Err(msg(
                "the companion's store is not empty: restore into a new data directory, or give --force to replace what it holds",
            ));
        }
        for t in WIPE {
            tx.c.execute(&format!("DELETE FROM {t}"), [])?;
        }
        tx.c.execute(
            "DELETE FROM meta WHERE key LIKE 'pull.%' OR key LIKE 'snap.%' OR key LIKE 'node_import.%' OR key LIKE 'node_import_wait.%' OR key LIKE 'signin.tenant.%' OR key LIKE 'settings.%' OR key LIKE 'macd.%' OR key LIKE 'alerts.%' OR key IN ('outbound_capped', 'review_overflow', 'quarantine_overflow', 'macd_detected_overflow')",
            [],
        )?;
    }
    let mut counts = Counts {
        with_observations: header.with_observations,
        tables: Vec::new(),
    };
    for t in tables {
        if t.name == "meta" {
            for row in &t.rows {
                let (Some(SqlValue::Text(k)), Some(SqlValue::Text(v))) = (row.first(), row.get(1))
                else {
                    return Err(msg("a meta row in the backup is not two texts"));
                };
                if !META_PREFIXES.iter().any(|p| k.starts_with(p)) {
                    return Err(msg("the backup holds a meta key it may not set"));
                }
                tx.set_meta(k, v)?;
            }
            counts.tables.push((t.name.clone(), t.rows.len() as u64));
            continue;
        }
        // Column names come from the backup: only names the store's own table has are used.
        let have: BTreeSet<String> = columns(tx, &t.name)?.into_iter().collect();
        if let Some(c) = t.cols.iter().find(|c| !have.contains(*c)) {
            let shown: String = c.chars().take(32).collect();
            return Err(msg(format!(
                "the backup's `{}` has a column `{shown}` this build does not have",
                t.name
            )));
        }
        let sql = format!(
            "INSERT INTO {} ({}) VALUES ({})",
            t.name,
            t.cols.join(", "),
            vec!["?"; t.cols.len()].join(", ")
        );
        let mut st = tx.c.prepare(&sql)?;
        for row in &t.rows {
            st.execute(rusqlite::params_from_iter(row.iter()))?;
        }
        counts.tables.push((t.name.clone(), t.rows.len() as u64));
    }
    // The derived tables, from the authored ones and the observations restored.
    crate::rebuild::rebuild_in(tx, now_ms).map_err(|e| msg(e.to_string()))?;
    // REQ: DSC-920 (design section 6.4; T31.11b review, item 3) - restore loads the authored
    // tables and then the backup's observations or a fresh snapshot from the node. The backup
    // carries no pull cursor, and a cursor in this store (from before the restore) is not the
    // backup's: continuing from it would skip, or replay against the wrong state, whatever the
    // node sent between the backup and that cursor. So the pull state always goes and the next
    // pull takes a fresh snapshot, with or without observations. With observations, the restored
    // records join that snapshot by their crosswalk rows (same uids); their miss counts start
    // again, so none is marked gone before two snapshots after the restore have missed it, and
    // the snapshot number continues past every restored record's, so the first snapshot sweeps.
    tx.c.execute("DELETE FROM meta WHERE key LIKE 'pull.%'", [])?;
    if header.with_observations {
        tx.c.execute("UPDATE source_record SET miss = 0", [])?;
        let top: i64 = tx.c.query_row(
            "SELECT COALESCE(MAX(snap), 0) FROM source_record",
            [],
            |r| r.get(0),
        )?;
        let kept: i64 = tx
            .meta("snap.no")?
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        tx.set_meta("snap.no", &top.max(kept).to_string())?;
    }
    Ok(counts)
}

/// Writes `bytes` to `path` as a new owner-only file (mode 0600 on Unix), refusing to replace an
/// existing one unless `force`; written beside it and renamed into place.
///
/// REQ: DSC-918 (T31.11b review, item 2) - the file beside it has a name no other write uses
/// (the process id and a counter), so two writes at once never share it: each renames its own
/// complete file into place.
pub fn write_private(path: &std::path::Path, bytes: &[u8], force: bool) -> Result<(), BackupError> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    if path.exists() && !force {
        return Err(msg(format!(
            "{} exists: give --force to replace it",
            path.display()
        )));
    }
    sweep_stale_temps(path);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".tmp-wrendns-cmdb-{}-{seq}", std::process::id()));
    let tmp = path.with_file_name(name);
    let r = write_new(&tmp, bytes).and_then(|()| {
        std::fs::rename(&tmp, path).map_err(|e| msg(format!("{}: {e}", path.display())))
    });
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

/// REQ: DSC-918 (#361) - removes the temp files of writes that crashed between create and rename,
/// beside `path`. A file is swept only once it is an hour old, so a write still running in another
/// process keeps its own.
fn sweep_stale_temps(path: &std::path::Path) {
    const STALE: std::time::Duration = std::time::Duration::from_secs(3600);
    let (Some(dir), Some(base)) = (path.parent(), path.file_name()) else {
        return;
    };
    let prefix = format!("{}.tmp-wrendns-cmdb-", base.to_string_lossy());
    let Ok(entries) = std::fs::read_dir(if dir.as_os_str().is_empty() {
        std::path::Path::new(".")
    } else {
        dir
    }) else {
        return;
    };
    for entry in entries.flatten() {
        if !entry.file_name().to_string_lossy().starts_with(&prefix) {
            continue;
        }
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age >= STALE);
        if old {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn write_new(tmp: &std::path::Path, bytes: &[u8]) -> Result<(), BackupError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(tmp)
        .map_err(|e| msg(format!("{}: {e}", tmp.display())))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| msg(format!("{}: {e}", tmp.display())))
}

/// Where a passphrase comes from. Never a command-line argument: those end up in `ps` and shell
/// history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// The first line of this file.
    File(std::path::PathBuf),
    /// The environment variable `WRENDNS_CMDB_BACKUP_PASSPHRASE`.
    Env,
    /// One line of standard input (refused when it is a terminal).
    Stdin,
    /// Typed at the terminal, not shown.
    Prompt,
}

/// The environment variable a passphrase may come from.
pub const PASSPHRASE_ENV: &str = "WRENDNS_CMDB_BACKUP_PASSPHRASE";

fn first_line(mut r: impl std::io::Read) -> std::io::Result<Zeroizing<String>> {
    let mut text = Zeroizing::new(String::new());
    r.by_ref().take(64 * 1024).read_to_string(&mut text)?;
    let line = text.lines().next().unwrap_or_default();
    Ok(Zeroizing::new(line.to_owned()))
}

/// Turns the terminal's echo back on when dropped.
struct Echo<'a>(&'a dyn Fn(&str) -> bool);

impl Drop for Echo<'_> {
    fn drop(&mut self) {
        (self.0)("echo");
    }
}

/// Reads one line from the terminal without showing it (`stty -echo`, restored by a drop guard),
/// as the node's `wrendns backup` does.
fn prompt_hidden(label: &str) -> Result<Zeroizing<String>, BackupError> {
    use std::io::BufRead as _;
    let tty = std::fs::File::open("/dev/tty").map_err(|_| {
        msg("there is no terminal to ask on: use --passphrase-file, --passphrase-stdin or WRENDNS_CMDB_BACKUP_PASSPHRASE")
    })?;
    let stty = |arg: &str| {
        std::process::Command::new("stty")
            .arg(arg)
            .stdin(
                tty.try_clone()
                    .map_or_else(|_| std::process::Stdio::null(), std::process::Stdio::from),
            )
            .status()
            .is_ok_and(|s| s.success())
    };
    if !stty("-echo") {
        return Err(msg(
            "could not turn the terminal's echo off: use --passphrase-file",
        ));
    }
    let echo = Echo(&stty);
    let mut err = std::io::stderr();
    let _ = write!(err, "{label}");
    let _ = err.flush();
    let mut line = Zeroizing::new(String::new());
    let read = std::io::BufReader::new(&tty).read_line(&mut line);
    drop(echo);
    let _ = writeln!(err);
    read.map_err(|e| msg(e.to_string()))?;
    Ok(Zeroizing::new(
        line.trim_end_matches(['\r', '\n']).to_owned(),
    ))
}

/// The passphrase from `source`; `confirm`: a terminal asks twice.
pub fn read_passphrase(
    source: &Source,
    confirm: bool,
    env: impl Fn(&str) -> Option<String>,
) -> Result<Zeroizing<String>, BackupError> {
    use std::io::IsTerminal as _;
    let p = match source {
        Source::File(path) => std::fs::File::open(path)
            .and_then(first_line)
            .map_err(|e| msg(format!("{}: {e}", path.display())))?,
        Source::Env => Zeroizing::new(
            env(PASSPHRASE_ENV).ok_or_else(|| msg(format!("{PASSPHRASE_ENV} is not set")))?,
        ),
        Source::Stdin => {
            if std::io::stdin().is_terminal() {
                return Err(msg(
                    "standard input is a terminal, which would show the passphrase: leave out --passphrase-stdin to be asked",
                ));
            }
            first_line(std::io::stdin().lock()).map_err(|e| msg(format!("standard input: {e}")))?
        }
        Source::Prompt => {
            let a = prompt_hidden("Backup passphrase: ")?;
            if confirm {
                let b = prompt_hidden("Again: ")?;
                if *a != *b {
                    return Err(msg("the two passphrases differ"));
                }
            }
            a
        }
    };
    if p.is_empty() {
        return Err(msg("the passphrase is empty"));
    }
    Ok(p)
}

/// The passphrase source the command line names: `--passphrase-file F`, `--passphrase-stdin`,
/// else the environment variable when it is set, else the terminal. A `--passphrase` argument is
/// refused.
pub fn source_of(
    args: &[String],
    env: impl Fn(&str) -> Option<String>,
) -> Result<Source, BackupError> {
    if args
        .iter()
        .any(|a| a == "--passphrase" || a.starts_with("--passphrase="))
    {
        return Err(msg(
            "a passphrase is never a command-line argument (it would show in `ps` and the shell's history): use --passphrase-file, --passphrase-stdin, WRENDNS_CMDB_BACKUP_PASSPHRASE or the prompt",
        ));
    }
    if let Some(i) = args.iter().position(|a| a == "--passphrase-file") {
        let f = args
            .get(i + 1)
            .ok_or_else(|| msg("--passphrase-file needs a file"))?;
        return Ok(Source::File(f.into()));
    }
    if args.iter().any(|a| a == "--passphrase-stdin") {
        return Ok(Source::Stdin);
    }
    if env(PASSPHRASE_ENV).is_some_and(|v| !v.is_empty()) {
        return Ok(Source::Env);
    }
    Ok(Source::Prompt)
}
