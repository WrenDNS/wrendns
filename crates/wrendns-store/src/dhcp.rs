// SPDX-License-Identifier: AGPL-3.0-or-later
//! The DHCP lease store (`docs/design/dhcp.md` section 4.5 rules 2, 4, 5, 6, 7 and section 9.1).
//!
//! REQ: OPS-008, CLU-903. Its own SQLite file (`dhcp.db` in the data directory, 0600, WAL,
//! `synchronous=FULL`), one connection owned by the caller (the DHCP thread). The state store
//! cannot hold it: that one runs under `synchronous=NORMAL`, which can lose a commit at a power
//! cut. Nothing here opens a socket, starts a thread or reads a clock: every time comes in as a
//! boot-clock [`BootMs`].
//!
//! Durability order. [`DhcpStore::commit`] commits the rows and then writes the record's heads
//! (write-temp, fsync, rename, fsync of the directory). The record therefore never runs ahead of a
//! store that is not older: a store restored from an older copy shows heads the record is ahead of
//! (a gap), and a crash between the two leaves the record behind the store, which is harmless.
//! The caller answers a client only after `commit` returns `Ok`.
//!
//! Tables: `leases` (the logical columns of [`LeaseRow`]), `hostnames` (not stored at privacy
//! level 2 and above), `last_clients` (the previous client of a freed address, at most 30 days,
//! not stored at level 2 and above), `reuse` (reuse deadlines), `waits` (stored W and Wl
//! deadlines), `chain` (one entry per start, never pruned), `observations` (listen-only
//! observations, kept 7 days), `meta` (`schema` and the boot-clock `mark`).

pub mod files;

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use wrendns_dhcp::types::{
    BootMs, ChainEntry, ClientKey, DurMs, Gen, LeaseRow, LeaseState, NodeRecord, Stamp, Wait,
    WaitCause, WriteOrder,
};

pub use files::{
    DhcpPaths, FirstStartEvidence, Marker, RecordFile, RecordRead, SettleFile, atomic_write,
    store_present,
};

/// The schema this build writes (`meta.schema`).
const SCHEMA: u32 = 2;
/// How long a freed address keeps its previous client (design section 9.1, level 0): 30 days.
pub const LAST_CLIENT_KEEP_MS: DurMs = 30 * 24 * 60 * 60 * 1000;
/// How long listen-only observations are kept (design section 9.1): 7 days.
pub const OBSERVATION_KEEP_MS: DurMs = 7 * 24 * 60 * 60 * 1000;
/// The boot-clock mark is written at least this often (rule 7): every 60 s.
pub const MARK_EVERY_MS: DurMs = 60_000;

/// Errors from the DHCP lease store and its files.
#[derive(Debug, thiserror::Error)]
pub enum DhcpStoreError {
    /// The store file exists but cannot be read as a lease store (not a database, corrupt, a
    /// row that does not decode). The rules mark the store lost and wait Wl.
    #[error("the DHCP lease store is unreadable: {0}")]
    Unreadable(String),
    /// A newer build wrote the store (its schema is above this build's).
    #[error("the DHCP lease store has schema {0}, newer than this build knows")]
    TooNew(u32),
    /// A row cannot be stored (OFFERED is memory only).
    #[error("a DHCP lease row cannot be stored: {0}")]
    BadRow(String),
    /// A write to the store failed (disk full, I/O); nothing was committed.
    #[error("the DHCP lease store failed: {0}")]
    Sqlite(rusqlite::Error),
    /// A file beside the store failed.
    #[error("a DHCP file failed: {0}")]
    Io(#[from] std::io::Error),
    /// The record file exists but cannot be read.
    #[error("the DHCP record file is unreadable: {0}")]
    RecordUnreadable(String),
}

impl DhcpStoreError {
    /// Whether the store counts as lost for the rules (unreadable).
    pub fn is_unreadable(&self) -> bool {
        matches!(self, DhcpStoreError::Unreadable(_))
    }
}

fn classify(e: rusqlite::Error) -> DhcpStoreError {
    use rusqlite::ErrorCode::{DatabaseCorrupt, NotADatabase};
    if let rusqlite::Error::SqliteFailure(f, _) = &e
        && matches!(f.code, NotADatabase | DatabaseCorrupt)
    {
        return DhcpStoreError::Unreadable(e.to_string());
    }
    DhcpStoreError::Sqlite(e)
}

impl From<rusqlite::Error> for DhcpStoreError {
    fn from(e: rusqlite::Error) -> Self {
        classify(e)
    }
}

/// Result of the store's operations.
pub type Result<T> = std::result::Result<T, DhcpStoreError>;

/// What [`DhcpStore::open`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opened {
    /// There was no file (or an empty one): a new store was created empty.
    Created,
    /// An existing store was opened.
    Existing,
}

/// One listen-only observation (a server seen, a conflict, a detector hit).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    /// When, on the boot clock.
    pub at: BootMs,
    /// The kind (a short label).
    pub kind: String,
    /// The detail; empty at privacy level 2 and above.
    pub detail: String,
}

/// The changes of one commit: the effects of one rule transition, in one transaction.
#[derive(Clone, Debug, Default)]
pub struct Batch {
    /// Rows to insert or replace (an OFFERED row is refused).
    pub rows: Vec<LeaseRow>,
    /// A host name per address, `None` clears it. Ignored at level 2 and above.
    pub names: Vec<(Ipv4Addr, Option<String>)>,
    /// The previous client of an address with the time it was freed, `None` clears it. Ignored at
    /// level 2 and above; an ABANDONED address never keeps one.
    pub last_clients: Vec<(Ipv4Addr, Option<(ClientKey, BootMs)>)>,
    /// Reuse deadlines, `None` clears one.
    pub reuse: Vec<(Ipv4Addr, Option<BootMs>)>,
    /// Waits to store (the same cause replaces its deadline).
    pub waits: Vec<Wait>,
    /// Waits that ended.
    pub waits_ended: Vec<WaitCause>,
    /// Chain entries to add or update (one per start).
    pub chain: Vec<ChainEntry>,
    /// Observations to add.
    pub observations: Vec<Observation>,
    /// REQ: CLU-903 (T51.6; rule 6) — contiguous held heads per generation to persist atomically
    /// alongside lease writes.
    pub held_heads: Vec<(Gen, u64)>,
}

/// The record to write after the store commit, with the boot clock at the commit.
#[derive(Clone, Copy, Debug)]
pub struct RecordWrite<'a> {
    /// The file.
    pub file: &'a RecordFile,
    /// The record, with the heads this commit reached.
    pub record: &'a NodeRecord,
    /// The boot clock now.
    pub now: BootMs,
}

/// Everything the store holds (read at start).
#[derive(Clone, Debug, Default)]
pub struct Loaded {
    /// The lease rows.
    pub rows: Vec<LeaseRow>,
    /// Host names.
    pub names: BTreeMap<Ipv4Addr, String>,
    /// Previous clients with the time they were freed.
    pub last_clients: BTreeMap<Ipv4Addr, (ClientKey, BootMs)>,
    /// Reuse deadlines.
    pub reuse: BTreeMap<Ipv4Addr, BootMs>,
    /// Stored waits.
    pub waits: Vec<Wait>,
    /// The generation chain, oldest first.
    pub chain: Vec<ChainEntry>,
    /// Observations, oldest first.
    pub observations: Vec<Observation>,
    /// The boot-clock mark.
    pub mark: Option<BootMs>,
    /// REQ: CLU-903 (T51.6; rule 6) — persisted contiguous held heads per generation.
    pub held_heads: BTreeMap<Gen, u64>,
}

/// What a prune removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pruned {
    /// Host names removed.
    pub names: usize,
    /// Previous clients removed.
    pub last_clients: usize,
    /// Observations removed.
    pub observations: usize,
}

/// The lease store. One connection; the caller owns it (the DHCP thread).
#[derive(Debug)]
pub struct DhcpStore {
    conn: Connection,
    path: PathBuf,
    level: u8,
}

fn to_i64(u: u64) -> i64 {
    i64::try_from(u).unwrap_or(i64::MAX)
}

fn corrupt(what: &str) -> DhcpStoreError {
    DhcpStoreError::Unreadable(format!("a stored {what} does not decode"))
}

fn from_u64(i: i64, what: &str) -> Result<u64> {
    u64::try_from(i).map_err(|_| corrupt(what))
}

fn from_u32(i: i64, what: &str) -> Result<u32> {
    u32::try_from(i).map_err(|_| corrupt(what))
}

fn create_private(path: &Path) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).map(|_| ())
}

const MIGRATION_1: &str = "
CREATE TABLE leases (
    addr INTEGER PRIMARY KEY, client_kind INTEGER, client BLOB, state INTEGER NOT NULL,
    e INTEGER NOT NULL, p INTEGER NOT NULL, mclt INTEGER NOT NULL, lease INTEGER NOT NULL,
    conflict_kind INTEGER, conflict BLOB, h INTEGER NOT NULL,
    g_owner INTEGER NOT NULL, g_id INTEGER NOT NULL, n INTEGER NOT NULL,
    o_epoch INTEGER NOT NULL, o_owner INTEGER NOT NULL, o_seq INTEGER NOT NULL, o_n INTEGER NOT NULL
);
CREATE TABLE hostnames (addr INTEGER PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE last_clients (
    addr INTEGER PRIMARY KEY, kind INTEGER NOT NULL, client BLOB NOT NULL, freed_at INTEGER NOT NULL
);
CREATE TABLE reuse (addr INTEGER PRIMARY KEY, until INTEGER NOT NULL);
CREATE TABLE waits (
    tag TEXT NOT NULL, a INTEGER NOT NULL, b INTEGER NOT NULL, until INTEGER NOT NULL,
    PRIMARY KEY (tag, a, b)
);
CREATE TABLE chain (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, owner INTEGER NOT NULL, id INTEGER NOT NULL,
    end_n INTEGER NOT NULL, superseded INTEGER NOT NULL, placeholder INTEGER NOT NULL,
    UNIQUE (owner, id)
);
CREATE TABLE observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, kind TEXT NOT NULL,
    detail TEXT NOT NULL
);
";

const MIGRATION_2: &str = "
CREATE TABLE IF NOT EXISTS held_heads (
    owner INTEGER NOT NULL, id INTEGER NOT NULL, held_n INTEGER NOT NULL,
    PRIMARY KEY (owner, id)
);
";

fn cause_cols(c: &WaitCause) -> (&'static str, i64, i64) {
    match c {
        WaitCause::Activation { epoch } => ("activation", to_i64(*epoch), 0),
        WaitCause::RestartAsActive { clock } => ("restart", to_i64(*clock), 0),
        WaitCause::AcksNotCounted { epoch } => ("acks", to_i64(*epoch), 0),
        WaitCause::OtherWriter(g) => ("other", i64::from(g.owner), i64::from(g.id)),
        WaitCause::Older(g) => ("older", i64::from(g.owner), i64::from(g.id)),
        WaitCause::StoreLost => ("lost", 0, 0),
        WaitCause::StoreUnreadable => ("unreadable", 0, 0),
        WaitCause::StoreRestored => ("restored", 0, 0),
        WaitCause::NotChecked => ("notchecked", 0, 0),
        WaitCause::StatementRemoving(n) => ("removing", i64::from(*n), 0),
        WaitCause::NewRecord => ("newrecord", 0, 0),
    }
}

fn cause_of(tag: &str, a: i64, b: i64) -> Result<WaitCause> {
    let g = || -> Result<Gen> {
        Ok(Gen {
            owner: from_u32(a, "wait")?,
            id: from_u32(b, "wait")?,
        })
    };
    Ok(match tag {
        "activation" => WaitCause::Activation {
            epoch: from_u64(a, "wait")?,
        },
        "restart" => WaitCause::RestartAsActive {
            clock: from_u64(a, "wait")?,
        },
        "acks" => WaitCause::AcksNotCounted {
            epoch: from_u64(a, "wait")?,
        },
        "other" => WaitCause::OtherWriter(g()?),
        "older" => WaitCause::Older(g()?),
        "lost" => WaitCause::StoreLost,
        "unreadable" => WaitCause::StoreUnreadable,
        "restored" => WaitCause::StoreRestored,
        "notchecked" => WaitCause::NotChecked,
        "removing" => WaitCause::StatementRemoving(from_u32(a, "wait")?),
        "newrecord" => WaitCause::NewRecord,
        _ => return Err(corrupt("wait")),
    })
}

fn key_cols(k: Option<&ClientKey>) -> (Option<i64>, Option<&[u8]>) {
    match k {
        Some(k) => (Some(i64::from(k.kind())), Some(k.bytes())),
        None => (None, None),
    }
}

fn key_of(kind: Option<i64>, bytes: Option<Vec<u8>>) -> Result<Option<ClientKey>> {
    match (kind, bytes) {
        (Some(k), Some(b)) => {
            let k = u8::try_from(k).map_err(|_| corrupt("client"))?;
            ClientKey::from_parts(k, &b)
                .map(Some)
                .ok_or_else(|| corrupt("client"))
        }
        _ => Ok(None),
    }
}

fn addr_i(a: Ipv4Addr) -> i64 {
    i64::from(u32::from(a))
}

fn addr_of(i: i64) -> Result<Ipv4Addr> {
    Ok(Ipv4Addr::from(from_u32(i, "address")?))
}

type RawRow = (
    i64,
    (Option<i64>, Option<Vec<u8>>),
    i64,
    [i64; 4],
    (Option<i64>, Option<Vec<u8>>),
    [i64; 4],
    [i64; 4],
);

fn lease_of(raw: RawRow) -> Result<LeaseRow> {
    let (addr, client, state, t, conflict, g, o) = raw;
    let state = u8::try_from(state)
        .ok()
        .and_then(LeaseState::from_code)
        .ok_or_else(|| corrupt("lease state"))?;
    Ok(LeaseRow {
        addr: addr_of(addr)?,
        client: key_of(client.0, client.1)?,
        state,
        e: BootMs::new(t[0]),
        p: BootMs::new(t[1]),
        mclt: t[2],
        lease: t[3],
        conflict: key_of(conflict.0, conflict.1)?,
        h: from_u32(g[0], "lease")?,
        stamp: Stamp {
            g: Gen {
                owner: from_u32(g[1], "lease")?,
                id: from_u32(g[2], "lease")?,
            },
            n: from_u64(g[3], "lease")?,
        },
        ord: WriteOrder {
            epoch: from_u64(o[0], "lease")?,
            owner: from_u32(o[1], "lease")?,
            seq: from_u32(o[2], "lease")?,
            n: from_u64(o[3], "lease")?,
        },
    })
}

impl DhcpStore {
    /// Opens (creating it, 0600, when there is none) the store at `path` for privacy level
    /// `level`. `Opened::Created` says the file did not exist or was empty: the rules decide from
    /// the first-start evidence whether that is a real first start or a lost store. An existing
    /// file that cannot be read is [`DhcpStoreError::Unreadable`].
    pub fn open(path: &Path, level: u8) -> Result<(Self, Opened)> {
        let existed = files::store_present(path);
        if let Err(e) = create_private(path) {
            return Err(if existed {
                DhcpStoreError::Unreadable(e.to_string())
            } else {
                DhcpStoreError::Io(e)
            });
        }
        let conn = Connection::open(path).map_err(classify)?;
        let mut store = DhcpStore {
            conn,
            path: path.to_owned(),
            level,
        };
        let created_schema = store.setup(existed)?;
        Ok((
            store,
            if existed && !created_schema {
                Opened::Existing
            } else {
                Opened::Created
            },
        ))
    }

    fn setup(&mut self, existed: bool) -> Result<bool> {
        let c = &self.conn;
        c.busy_timeout(std::time::Duration::from_secs(5))?;
        c.pragma_update(None, "journal_mode", "WAL")
            .map_err(classify)?;
        c.pragma_update(None, "synchronous", "FULL")?;
        // A freed or rewritten row leaves no copy in unused space (a host name at level 2).
        c.pragma_update(None, "secure_delete", "ON")?;
        if existed {
            let check: String = c
                .query_row("PRAGMA quick_check", [], |r| r.get(0))
                .map_err(classify)?;
            if check != "ok" {
                return Err(DhcpStoreError::Unreadable(format!("quick_check: {check}")));
            }
        }
        c.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
        )
        .map_err(classify)?;
        let schema: Option<String> = c
            .query_row("SELECT value FROM meta WHERE key = 'schema'", [], |r| {
                r.get(0)
            })
            .optional()
            .map_err(classify)?;
        let have = match schema {
            None => 0,
            Some(s) => s.parse::<u32>().map_err(|_| corrupt("schema"))?,
        };
        if have > SCHEMA {
            return Err(DhcpStoreError::TooNew(have));
        }
        if have < SCHEMA {
            let tx = self.tx()?;
            if have < 1 {
                tx.execute_batch(MIGRATION_1)?;
            }
            if have < 2 {
                tx.execute_batch(MIGRATION_2)?;
            }
            tx.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema', ?1)",
                [SCHEMA.to_string()],
            )?;
            tx.commit()?;
        }
        Ok(have == 0)
    }

    /// Every write goes through a transaction.
    fn tx(&mut self) -> Result<Transaction<'_>> {
        Ok(self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?)
    }

    /// The file's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The privacy level the store applies.
    pub fn level(&self) -> u8 {
        self.level
    }

    /// Sets the privacy level (a change takes effect on the next write and prune).
    pub fn set_level(&mut self, level: u8) {
        self.level = level;
    }

    /// `PRAGMA synchronous` of this connection (`2` is FULL).
    pub fn synchronous(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("PRAGMA synchronous", [], |r| r.get(0))?)
    }

    /// Reads everything the store holds.
    #[allow(clippy::too_many_lines)] // one flat read of seven tables
    pub fn load(&self) -> Result<Loaded> {
        let conn = &self.conn;
        let mut out = Loaded::default();
        let mut st = conn.prepare(
            "SELECT addr, client_kind, client, state, e, p, mclt, lease, conflict_kind, conflict,
                    h, g_owner, g_id, n, o_epoch, o_owner, o_seq, o_n FROM leases ORDER BY addr",
        )?;
        let raw = st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                (r.get::<_, Option<i64>>(1)?, r.get::<_, Option<Vec<u8>>>(2)?),
                r.get::<_, i64>(3)?,
                [r.get::<_, i64>(4)?, r.get(5)?, r.get(6)?, r.get(7)?],
                (r.get::<_, Option<i64>>(8)?, r.get::<_, Option<Vec<u8>>>(9)?),
                [r.get::<_, i64>(10)?, r.get(11)?, r.get(12)?, r.get(13)?],
                [r.get::<_, i64>(14)?, r.get(15)?, r.get(16)?, r.get(17)?],
            ))
        })?;
        for row in raw {
            out.rows.push(lease_of(row?)?);
        }
        drop(st);
        let mut st = conn.prepare("SELECT addr, name FROM hostnames")?;
        for r in st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))? {
            let (addr, name) = r?;
            out.names.insert(addr_of(addr)?, name);
        }
        drop(st);
        let mut st = conn.prepare("SELECT addr, kind, client, freed_at FROM last_clients")?;
        for r in st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })? {
            let (addr, kind, bytes, freed) = r?;
            let key = key_of(Some(kind), Some(bytes))?.ok_or_else(|| corrupt("previous client"))?;
            out.last_clients
                .insert(addr_of(addr)?, (key, BootMs::new(freed)));
        }
        drop(st);
        let mut st = conn.prepare("SELECT addr, until FROM reuse")?;
        for r in st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))? {
            let (addr, until) = r?;
            out.reuse.insert(addr_of(addr)?, BootMs::new(until));
        }
        drop(st);
        let mut st = conn.prepare("SELECT tag, a, b, until FROM waits ORDER BY tag, a, b")?;
        for r in st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })? {
            let (tag, a1, a2, until) = r?;
            out.waits.push(Wait {
                cause: cause_of(&tag, a1, a2)?,
                until: BootMs::new(until),
                watch: None,
            });
        }
        drop(st);
        let mut st = conn
            .prepare("SELECT owner, id, end_n, superseded, placeholder FROM chain ORDER BY seq")?;
        for r in st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })? {
            let (owner, id, end_n, superseded, placeholder) = r?;
            out.chain.push(ChainEntry {
                g: Gen {
                    owner: from_u32(owner, "chain entry")?,
                    id: from_u32(id, "chain entry")?,
                },
                end_n: from_u64(end_n, "chain entry")?,
                superseded: superseded != 0,
                placeholder: placeholder != 0,
            });
        }
        drop(st);
        let mut st = conn.prepare("SELECT at, kind, detail FROM observations ORDER BY id")?;
        for r in st.query_map([], |r| {
            Ok(Observation {
                at: BootMs::new(r.get::<_, i64>(0)?),
                kind: r.get(1)?,
                detail: r.get(2)?,
            })
        })? {
            out.observations.push(r?);
        }
        drop(st);
        out.mark = self.read_mark()?;
        let mut st = conn.prepare("SELECT owner, id, held_n FROM held_heads")?;
        for r in st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })? {
            let (owner, id, held_n) = r?;
            out.held_heads.insert(
                Gen {
                    owner: from_u32(owner, "held_head")?,
                    id: from_u32(id, "held_head")?,
                },
                from_u64(held_n, "held_head")?,
            );
        }
        drop(st);
        Ok(out)
    }

    fn read_mark(&self) -> Result<Option<BootMs>> {
        let v: Option<String> = self
            .conn
            .query_row("SELECT value FROM meta WHERE key = 'mark'", [], |r| {
                r.get(0)
            })
            .optional()?;
        match v {
            None => Ok(None),
            Some(s) => s
                .parse::<i64>()
                .map(|m| Some(BootMs::new(m)))
                .map_err(|_| corrupt("mark")),
        }
    }

    /// The boot-clock mark of the last write.
    pub fn mark(&self) -> Result<Option<BootMs>> {
        self.read_mark()
    }

    /// Commits a batch of rule effects in one transaction, then (when given) writes the record
    /// with the heads the batch reached. It returns only after both are durable; the caller
    /// answers the client after that. The store commit comes first: the record never runs ahead
    /// of a store that is not older. If the record write fails the error is returned and the
    /// caller must not answer.
    pub fn commit(&mut self, batch: &Batch, record: Option<RecordWrite<'_>>) -> Result<()> {
        let level = self.level;
        let mark = record.map(|r| r.now);
        let tx = self.tx()?;
        apply(&tx, batch, level)?;
        if let Some(m) = mark {
            put_mark(&tx, m)?;
        }
        tx.commit()?;
        if let Some(r) = record {
            r.file.write(r.record, r.now)?;
        }
        Ok(())
    }

    /// The mark of the boot clock, written at least every 60 s (rule 7): in the store and, when
    /// given, in the record and settle files.
    pub fn write_mark(
        &mut self,
        now: BootMs,
        record: Option<&RecordFile>,
        settle: Option<&SettleFile>,
    ) -> Result<()> {
        let tx = self.tx()?;
        put_mark(&tx, now)?;
        tx.commit()?;
        if let Some(f) = record {
            f.set_mark(now)?;
        }
        if let Some(f) = settle {
            f.set_mark(now)?;
        }
        Ok(())
    }

    /// The start-up rewrite (rule 7): every stored boot-clock time moves to `now + (time - mark)`.
    /// Each file (record, settle, store) carries its own boot-clock mark and rewrites atomically
    /// from that mark to `now`, so a crash at any point between them never double-shifts or
    /// shortens a deadline (even when `now < mark` after a reboot). The store is rewritten in one
    /// transaction. Returns the store's offset (or the side file's when the store had no mark;
    /// zero when nothing had a mark).
    pub fn rewrite_boot_clock(
        &mut self,
        now: BootMs,
        record: Option<&RecordFile>,
        settle: Option<&SettleFile>,
    ) -> Result<DurMs> {
        let rec_off = match record {
            Some(f) => f.rewrite_to(now)?,
            None => None,
        };
        let settle_off = match settle {
            Some(f) => f.rewrite_to(now)?,
            None => None,
        };
        let Some(store_mark) = self.read_mark()? else {
            return Ok(rec_off.or(settle_off).unwrap_or(0));
        };
        let off = now.since(store_mark);
        let tx = self.tx()?;
        for sql in [
            "UPDATE leases SET e = e + ?1, p = p + ?1",
            "UPDATE reuse SET until = until + ?1",
            "UPDATE waits SET until = until + ?1",
            "UPDATE last_clients SET freed_at = freed_at + ?1",
            "UPDATE observations SET at = at + ?1",
        ] {
            tx.execute(sql, [off])?;
        }
        put_mark(&tx, now)?;
        tx.commit()?;
        Ok(off)
    }

    /// Prunes by privacy level and age: no host name and no previous client at level 2 and above;
    /// a previous client older than 30 days; an observation older than 7 days. The generation
    /// chain is never pruned. An ABANDONED row keeps no client at any level.
    pub fn prune(&mut self, now: BootMs) -> Result<Pruned> {
        let level = self.level;
        let tx = self.tx()?;
        let mut out = Pruned::default();
        if level >= 2 {
            out.names = tx.execute("DELETE FROM hostnames", [])?;
            out.last_clients = tx.execute("DELETE FROM last_clients", [])?;
        } else {
            out.last_clients = tx.execute(
                "DELETE FROM last_clients WHERE freed_at <= ?1",
                [now.plus(-LAST_CLIENT_KEEP_MS).get()],
            )?;
        }
        out.observations = tx.execute(
            "DELETE FROM observations WHERE at <= ?1",
            [now.plus(-OBSERVATION_KEEP_MS).get()],
        )?;
        tx.execute(
            "UPDATE leases SET client_kind = NULL, client = NULL WHERE state = 5",
            [],
        )?;
        tx.execute(
            "DELETE FROM last_clients WHERE addr IN (SELECT addr FROM leases WHERE state = 5)",
            [],
        )?;
        tx.commit()?;
        Ok(out)
    }
}

fn put_mark(tx: &Transaction<'_>, now: BootMs) -> Result<()> {
    tx.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('mark', ?1)",
        [now.get().to_string()],
    )?;
    Ok(())
}

fn apply_rows(tx: &Transaction<'_>, b: &Batch) -> Result<()> {
    for r in &b.rows {
        let Some(code) = r.state.code() else {
            return Err(DhcpStoreError::BadRow(format!(
                "{} is memory only",
                r.state.name()
            )));
        };
        // ABANDONED keeps no client (rule 4); the conflict client is kept as the row says.
        let client = if r.state == LeaseState::Abandoned {
            None
        } else {
            r.client.as_ref()
        };
        let (ck, cb) = key_cols(client);
        let (xk, xb) = key_cols(r.conflict.as_ref());
        tx.execute(
            "INSERT OR REPLACE INTO leases (addr, client_kind, client, state, e, p, mclt, lease,
                conflict_kind, conflict, h, g_owner, g_id, n, o_epoch, o_owner, o_seq, o_n)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            params![
                addr_i(r.addr),
                ck,
                cb,
                code,
                r.e.get(),
                r.p.get(),
                r.mclt,
                r.lease,
                xk,
                xb,
                i64::from(r.h),
                i64::from(r.stamp.g.owner),
                i64::from(r.stamp.g.id),
                to_i64(r.stamp.n),
                to_i64(r.ord.epoch),
                i64::from(r.ord.owner),
                i64::from(r.ord.seq),
                to_i64(r.ord.n),
            ],
        )?;
        if r.state == LeaseState::Abandoned {
            tx.execute("DELETE FROM last_clients WHERE addr = ?1", [addr_i(r.addr)])?;
        }
    }
    Ok(())
}

fn apply_identity(tx: &Transaction<'_>, b: &Batch) -> Result<()> {
    for (a, n) in &b.names {
        match n {
            Some(n) => tx.execute(
                "INSERT OR REPLACE INTO hostnames (addr, name) VALUES (?1, ?2)",
                params![addr_i(*a), n],
            )?,
            None => tx.execute("DELETE FROM hostnames WHERE addr = ?1", [addr_i(*a)])?,
        };
    }
    for (a, c) in &b.last_clients {
        match c {
            Some((k, t)) => {
                let abandoned = b
                    .rows
                    .iter()
                    .any(|r| r.addr == *a && r.state == LeaseState::Abandoned);
                if !abandoned {
                    tx.execute(
                        "INSERT OR REPLACE INTO last_clients (addr, kind, client, freed_at)
                         VALUES (?1, ?2, ?3, ?4)",
                        params![addr_i(*a), i64::from(k.kind()), k.bytes(), t.get()],
                    )?;
                }
            }
            None => {
                tx.execute("DELETE FROM last_clients WHERE addr = ?1", [addr_i(*a)])?;
            }
        }
    }
    Ok(())
}

fn apply(tx: &Transaction<'_>, b: &Batch, level: u8) -> Result<()> {
    apply_rows(tx, b)?;
    if level < 2 {
        apply_identity(tx, b)?;
    }
    for (a, t) in &b.reuse {
        match t {
            Some(t) => tx.execute(
                "INSERT OR REPLACE INTO reuse (addr, until) VALUES (?1, ?2)",
                params![addr_i(*a), t.get()],
            )?,
            None => tx.execute("DELETE FROM reuse WHERE addr = ?1", [addr_i(*a)])?,
        };
    }
    for w in &b.waits {
        let (tag, a, bb) = cause_cols(&w.cause);
        tx.execute(
            "INSERT OR REPLACE INTO waits (tag, a, b, until) VALUES (?1, ?2, ?3, ?4)",
            params![tag, a, bb, w.until.get()],
        )?;
    }
    for c in &b.waits_ended {
        let (tag, a, bb) = cause_cols(c);
        tx.execute(
            "DELETE FROM waits WHERE tag = ?1 AND a = ?2 AND b = ?3",
            params![tag, a, bb],
        )?;
    }
    for c in &b.chain {
        tx.execute(
            "INSERT INTO chain (owner, id, end_n, superseded, placeholder)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (owner, id) DO UPDATE SET end_n = excluded.end_n,
                superseded = excluded.superseded, placeholder = excluded.placeholder",
            params![
                i64::from(c.g.owner),
                i64::from(c.g.id),
                to_i64(c.end_n),
                i64::from(c.superseded),
                i64::from(c.placeholder),
            ],
        )?;
    }
    for o in &b.observations {
        let detail = if level >= 2 { "" } else { o.detail.as_str() };
        tx.execute(
            "INSERT INTO observations (at, kind, detail) VALUES (?1, ?2, ?3)",
            params![o.at.get(), o.kind, detail],
        )?;
    }
    for (g, held_n) in &b.held_heads {
        tx.execute(
            "INSERT INTO held_heads (owner, id, held_n) VALUES (?1, ?2, ?3)
             ON CONFLICT (owner, id) DO UPDATE SET held_n = MAX(held_heads.held_n, excluded.held_n)",
            params![i64::from(g.owner), i64::from(g.id), to_i64(*held_n)],
        )?;
    }
    Ok(())
}
