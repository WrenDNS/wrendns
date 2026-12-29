// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-920, DSC-918 (T31.11b, T31.11 criterion (3); ADR-1118 point 10; design
//! `docs/design/cmdb-companion.md` section 2.4) - the import of a node's CMDB through
//! `GET /api/v1/cmdb/export`.
//!
//! The export is JSON lines, paged, in the format `wrendns.cmdb-export/1` (written down in the
//! design's section 2.4, ADR-1118 note (aa)): each page starts with a `header` line naming the
//! format and ends with an `end` line holding the next page's token. What becomes of each line:
//!
//! - `ci`: the node's CI id becomes the uid verbatim (both are `ci_<32 hex>`), its type the
//!   category, its kind the class;
//! - `key`: the CI's identity values (MAC, serial, device key) go into `ci_ident`;
//! - `record`: a present derived record becomes a crosswalk row with the method `migrated`;
//! - `pin`: a decision (`link` for a record pinned to a CI, `unlink` for a record that must never
//!   be that CI, `pin` for any other kind, kept for T31.12's matching);
//! - `alias`: a **permanent** alias (the node's 90-day limit is dropped, design section 4.1);
//! - `port_alias`: a decision, kept for T31.12.
//!
//! The whole export is read and checked before anything is written, then applied in one
//! transaction; every row is written once, so running the import again changes nothing. A header
//! with another format is refused before a row is read. A crosswalk row the companion already
//! holds for another uid is left alone and counted as a conflict (a person's decision, T31.12).

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::identity::{decide, is_uid, resolve};
use crate::store::{Db, Result as StoreResult, Tx};

/// The format this build reads.
pub const SCHEMA: &str = "wrendns.cmdb-export/1";
/// The node route.
pub const ROUTE: &str = "/api/v1/cmdb/export";
/// The most data lines one import takes (a 2,000-device site has about 20,000).
pub const MAX_LINES: usize = 500_000;
/// The most pages one import follows.
pub const MAX_PAGES: usize = 10_000;
/// The most bytes one line holds.
pub const MAX_LINE: usize = 64 * 1024;
/// The most bytes a text field holds.
const MAX_TEXT: usize = 512;
/// The longest page token (ASCII): a keyset token holds the hex of a row's key (design section 2.4).
const MAX_TOKEN: usize = 2048;
/// A `rec_never` pin's `b` for a record that is never to join any device.
const WILDCARD: &str = "*";
/// The decision log's `by` for everything the import writes.
pub const BY: &str = "migrated";

/// Why an export was refused. Nothing is written when one is.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImportError {
    #[error(
        "the node's export is `{0}`, and this companion reads only `{SCHEMA}`: upgrade the companion (or the node) so both speak the same format; nothing was imported"
    )]
    Schema(String),
    #[error("the export is not usable: {0}; nothing was imported")]
    Bad(String),
    #[error("the node: {0}; nothing was imported")]
    Node(String),
    /// The node answered 404: it has no CMDB to export (or no export route).
    #[error("the node has no CMDB to export (it answered 404); nothing was imported")]
    NoCmdb,
    /// The node answered 401 or 403: it refuses the companion's credential for the export. Trying
    /// again does not help until someone changes the token (or skips the import).
    #[error(
        "the node refused the export ({status}, {code}): the companion's credential needs the scope `ops:cmdb_export` (a paired companion's own token has it from the cmdb preset; an unpaired companion's token file needs it), or run `wrendns-cmdb skip-node-import` to start pulling without the import); nothing was imported"
    )]
    Refused { status: u16, code: String },
    #[error("the store: {0}")]
    Store(String),
}

impl From<crate::store::Error> for ImportError {
    fn from(e: crate::store::Error) -> Self {
        Self::Store(e.to_string())
    }
}

/// What an import did. A second run of the same export gives all zeros but `conflicts`,
/// `skipped` and `unchanged`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Imported {
    pub pages: u64,
    pub lines: u64,
    pub cis: u64,
    pub idents: u64,
    pub crosswalk_rows: u64,
    pub decisions: u64,
    pub aliases: u64,
    /// Rows already present, as this import would write them.
    pub unchanged: u64,
    /// Records the companion already links to another uid: left alone.
    pub conflicts: u64,
    /// Lines that name a CI the export does not carry (an alias: nor the store), or an alias
    /// onto itself: left out.
    pub skipped: u64,
}

/// A record's place in the companion's crosswalk.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RecordRef {
    pub source_system: String,
    pub source_instance: String,
    pub source_record_id: String,
}

#[derive(Debug, Clone, Deserialize)]
struct Header {
    schema: String,
    #[serde(default)]
    node: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct CiLine {
    id: String,
    ty: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    first_seen: i64,
}

#[derive(Debug, Clone, Deserialize)]
struct KeyLine {
    ci: String,
    kind: String,
    value: String,
}

#[derive(Debug, Clone, Deserialize)]
struct RecordLine {
    ci: String,
    #[serde(flatten)]
    record: RecordRef,
    #[serde(default)]
    first_seen: i64,
    #[serde(default)]
    last_seen: i64,
}

#[derive(Debug, Clone, Deserialize)]
struct PinLine {
    kind: String,
    a: String,
    b: String,
    #[serde(default)]
    at: i64,
    #[serde(default)]
    by: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    record: Option<RecordRef>,
}

#[derive(Debug, Clone, Deserialize)]
struct AliasLine {
    old: String,
    new: String,
    #[serde(default)]
    until: i64,
}

#[derive(Debug, Clone, Deserialize)]
struct PortAliasLine {
    device: String,
    source: String,
    raw: String,
    port: String,
    #[serde(default)]
    learned: bool,
}

/// One export, read and checked, ready to apply.
#[derive(Debug, Default)]
pub struct Export {
    node: String,
    cis: Vec<CiLine>,
    keys: Vec<KeyLine>,
    records: Vec<RecordLine>,
    pins: Vec<PinLine>,
    aliases: Vec<AliasLine>,
    port_aliases: Vec<PortAliasLine>,
    pages: u64,
    lines: u64,
}

fn de<T: serde::de::DeserializeOwned>(v: Value, n: usize) -> Result<T, ImportError> {
    serde_json::from_value(v).map_err(|e| ImportError::Bad(format!("line {}: {e}", n + 1)))
}

fn text_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_TEXT && !s.chars().any(char::is_control)
}

fn token_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

impl RecordRef {
    fn check(&self) -> Result<(), String> {
        wrendns_observation::SourceSystem::new(&self.source_system)
            .map_err(|e| format!("a record's source system: {e}"))?;
        if !text_ok(&self.source_instance) || !text_ok(&self.source_record_id) {
            return Err(
                "a record's instance or id is empty, too long or holds a control character".into(),
            );
        }
        Ok(())
    }
}

impl Export {
    /// Reads one page of the export (its JSON lines) into `self`; the next page's token, or
    /// `None` at the last page.
    #[allow(clippy::too_many_lines)]
    pub fn add_page(&mut self, text: &str) -> Result<Option<String>, ImportError> {
        let bad = |n: usize, m: &str| ImportError::Bad(format!("line {}: {m}", n + 1));
        let mut lines = text
            .lines()
            .enumerate()
            .filter(|(_, l)| !l.trim().is_empty());
        let Some((n, first)) = lines.next() else {
            return Err(ImportError::Bad("an empty page".into()));
        };
        let head: Value = serde_json::from_str(first).map_err(|e| bad(n, &e.to_string()))?;
        if head.get("type").and_then(Value::as_str) != Some("header") {
            return Err(bad(n, "a page starts with its `header` line"));
        }
        let h: Header = serde_json::from_value(head).map_err(|e| bad(n, &e.to_string()))?;
        if h.schema != SCHEMA {
            // The schema is checked before any other line is read.
            let shown: String = h.schema.chars().take(64).collect();
            return Err(ImportError::Schema(shown));
        }
        if let Some(node) = h.node.filter(|s| text_ok(s)) {
            if !self.node.is_empty() && self.node != node {
                return Err(bad(n, "the pages name two different nodes"));
            }
            self.node = node;
        }
        self.pages += 1;
        let mut next: Option<Option<String>> = None;
        for (n, line) in lines {
            if next.is_some() {
                return Err(bad(n, "a line after the `end` line"));
            }
            if line.len() > MAX_LINE {
                return Err(bad(n, "the line is longer than 64 KiB"));
            }
            let v: Value = serde_json::from_str(line).map_err(|e| bad(n, &e.to_string()))?;
            let ty = v
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            match ty.as_str() {
                "end" => {
                    let t = v
                        .get("next")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    if let Some(t) = &t
                        && (t.len() > MAX_TOKEN || !t.is_ascii())
                    {
                        return Err(bad(n, "the next page's token is not short ASCII"));
                    }
                    next = Some(t);
                    continue;
                }
                "ci" => {
                    let c: CiLine = de(v, n)?;
                    if !is_uid(&c.id) || !token_ok(&c.ty) {
                        return Err(bad(
                            n,
                            "a CI's id is not `ci_` and 32 hex digits, or its type is not a short token",
                        ));
                    }
                    if c.kind.as_deref().is_some_and(|k| !token_ok(k))
                        || c.name.as_deref().is_some_and(|k| !text_ok(k))
                    {
                        return Err(bad(n, "a CI's kind or name is not usable"));
                    }
                    self.cis.push(c);
                }
                "key" => {
                    let k: KeyLine = de(v, n)?;
                    if !is_uid(&k.ci) || !token_ok(&k.kind) || !text_ok(&k.value) {
                        return Err(bad(n, "a key line is not usable"));
                    }
                    self.keys.push(k);
                }
                "record" => {
                    let r: RecordLine = de(v, n)?;
                    if !is_uid(&r.ci) {
                        return Err(bad(n, "a record names a CI that is not a uid"));
                    }
                    r.record.check().map_err(|e: String| bad(n, &e))?;
                    self.records.push(r);
                }
                "pin" => {
                    let p: PinLine = de(v, n)?;
                    if !token_ok(&p.kind)
                        || !text_ok(&p.a)
                        || !text_ok(&p.b)
                        || p.by.len() > MAX_TEXT
                        || p.reason.len() > MAX_TEXT
                    {
                        return Err(bad(n, "a pin line is not usable"));
                    }
                    if let Some(r) = &p.record {
                        r.check().map_err(|e: String| bad(n, &e))?;
                    }
                    // A `rec_never` pin may name no device (`*`): the record never joins any.
                    let wildcard = p.kind == "rec_never" && p.b == WILDCARD;
                    if matches!(p.kind.as_str(), "rec_device" | "rec_never")
                        && (p.record.is_none() || !(is_uid(&p.b) || wildcard))
                    {
                        return Err(bad(n, "a record pin carries its record and a uid (or `*`)"));
                    }
                    self.pins.push(p);
                }
                "alias" => {
                    let a: AliasLine = de(v, n)?;
                    if !is_uid(&a.old) || !is_uid(&a.new) {
                        return Err(bad(n, "an alias names something that is not a uid"));
                    }
                    self.aliases.push(a);
                }
                "port_alias" => {
                    let p: PortAliasLine = de(v, n)?;
                    if !is_uid(&p.device)
                        || !text_ok(&p.source)
                        || !text_ok(&p.raw)
                        || !text_ok(&p.port)
                    {
                        return Err(bad(n, "a port alias line is not usable"));
                    }
                    self.port_aliases.push(p);
                }
                // Refused, not skipped: a line this build does not know would otherwise be lost
                // without a word (a newer node with a table this format does not carry).
                other => {
                    let shown: String = other.chars().take(32).collect();
                    return Err(bad(
                        n,
                        &format!("a line of type `{shown}`, which `{SCHEMA}` does not have"),
                    ));
                }
            }
            self.lines += 1;
            if usize::try_from(self.lines).unwrap_or(usize::MAX) > MAX_LINES {
                return Err(ImportError::Bad(format!("more than {MAX_LINES} lines")));
            }
        }
        next.ok_or_else(|| ImportError::Bad("a page has no `end` line".into()))
    }
}

/// A decision's detail, written with a fixed field order so the same line always writes the
/// same text (how a second run finds the row it wrote).
#[derive(Serialize)]
struct CiDetail<'a> {
    node: &'a str,
    category: &'a str,
    class: Option<&'a str>,
    name: Option<&'a str>,
    keys: Vec<(&'a str, &'a str)>,
}

#[derive(Serialize)]
struct RecDetail<'a> {
    node: &'a str,
    first_seen: i64,
    last_seen: i64,
    authoritative: bool,
}

#[derive(Serialize)]
struct PinDetail<'a> {
    node: &'a str,
    pin: &'a str,
    a: &'a str,
    b: &'a str,
    by: &'a str,
    reason: &'a str,
}

#[derive(Serialize)]
struct AliasDetail<'a> {
    node: &'a str,
    from: &'a str,
    until: i64,
}

#[derive(Serialize)]
struct PortDetail<'a> {
    node: &'a str,
    device: &'a str,
    source: &'a str,
    raw: &'a str,
    port: &'a str,
    learned: bool,
}

fn json<T: Serialize>(v: &T) -> String {
    serde_json::to_string(v).unwrap_or_default()
}

/// Writes a decision row unless the same one (kind, uid, record, method `migrated`, detail) is
/// already in the log. Whether it was written.
#[allow(clippy::too_many_arguments)]
fn decide_once(
    tx: &Tx<'_>,
    at_ms: i64,
    kind: &str,
    uid: Option<&str>,
    record: Option<&RecordRef>,
    detail: &str,
) -> StoreResult<(bool, i64)> {
    let (s, i, r) = record.map_or((None, None, None), |r| {
        (
            Some(r.source_system.as_str()),
            Some(r.source_instance.as_str()),
            Some(r.source_record_id.as_str()),
        )
    });
    let found: Option<i64> =
        tx.c.query_row(
            "SELECT id FROM decision WHERE kind = ?1 AND uid IS ?2 AND source_system IS ?3
               AND source_instance IS ?4 AND source_record_id IS ?5 AND method = 'migrated'
               AND detail IS ?6 LIMIT 1",
            params![kind, uid, s, i, r, detail],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(id) = found {
        return Ok((false, id));
    }
    let id = decide(
        tx,
        at_ms,
        kind,
        uid,
        record.map(|r| {
            (
                r.source_system.as_str(),
                r.source_instance.as_str(),
                r.source_record_id.as_str(),
            )
        }),
        Some("migrated"),
        BY,
        Some(detail),
    )?;
    Ok((true, id))
}

/// Whether the source is authoritative for identity by default, from its system alone (a
/// migrated row has no body to read a stable key from): the registry and a person's entries.
fn authoritative(system: &str) -> bool {
    matches!(system, "wrendns_registry" | "manual")
}

/// Applies a checked export in one transaction.
pub fn apply(db: &Db, ex: &Export, now_ms: i64) -> Result<Imported, ImportError> {
    let r = db.write(|tx| apply_in(tx, ex, now_ms))?;
    Ok(r)
}

#[allow(clippy::too_many_lines)]
fn apply_in(tx: &Tx<'_>, ex: &Export, now_ms: i64) -> StoreResult<Imported> {
    let node = ex.node.as_str();
    let mut out = Imported {
        pages: ex.pages,
        lines: ex.lines,
        ..Imported::default()
    };
    let known: BTreeSet<&str> = ex.cis.iter().map(|c| c.id.as_str()).collect();
    let mut keys: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    for k in &ex.keys {
        if known.contains(k.ci.as_str()) {
            keys.entry(k.ci.as_str())
                .or_default()
                .push((k.kind.as_str(), k.value.as_str()));
        } else {
            out.skipped += 1;
        }
    }
    for v in keys.values_mut() {
        v.sort_unstable();
        v.dedup();
    }
    // The CIs, with their identity values.
    for c in &ex.cis {
        let n = tx.c.execute(
            "INSERT OR IGNORE INTO ci (uid, category, class, name, state, created)
             VALUES (?1, ?2, ?3, ?4, 'active', ?5)",
            params![c.id, c.ty, c.kind, c.name, c.first_seen],
        )?;
        if n == 0 {
            // A CI the store already holds (an earlier import, or the old side of an alias that
            // moved its rows away): nothing is written for it, neither identity values nor a new
            // `migrate_ci` decision, so a second run changes nothing and a rebuild, which seeds
            // from those decisions, gives back exactly what is live (design section 2.4).
            out.unchanged += 1;
            continue;
        }
        out.cis += 1;
        let ks = keys.get(c.id.as_str()).cloned().unwrap_or_default();
        for (kind, value) in &ks {
            out.idents += u64::try_from(tx.c.execute(
                "INSERT OR IGNORE INTO ci_ident (uid, kind, value) VALUES (?1, ?2, ?3)",
                params![c.id, kind, value],
            )?)
            .unwrap_or(0);
        }
        let detail = json(&CiDetail {
            node,
            category: &c.ty,
            class: c.kind.as_deref(),
            name: c.name.as_deref(),
            keys: ks,
        });
        if decide_once(tx, now_ms, "migrate_ci", Some(&c.id), None, &detail)?.0 {
            out.decisions += 1;
        }
    }
    // The records, as crosswalk rows; a record pinned to a CI goes to that CI.
    let mut target: BTreeMap<&RecordRef, (&str, i64, i64)> = BTreeMap::new();
    for r in &ex.records {
        target.insert(&r.record, (r.ci.as_str(), r.first_seen, r.last_seen));
    }
    for p in ex.pins.iter().filter(|p| p.kind == "rec_device") {
        if let Some(rec) = &p.record {
            let e = target.entry(rec).or_insert((p.b.as_str(), p.at, p.at));
            e.0 = p.b.as_str();
        }
    }
    for (rec, (ci, first, last)) in &target {
        if !known.contains(ci) {
            out.skipped += 1;
            continue;
        }
        let have: Option<String> =
            tx.c.query_row(
                "SELECT uid FROM xwalk WHERE source_system = ?1 AND source_instance = ?2
                   AND source_record_id = ?3",
                params![rec.source_system, rec.source_instance, rec.source_record_id],
                |r| r.get(0),
            )
            .optional()?;
        match have {
            // The row may have moved with an alias of its CI (a second run).
            Some(u) if u == *ci || u == resolve(tx, ci)? => out.unchanged += 1,
            Some(_) => {
                out.conflicts += 1;
                continue;
            }
            None => {
                tx.c.execute(
                    "INSERT INTO xwalk (uid, source_system, source_instance, source_record_id,
                                        authoritative, method, first_seen, last_seen, state)
                     VALUES (?1, ?2, ?3, ?4, ?5, 'migrated', ?6, ?7, 'active')",
                    params![
                        ci,
                        rec.source_system,
                        rec.source_instance,
                        rec.source_record_id,
                        authoritative(&rec.source_system),
                        first,
                        last.max(first)
                    ],
                )?;
                out.crosswalk_rows += 1;
            }
        }
        let detail = json(&RecDetail {
            node,
            first_seen: *first,
            last_seen: (*last).max(*first),
            authoritative: authoritative(&rec.source_system),
        });
        if decide_once(tx, now_ms, "migrate", Some(ci), Some(rec), &detail)?.0 {
            out.decisions += 1;
        }
    }
    // The pins, as decisions.
    for p in &ex.pins {
        let kind = match p.kind.as_str() {
            "rec_device" => "link",
            "rec_never" => "unlink",
            _ => "pin",
        };
        let wildcard = p.kind == "rec_never" && p.b == WILDCARD;
        if kind != "pin" && !wildcard && !known.contains(p.b.as_str()) {
            out.skipped += 1;
            continue;
        }
        let uid = is_uid(&p.b).then_some(p.b.as_str());
        let detail = json(&PinDetail {
            node,
            pin: &p.kind,
            a: &p.a,
            b: &p.b,
            by: &p.by,
            reason: &p.reason,
        });
        let at = if p.at > 0 { p.at } else { now_ms };
        if decide_once(tx, at, kind, uid, p.record.as_ref(), &detail)?.0 {
            out.decisions += 1;
        }
    }
    // The aliases: permanent here.
    for a in &ex.aliases {
        if a.old == a.new {
            out.skipped += 1;
            continue;
        }
        // The CI the alias points at must be in the export or already in the store, like the
        // target of a key, a record or a pin; otherwise the alias is left out and counted.
        let target_known = known.contains(a.new.as_str())
            || tx
                .c
                .query_row("SELECT 1 FROM ci WHERE uid = ?1", [&a.new], |_| Ok(()))
                .optional()?
                .is_some();
        if !target_known {
            out.skipped += 1;
            continue;
        }
        let into = resolve(tx, &a.new)?;
        if into == a.old {
            // An alias that would close a loop.
            out.skipped += 1;
            continue;
        }
        let detail = json(&AliasDetail {
            node,
            from: &a.old,
            until: a.until,
        });
        let (wrote, id) = decide_once(tx, now_ms, "alias", Some(&a.new), None, &detail)?;
        if wrote {
            out.decisions += 1;
        }
        let n = tx.c.execute(
            "INSERT OR IGNORE INTO ci_alias (alias, uid, at_ms, by_who, decision)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![a.old, into, now_ms, BY, id],
        )?;
        if n > 0 {
            out.aliases += 1;
            // Chains are flattened: whatever pointed at the old uid points at what stands.
            tx.c.execute(
                "UPDATE ci_alias SET uid = ?1 WHERE uid = ?2 AND reverted = 0",
                params![into, a.old],
            )?;
            // A CI the export still carries under the old uid is retired into the one that stands.
            let present: bool =
                tx.c.query_row("SELECT 1 FROM ci WHERE uid = ?1", [&a.old], |_| Ok(true))
                    .optional()?
                    .unwrap_or(false);
            if present {
                crate::identity::move_rows(tx, &into, &a.old)?;
            }
        } else {
            out.unchanged += 1;
        }
    }
    for p in &ex.port_aliases {
        let detail = json(&PortDetail {
            node,
            device: &p.device,
            source: &p.source,
            raw: &p.raw,
            port: &p.port,
            learned: p.learned,
        });
        if decide_once(tx, now_ms, "port_alias", Some(&p.device), None, &detail)?.0 {
            out.decisions += 1;
        }
    }
    tx.set_meta(DONE_KEY, &now_ms.to_string())?;
    // A first start that waited on the import no longer waits (`import-node` may run beside it).
    tx.c.execute(
        "DELETE FROM meta WHERE key IN (?1, ?2)",
        [WAIT_STATE_KEY, WAIT_ERROR_KEY],
    )?;
    if !node.is_empty() {
        tx.set_meta("node_import.node", node)?;
    }
    Ok(out)
}

/// Puts back, on a rebuild, the CIs, identity values and crosswalk rows the import wrote (design
/// section 6.5: a rebuild never loses a uid the decision log holds). Called by
/// [`crate::rebuild`] after it emptied the derived tables.
pub(crate) fn seed(tx: &Tx<'_>) -> StoreResult<()> {
    #[derive(Deserialize)]
    struct Ci {
        #[serde(default)]
        category: Option<String>,
        #[serde(default)]
        class: Option<String>,
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        keys: Vec<(String, String)>,
    }
    #[derive(Deserialize)]
    struct Rec {
        first_seen: i64,
        last_seen: i64,
        #[serde(default)]
        authoritative: bool,
    }
    type Row = (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        i64,
    );
    let rows: Vec<Row> = {
        let mut st = tx.c.prepare(
            "SELECT kind, uid, source_system, source_instance, source_record_id, detail, at_ms
             FROM decision WHERE method = 'migrated' AND kind IN ('migrate_ci', 'migrate', 'link')
             ORDER BY id",
        )?;
        st.query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    for (kind, uid, s, i, r, detail, at) in rows {
        let Some(uid) = uid else { continue };
        let detail = detail.unwrap_or_default();
        match (kind.as_str(), s, i, r) {
            ("migrate_ci", ..) => {
                tx.c.execute(
                    "INSERT OR IGNORE INTO ci (uid, state, created) VALUES (?1, 'active', ?2)",
                    params![uid, at],
                )?;
                if let Ok(c) = serde_json::from_str::<Ci>(&detail) {
                    // The latest import's values stand (rows come in the order they were written).
                    tx.c.execute(
                        "UPDATE ci SET category = ?2, class = ?3, name = ?4 WHERE uid = ?1",
                        params![uid, c.category, c.class, c.name],
                    )?;
                    for (k, v) in c.keys {
                        tx.c.execute(
                            "INSERT OR IGNORE INTO ci_ident (uid, kind, value) VALUES (?1, ?2, ?3)",
                            params![uid, k, v],
                        )?;
                    }
                }
            }
            ("migrate", Some(s), Some(i), Some(r)) => {
                let Ok(d) = serde_json::from_str::<Rec>(&detail) else {
                    continue;
                };
                tx.c.execute(
                    "INSERT OR IGNORE INTO xwalk (uid, source_system, source_instance,
                        source_record_id, authoritative, method, first_seen, last_seen, state)
                     VALUES (?1, ?2, ?3, ?4, ?5, 'migrated', ?6, ?7, 'active')",
                    params![uid, s, i, r, d.authoritative, d.first_seen, d.last_seen],
                )?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// Retires again, on a rebuild, a CI the import found under a uid the node had aliased away.
pub(crate) fn replay_aliases(tx: &Tx<'_>) -> StoreResult<()> {
    #[derive(Deserialize)]
    struct A {
        from: String,
    }
    let rows: Vec<(String, String)> = {
        let mut st = tx.c.prepare(
            "SELECT uid, detail FROM decision WHERE kind = 'alias' AND method = 'migrated'
             ORDER BY id",
        )?;
        st.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        })?
        .filter_map(std::result::Result::ok)
        .filter_map(|(u, d)| Some((u, serde_json::from_str::<A>(&d?).ok()?.from)))
        .collect()
    };
    for (new, old) in rows {
        let into = resolve(tx, &new)?;
        let present: bool =
            tx.c.query_row("SELECT 1 FROM ci WHERE uid = ?1", [&old], |_| Ok(true))
                .optional()?
                .unwrap_or(false);
        if present && into != old {
            crate::identity::move_rows(tx, &into, &old)?;
        }
    }
    Ok(())
}

/// A source of export pages: the node over HTTP, or a saved file.
#[allow(async_fn_in_trait)]
pub trait Pages {
    /// The page after `after` (the first page with `None`), as its text.
    async fn page(&self, after: Option<&str>) -> Result<String, ImportError>;
}

/// Reads every page from `src` and checks it; nothing is written.
pub async fn fetch<P: Pages>(src: &P) -> Result<Export, ImportError> {
    let mut ex = Export::default();
    let mut after: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let text = src.page(after.as_deref()).await?;
        match ex.add_page(&text)? {
            Some(next) => {
                if after.as_deref() == Some(next.as_str()) {
                    return Err(ImportError::Bad(
                        "the node gave the same page token twice".into(),
                    ));
                }
                after = Some(next);
            }
            None => return Ok(ex),
        }
    }
    Err(ImportError::Bad(format!("more than {MAX_PAGES} pages")))
}

/// Reads a saved export (the pages one after another, as `wrendns cmdb-export --file` writes
/// them): each `header` line starts a page.
pub fn from_text(text: &str) -> Result<Export, ImportError> {
    let mut ex = Export::default();
    let mut page = String::new();
    let mut last: Option<Option<String>> = None;
    let flush =
        |ex: &mut Export, page: &mut String| -> Result<Option<Option<String>>, ImportError> {
            if page.trim().is_empty() {
                return Ok(None);
            }
            let r = ex.add_page(page)?;
            page.clear();
            Ok(Some(r))
        };
    for line in text.lines() {
        let is_header = serde_json::from_str::<Value>(line)
            .ok()
            .and_then(|v| v.get("type").and_then(Value::as_str).map(|t| t == "header"))
            .unwrap_or(false);
        if is_header && let Some(r) = flush(&mut ex, &mut page)? {
            last = Some(r);
        }
        page.push_str(line);
        page.push('\n');
    }
    if let Some(r) = flush(&mut ex, &mut page)? {
        last = Some(r);
    }
    match last {
        Some(None) => Ok(ex),
        Some(Some(_)) => Err(ImportError::Bad(
            "the file ends before the export's last page".into(),
        )),
        None => Err(ImportError::Bad("the file holds no export".into())),
    }
}

/// The import from the node: every page read and checked, then applied.
pub async fn import<P: Pages>(db: &Db, src: &P, now_ms: i64) -> Result<Imported, ImportError> {
    let ex = fetch(src).await?;
    apply(db, &ex, now_ms)
}

/// How the first start's import ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirstImport {
    /// Imported (an empty export imports nothing and counts here).
    Imported(Imported),
    /// The node has no CMDB (404): there is nothing to import.
    NoCmdb,
    /// An operator chose to start pulling without the import (`wrendns-cmdb skip-node-import`,
    /// or the setting `--skip-node-import`).
    Skipped,
}

/// The `meta` key that records that the import is done (the time, in ms).
pub const DONE_KEY: &str = "node_import.last_ms";
/// The `meta` key that records an operator's choice to pull without the import (the time, in ms).
/// It is in the backup, as [`DONE_KEY`] is: both say the import no longer holds the pull back.
pub const SKIPPED_KEY: &str = "node_import.skipped_ms";
/// The `meta` key of the first start's wait while the import fails: `refused` (the node answered
/// 401 or 403) or `failed` (anything else). Not in the backup (its prefix is not `node_import.`).
pub const WAIT_STATE_KEY: &str = "node_import_wait.state";
/// The `meta` key of the last failure's text while the import fails.
pub const WAIT_ERROR_KEY: &str = "node_import_wait.error";
/// How often a wait between tries looks for an operator's skip.
const SKIP_POLL: std::time::Duration = std::time::Duration::from_secs(5);

/// Whether the first start still has to import the node's CMDB before it pulls: neither done nor
/// skipped.
pub fn import_pending(db: &Db) -> StoreResult<bool> {
    db.read(|tx| Ok(tx.meta(DONE_KEY)?.is_none() && tx.meta(SKIPPED_KEY)?.is_none()))
}

/// REQ: DSC-920 (T31.11b review, item 1) - records an operator's choice to start pulling
/// without the import (`wrendns-cmdb skip-node-import`); a waiting first start sees it within
/// [`SKIP_POLL`]. `undo`: forget the choice (a later first start imports again).
pub fn skip(db: &Db, undo: bool, now_ms: i64) -> StoreResult<()> {
    db.write(|tx| {
        if undo {
            tx.c.execute("DELETE FROM meta WHERE key = ?1", [SKIPPED_KEY])?;
        } else {
            tx.set_meta(SKIPPED_KEY, &now_ms.to_string())?;
            tx.c.execute(
                "DELETE FROM meta WHERE key IN (?1, ?2)",
                [WAIT_STATE_KEY, WAIT_ERROR_KEY],
            )?;
        }
        Ok(())
    })
}

/// The first start's wait, as the status and health routes show it: `(state, error)`, with
/// `state` `refused` or `failed`; `None` when nothing waits.
pub fn wait_state(tx: &Tx<'_>) -> StoreResult<Option<(String, Option<String>)>> {
    let Some(state) = tx.meta(WAIT_STATE_KEY)?.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    Ok(Some((state, tx.meta(WAIT_ERROR_KEY)?)))
}

/// REQ: DSC-920 (#361) - drops a stored wait state from an earlier process when no first import
/// will run in this one (the node was imported, skipped, or has no pull to wait for).
pub fn clear_wait(db: &Db) {
    set_wait(db, None);
}

fn set_wait(db: &Db, state: Option<(&str, &str)>) {
    let r = db.write(|tx| {
        match state {
            Some((s, e)) => {
                tx.set_meta(WAIT_STATE_KEY, s)?;
                tx.set_meta(WAIT_ERROR_KEY, e)?;
            }
            None => {
                tx.c.execute(
                    "DELETE FROM meta WHERE key IN (?1, ?2)",
                    [WAIT_STATE_KEY, WAIT_ERROR_KEY],
                )?;
            }
        }
        Ok(())
    });
    if let Err(e) = r {
        tracing::warn!(error = %e, "the import's wait state could not be stored");
    }
}

fn skipped(db: &Db) -> bool {
    db.read(|tx| tx.meta(SKIPPED_KEY)).ok().flatten().is_some()
}

/// REQ: DSC-920 (design section 2.4; T31.11b review, item 1) - the first start's import, tried
/// until it succeeds, the node answers that it has no CMDB, or an operator skips it, waiting
/// `first_wait`, then twice as long each time, up to `max_wait`. The caller starts the pull loop
/// only after it returns: a pull that ran first would mint new uids for records the node's CMDB
/// already names, and the import could then only count them as conflicts.
///
/// A refusal (401 or 403: the token lacks `ops:cmdb_export`) is tried again too, since the token
/// can be changed on the node without a restart, but it is logged as a refusal at every try and
/// recorded as `refused`, so the status route and the health answer (reason
/// [`crate::api::REASON_IMPORT_REFUSED`]) say why the pull has not started. The way out without
/// a change on the node is `wrendns-cmdb skip-node-import` (or the setting), seen within 5 s.
pub async fn first_import<P: Pages>(
    db: &Db,
    src: &P,
    first_wait: std::time::Duration,
    max_wait: std::time::Duration,
) -> FirstImport {
    first_import_polling(db, src, first_wait, max_wait, SKIP_POLL).await
}

/// [`first_import`], looking for an operator's skip every `poll` while it waits (tests use a
/// short one).
pub(crate) async fn first_import_polling<P: Pages>(
    db: &Db,
    src: &P,
    first_wait: std::time::Duration,
    max_wait: std::time::Duration,
    poll: std::time::Duration,
) -> FirstImport {
    let mut wait = first_wait;
    let mut tries: u32 = 0;
    loop {
        if skipped(db) {
            set_wait(db, None);
            tracing::warn!(
                "the import of the node's CMDB was skipped by an operator; the pull of the node's records starts now (records the node's CMDB names may get new uids)"
            );
            return FirstImport::Skipped;
        }
        if tries > 0 && !import_pending(db).unwrap_or(true) {
            // `wrendns-cmdb import-node` imported it while this start waited. The wait state is
            // cleared here, not left to the import (REQ: DSC-920, #361): a state written after that
            // import must not outlive this start.
            set_wait(db, None);
            tracing::info!(
                "the node's CMDB was imported by `import-node`; the pull of the node's records starts now"
            );
            return FirstImport::Imported(Imported::default());
        }
        tries = tries.saturating_add(1);
        match import(db, src, crate::now_ms()).await {
            Ok(r) => {
                set_wait(db, None);
                tracing::info!(
                    cis = r.cis,
                    crosswalk_rows = r.crosswalk_rows,
                    decisions = r.decisions,
                    conflicts = r.conflicts,
                    skipped = r.skipped,
                    tries,
                    "imported the node's CMDB; the pull of the node's records starts now"
                );
                return FirstImport::Imported(r);
            }
            Err(ImportError::NoCmdb) => {
                set_wait(db, None);
                tracing::info!(
                    "the node has no CMDB to import (it answered 404); the pull of the node's records starts now"
                );
                return FirstImport::NoCmdb;
            }
            Err(e @ ImportError::Refused { .. }) => {
                set_wait(db, Some(("refused", &e.to_string())));
                tracing::warn!(
                    reason = %e,
                    tries,
                    retry_in_secs = wait.as_secs(),
                    "the node refused the import of its CMDB: the pull of the node's records waits; the companion's credential needs the scope `ops:cmdb_export` (re-pair the companion, or grant it to an unpaired companion's token), or run `wrendns-cmdb skip-node-import`; trying again"
                );
            }
            Err(e) => {
                set_wait(db, Some(("failed", &e.to_string())));
                tracing::warn!(
                    reason = %e,
                    tries,
                    retry_in_secs = wait.as_secs(),
                    "the node's CMDB could not be imported: the pull of the node's records waits until it is, so no new uid is made for a record the node's CMDB already names; trying again"
                );
            }
        }
        // The wait, in slices, so an operator's skip is seen within `poll`.
        let until = tokio::time::Instant::now() + wait;
        loop {
            let now = tokio::time::Instant::now();
            if now >= until || !import_pending(db).unwrap_or(true) {
                break;
            }
            tokio::time::sleep((until - now).min(poll)).await;
        }
        wait = wait.saturating_mul(2).min(max_wait);
    }
}

impl Pages for crate::client::HttpFeed {
    async fn page(&self, after: Option<&str>) -> Result<String, ImportError> {
        let q = after.map_or(String::new(), |a| {
            format!("?after={}", crate::client::enc(a))
        });
        let (status, body) = self
            .get_raw(&format!("{ROUTE}{q}"))
            .await
            .map_err(|e| ImportError::Node(e.to_string()))?;
        if status == http::StatusCode::NOT_FOUND {
            return Err(ImportError::NoCmdb);
        }
        if status != http::StatusCode::OK {
            let v: Value = serde_json::from_slice(&body).unwrap_or_default();
            // The node's code, shown in logs and the status: printable ASCII only.
            let code = v
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("no code")
                .chars()
                .filter(|c| c.is_ascii_graphic() || *c == ' ')
                .take(64)
                .collect::<String>();
            // REQ: DSC-920 (T31.11b review, item 1) - a refusal is told apart from a failure.
            if matches!(
                status,
                http::StatusCode::UNAUTHORIZED | http::StatusCode::FORBIDDEN
            ) {
                return Err(ImportError::Refused {
                    status: status.as_u16(),
                    code,
                });
            }
            return Err(ImportError::Node(format!(
                "{ROUTE} answered {} ({code})",
                status.as_u16()
            )));
        }
        String::from_utf8(body.to_vec()).map_err(|_| ImportError::Bad("a page is not UTF-8".into()))
    }
}
