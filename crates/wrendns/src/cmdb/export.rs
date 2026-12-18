// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.9c, ADR-1118 point 10; design `docs/design/cmdb-companion.md` section 2.4) -
//! the node's side of `wrendns.cmdb-export/1`, the CMDB export the companion imports through
//! `GET /api/v1/cmdb/export`: JSON lines, one page at a time. Each page is a `header` line (the
//! format, the `cmdb.db` schema count and the node), its data lines and an `end` line that names
//! the next page's token (`<section>[.<hex>...]`, keyset paging: the section and the hex of each part
//! of the last row's primary key) or `null` on the last page.
//!
//! Identities are the feed's, at the node's privacy level: a record's `source_instance` and
//! `source_record_id` are built the way the observation feed builds them, so the companion's
//! crosswalk matches what it pulls. Level 1 hashes what the feed hashes (names, the configured
//! source names, the record ids built from them); level 2 and above refuse (the API answers 422).
//! Times are Unix milliseconds: the store keeps seconds, so each is multiplied by 1000 here.

use std::fmt::Write as _;

use serde_json::{Value, json};
use wrendns_api::problem::{Code, Problem};
use wrendns_store::cmdb::{
    CmdbDb, EXPORT_KEY_PARTS, EXPORT_SECTIONS, EXPORT_TEXT_MAX, ExportCursor, ExportRow,
    schema_count,
};

use super::privacy::{Sources, instance_label, node_label, source_label};
use super::view::{shown, shown_key};

/// The format this build writes.
pub(crate) const SCHEMA: &str = "wrendns.cmdb-export/1";
/// The most data lines a page carries.
pub(crate) const MAX_LINES: usize = 5000;

/// What a page is written from: the node's identity prefix (the cluster ID, else the node's name),
/// whether that prefix is the node's name (hashed at level 1), the privacy level and the sources
/// the configuration names.
pub(crate) struct Ctx<'a> {
    pub(crate) prefix: &'a str,
    pub(crate) named_prefix: bool,
    pub(crate) level: u8,
    pub(crate) sources: &'a Sources,
}

/// The longest page token this build reads (the longest it writes is about 1,700 characters).
const MAX_TOKEN: usize = 2048;

/// A page token, `<section>` (the start of a section) or `<section>.<hex>[.<hex>...]` (after the
/// row whose primary key parts are those, hex of their UTF-8), or `None` when it is not one.
pub(crate) fn parse_token(s: &str) -> Option<ExportCursor> {
    if s.len() > MAX_TOKEN || !s.is_ascii() {
        return None;
    }
    let mut it = s.split('.');
    let section: usize = it.next()?.parse().ok()?;
    if section >= EXPORT_SECTIONS {
        return None;
    }
    let key: Vec<String> = it.map(unhex).collect::<Option<_>>()?;
    (key.is_empty() || key.len() == EXPORT_KEY_PARTS[section])
        .then_some(ExportCursor { section, key })
}

fn token(c: &ExportCursor) -> String {
    let mut t = c.section.to_string();
    for part in &c.key {
        t.push('.');
        for b in part.bytes() {
            let _ = write!(t, "{b:02x}");
        }
    }
    t
}

fn unhex(h: &str) -> Option<String> {
    if !h.len().is_multiple_of(2) {
        return None;
    }
    let bytes: Vec<u8> = (0..h.len() / 2)
        .map(|i| u8::from_str_radix(h.get(2 * i..2 * i + 2)?, 16).ok())
        .collect::<Option<_>>()?;
    String::from_utf8(bytes).ok()
}

/// Text as the reader takes it: a control character becomes U+FFFD and the text is cut at 512
/// bytes (on a character boundary). Names and notes are text; an identity is kept whole by the
/// store's own bound (a key of up to 255 bytes), so cutting here only touches a made-up one.
fn fit(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(EXPORT_TEXT_MAX));
    for c in s.chars() {
        let c = if c.is_control() { '\u{fffd}' } else { c };
        if out.len() + c.len_utf8() > EXPORT_TEXT_MAX {
            break;
        }
        out.push(c);
    }
    out
}

/// A short token (`[a-z0-9_-]`, at most `max` bytes) as the reader takes it: another character
/// becomes `_` (an upper case letter, lower case).
fn tok(s: &str, max: usize) -> String {
    // The reader refuses an empty token, so an empty or wholly dropped kind becomes `unknown`.
    if s.is_empty() {
        return "unknown".to_owned();
    }
    s.chars()
        .take(max)
        .map(|c| {
            let c = c.to_ascii_lowercase();
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// The separator of a record's identity in a key or a pin: U+241F, the printable symbol of the
/// unit separator, never a control character. A part holds `%` and U+241F as `%25` and `%E2%90%9F`.
const IDENT_SEP: char = '\u{241f}';

/// A record's identity as one text, the three fields of `record` joined by [`IDENT_SEP`].
fn joined_identity(system: &str, instance: &str, record: &str) -> String {
    let esc = |p: &str| p.replace('%', "%25").replace(IDENT_SEP, "%E2%90%9F");
    fit(&format!(
        "{}{IDENT_SEP}{}{IDENT_SEP}{}",
        esc(system),
        esc(instance),
        esc(record)
    ))
}

fn ms(seconds: i64) -> i64 {
    seconds.saturating_mul(1000)
}

fn line(v: &Value) -> String {
    let mut s = v.to_string();
    s.push('\n');
    s
}

/// A record's identity as the feed writes it: `(source_system, source_instance, source_record_id)`.
fn record_identity(ctx: &Ctx<'_>, source: &str, skey: &str) -> (String, String, String) {
    let s = ctx.sources.resolve(source);
    let prefix = if ctx.named_prefix {
        node_label(ctx.prefix, ctx.level)
    } else {
        ctx.prefix.to_owned()
    };
    // A system the format does not list (a kind this build does not know) is `external_<kind>`,
    // which the reader accepts, so one such record never fails the import.
    let mut system: String = tok(&s.kind, 32).replace('-', "_");
    if wrendns_observation::SourceSystem::new(&system).is_err() {
        system.truncate(24);
        system = format!(
            "external_{}",
            if system.is_empty() {
                "unknown"
            } else {
                &system
            }
        );
    }
    (
        system,
        fit(&format!("{prefix}/{}", instance_label(&s, ctx.level))),
        fit(&shown_key(&s, skey, ctx.level)),
    )
}

/// One page of the export, as the lines of the response body. A token that is not one of this
/// build's is a 400; a store that can't be read is a 500.
pub(crate) fn page(
    db: &CmdbDb,
    ctx: &Ctx<'_>,
    after: Option<&str>,
    limit: usize,
) -> Result<String, Problem> {
    let from = match after {
        None => ExportCursor::default(),
        Some(t) => parse_token(t).ok_or_else(|| {
            Problem::new(
                Code::InvalidParameter,
                "`after` is not an export page token",
            )
            .hint("Use the `next` of the previous page, or no `after` for the first page.")
        })?,
    };
    let limit = limit.clamp(1, MAX_LINES);
    let (rows, next) = db
        .read(|o| o.export_page(&from, limit))
        .map_err(|e| Problem::internal(format!("the CMDB export could not be read: {e}")))?;
    let mut out = String::new();
    out.push_str(&line(&json!({
        "type": "header",
        "schema": SCHEMA,
        "cmdb_schema": schema_count(),
        "node": node_label(ctx.prefix, ctx.level),
    })));
    let count = rows.len();
    for row in &rows {
        out.push_str(&line(&row_line(ctx, row)));
    }
    let mut end = json!({
        "type": "end",
        "next": next.as_ref().map(token),
        "lines": count,
    });
    // The last page says how many rows the export left out (a key text the reader would refuse).
    if next.is_none() {
        #[allow(clippy::redundant_closure_for_method_calls)]
        // a method path is not general enough here
        let omitted: i64 = db
            .read(|o| o.export_omitted())
            .map_err(|e| Problem::internal(format!("the CMDB export could not be read: {e}")))?
            .iter()
            .map(|(_, n)| n)
            .sum();
        if let Some(o) = end.as_object_mut() {
            o.insert("omitted".into(), json!(omitted));
        }
    }
    out.push_str(&line(&end));
    Ok(out)
}

/// One data line of the format (design section 2.4's table).
fn row_line(ctx: &Ctx<'_>, row: &ExportRow) -> Value {
    match row {
        ExportRow::Ci {
            id,
            ty,
            kind,
            name,
            parent,
            first_seen,
        } => json!({
            "type": "ci",
            "id": id,
            "ty": tok(ty, 64),
            "kind": kind.as_deref().map(|k| tok(k, 64)),
            // An empty name is absent, as the companion reads it (a name is text, never empty).
            "name": name
                .as_deref()
                .map(|n| fit(&shown(n, ctx.level)))
                .filter(|n| !n.is_empty()),
            "parent": parent,
            "first_seen": ms(*first_seen),
        }),
        // A MAC and a serial number are identities the companion matches on: as they are. Any
        // other key may name a source (a device key is `<source>|<id>`): hashed at level 1 unless
        // it names a configured source (the feed's rule for a device key).
        ExportRow::Key { ci, kind, value } => json!({
            "type": "key",
            "ci": ci,
            "kind": tok(kind, 64),
            "value": key_value(ctx, kind, value),
        }),
        ExportRow::Record {
            ci,
            source,
            skey,
            first_seen,
            last_seen,
        } => {
            let (system, instance, record) = record_identity(ctx, source, skey);
            json!({
                "type": "record",
                "ci": ci,
                "source_system": system,
                "source_instance": instance,
                "source_record_id": record,
                "first_seen": ms(*first_seen),
                "last_seen": ms(*last_seen),
            })
        }
        ExportRow::Pin {
            kind,
            a,
            b,
            at,
            by,
            reason,
        } => pin_line(ctx, kind, a, b, *at, by, reason),
        ExportRow::Alias { old, new, until } => json!({
            "type": "alias",
            "old": old,
            "new": new,
            "until": ms(*until),
        }),
        ExportRow::PortAlias {
            device,
            source,
            raw,
            port,
            learned,
        } => json!({
            "type": "port_alias",
            "device": device,
            "source": fit(&source_label(&ctx.sources.resolve(source), ctx.level)),
            "raw": fit(&shown(raw, ctx.level)),
            "port": fit(&shown(port, ctx.level)),
            "learned": learned,
        }),
    }
}

/// A key's value. A MAC and a serial number are identities the companion matches on: as they are.
/// A `recdev` key names a record, by its source and key (`source\x1fkey` in the store): it is
/// carried as the record's identity as the feed writes it, joined by U+241F (never the raw
/// control character, which the reader refuses). Any other key may name a source (a device key
/// is `<source>|<id>`): hashed at level 1 unless it names a configured source (the feed's rule
/// for a device key).
fn key_value(ctx: &Ctx<'_>, kind: &str, value: &str) -> String {
    match (kind, value.split_once('\x1f')) {
        ("mac" | "serial", _) => fit(value),
        ("recdev", Some((source, skey))) => {
            let (system, instance, rid) = record_identity(ctx, source, skey);
            joined_identity(&system, &instance, &rid)
        }
        _ => fit(&ctx.sources.scoped_by_any(value, ctx.level)),
    }
}

/// A pin line. A record's pin (`rec_device`, `rec_never`) names the record by its source and key
/// (`source\x1fkey`): its `a` is the record's identity as the feed writes it (joined by U+241F, as
/// a `recdev` key's value), never the configured name its source key holds, and the line carries
/// that identity as `record` too. A `rec_never` pin may carry `*` as `b`: the record never joins
/// any device (the unlink of a record that had none to leave); the reader takes it as an unlink
/// with no CI.
fn pin_line(ctx: &Ctx<'_>, kind: &str, a: &str, b: &str, at: i64, by: &str, reason: &str) -> Value {
    let record = match (kind, a.split_once('\x1f')) {
        ("rec_device" | "rec_never", Some((source, skey))) => {
            Some(record_identity(ctx, source, skey))
        }
        _ => None,
    };
    let a_out = match &record {
        Some((system, instance, rid)) => joined_identity(system, instance, rid),
        None => fit(a),
    };
    let mut v = json!({
        "type": "pin",
        "kind": tok(kind, 64),
        "a": a_out,
        "b": fit(b),
        "at": ms(at),
        "by": fit(&shown(by, ctx.level)),
        "reason": fit(&shown(reason, ctx.level)),
    });
    if let (Some((system, instance, rid)), Some(obj)) = (record, v.as_object_mut()) {
        obj.insert(
            "record".into(),
            // REQ: DSC-918 (#361) - each part is cut as the joined identity is, so the record
            // object reads back like the `a` it accompanies.
            json!({
                "source_system": fit(&system),
                "source_instance": fit(&instance),
                "source_record_id": fit(&rid),
            }),
        );
    }
    v
}

#[cfg(test)]
mod tests {
    #[test]
    fn dsc_918_an_empty_kind_becomes_a_token_the_reader_accepts() {
        assert_eq!(super::tok("", 64), "unknown");
        assert_eq!(super::tok("Wi Fi", 64), "wi_fi");
    }

    use super::*;
    use crate::cmdb::model::SourceId;
    use wrendns_store::cmdb::{CiRow, Pin, RecordWrite};

    fn db() -> (tempfile::TempDir, CmdbDb) {
        let d = tempfile::tempdir().expect("a temp dir");
        let db = CmdbDb::open(&d.path().join(wrendns_store::cmdb::FILE_NAME)).expect("opens");
        (d, db)
    }

    fn uid(n: u8) -> String {
        format!("ci_{n:032x}")
    }

    fn lines(s: &str) -> Vec<Value> {
        s.lines()
            .map(|l| serde_json::from_str(l).expect("a JSON line"))
            .collect()
    }

    /// A small CMDB: a device with a MAC and a record from a named router's device list, a
    /// port with a port alias, a pin, an alias.
    fn populate(db: &CmdbDb) {
        db.write(|o| {
            o.ci_put(&CiRow {
                id: uid(1),
                ty: "device".into(),
                kind: None,
                name: Some("kitchen-tablet".into()),
                parent: None,
                flags: 0,
                first_seen: 1_700_000_000,
            })?;
            o.ci_put(&CiRow {
                id: uid(2),
                ty: "interface".into(),
                kind: Some("port".into()),
                name: Some("Port 3".into()),
                parent: Some(uid(3)),
                flags: 0,
                first_seen: 1_700_000_100,
            })?;
            o.key_add("mac", "aa:bb:cc:dd:ee:01", &uid(1))?;
            o.pin_set(&Pin {
                kind: "nic_device".into(),
                a: "aa:bb:cc:dd:ee:01".into(),
                b: uid(1),
                at: 1_700_000_200,
                by: "admin".into(),
                reason: "moved".into(),
            })?;
            o.alias_set(&uid(9), &uid(1), 1_800_000_000)?;
            o.port_alias_set(&uid(3), "unifi:router", "Port 3", "3", true)?;
            let rec = o.record_upsert(&RecordWrite {
                source: "unifi:router#devices".into(),
                skey: "client:kitchen".into(),
                ty: "device".into(),
                attrs: "{}".into(),
                hash: 7,
                seen: 1_700_000_300,
                mac: Some("aa:bb:cc:dd:ee:01".into()),
                serial: None,
                devkey: None,
                host: None,
                net: None,
                owner: None,
                port: None,
                addrs: Vec::new(),
            })?;
            o.record_link(rec.0, None, Some(&uid(1)), "device")?;
            Ok(())
        })
        .expect("writes");
    }

    fn sources() -> Sources {
        Sources::new(vec![
            SourceId::named("unifi", "router").with_feed("devices"),
        ])
    }

    fn ctx(s: &Sources, level: u8) -> Ctx<'_> {
        Ctx {
            prefix: "cluster-a1",
            named_prefix: false,
            level,
            sources: s,
        }
    }

    /// REQ: DSC-918 (T31.9c AC 1) - an empty CMDB is a header and an end line, with no next page.
    #[test]
    fn dsc_918_an_empty_export_is_a_header_and_an_end_line() {
        let (_d, db) = db();
        let s = sources();
        let got = lines(&page(&db, &ctx(&s, 0), None, 100).unwrap());
        assert_eq!(got.len(), 2);
        assert_eq!(got[0]["type"], "header");
        assert_eq!(got[0]["schema"], SCHEMA);
        assert_eq!(got[0]["cmdb_schema"], schema_count());
        assert_eq!(got[0]["node"], "cluster-a1");
        assert_eq!(
            got[1],
            json!({"type": "end", "next": null, "lines": 0, "omitted": 0})
        );
    }

    /// REQ: DSC-918 (T31.9c AC 1) - the lines of a populated CMDB, at level 0, in the format's
    /// shapes; the record carries the feed's identity (`unifi`, `<cluster>/router#devices`).
    #[test]
    fn dsc_918_export_lines_match_the_format_at_level_0() {
        let (_d, db) = db();
        populate(&db);
        let s = sources();
        let got = lines(&page(&db, &ctx(&s, 0), None, 100).unwrap());
        let types: Vec<&str> = got.iter().map(|v| v["type"].as_str().unwrap()).collect();
        assert_eq!(
            types,
            [
                "header",
                "ci",
                "ci",
                "key",
                "record",
                "pin",
                "alias",
                "port_alias",
                "end"
            ]
        );
        assert_eq!(
            got[1],
            json!({"type": "ci", "id": uid(1), "ty": "device", "kind": null,
                   "name": "kitchen-tablet", "parent": null, "first_seen": 1_700_000_000_000_i64})
        );
        assert_eq!(
            got[4],
            json!({"type": "record", "ci": uid(1), "source_system": "unifi",
                   "source_instance": "cluster-a1/router#devices",
                   "source_record_id": "client:kitchen",
                   "first_seen": 1_700_000_300_000_i64, "last_seen": 1_700_000_300_000_i64})
        );
        assert_eq!(got[5]["a"], "aa:bb:cc:dd:ee:01");
        assert_eq!(got[5]["at"], 1_700_000_200_000_i64);
        assert_eq!(
            got[6],
            json!({"type": "alias", "old": uid(9), "new": uid(1), "until": 1_800_000_000_000_i64})
        );
        assert_eq!(
            got[7],
            json!({"type": "port_alias", "device": uid(3), "source": "unifi:router",
                   "raw": "Port 3", "port": "3", "learned": true})
        );
        assert_eq!(got[8]["lines"], 7);
        assert!(got[8]["next"].is_null());
    }

    /// REQ: DSC-918 (T31.9c AC 1) - paging: a page ends with a token that the next page takes up
    /// from, and the lines of all pages are the lines of one page with no limit.
    #[test]
    fn dsc_918_export_pages_join_into_the_whole_export() {
        let (_d, db) = db();
        populate(&db);
        let s = sources();
        let whole = lines(&page(&db, &ctx(&s, 0), None, 100).unwrap());
        let mut joined: Vec<Value> = Vec::new();
        let mut after: Option<String> = None;
        let mut pages = 0;
        loop {
            let body = page(&db, &ctx(&s, 0), after.as_deref(), 2).unwrap();
            let mut got = lines(&body);
            assert_eq!(got.first().unwrap()["type"], "header");
            let end = got.pop().unwrap();
            assert_eq!(end["type"], "end");
            joined.extend(got.into_iter().skip(1));
            pages += 1;
            match end["next"].as_str() {
                Some(t) => after = Some(t.to_owned()),
                None => break,
            }
        }
        assert!(pages > 1);
        assert_eq!(joined, whole[1..whole.len() - 1].to_vec());
    }

    /// REQ: DSC-918 (T31.9c AC 1) - a token that is not an export token is refused.
    #[test]
    fn dsc_918_export_refuses_a_bad_token() {
        let (_d, db) = db();
        let s = sources();
        assert!(page(&db, &ctx(&s, 0), Some("nope"), 10).is_err());
        assert!(page(&db, &ctx(&s, 0), Some("9"), 10).is_err());
        assert!(page(&db, &ctx(&s, 0), Some("1.zz"), 10).is_err());
        // The wrong number of key parts for the section (a `ci_key` key has three).
        assert!(page(&db, &ctx(&s, 0), Some("1.6162"), 10).is_err());
        assert!(page(&db, &ctx(&s, 0), Some("2"), 10).is_ok());
        assert!(page(&db, &ctx(&s, 0), Some("0.6162"), 10).is_ok());
    }

    /// REQ: DSC-918 (T31.9c, ADR-1118 note (m)) - at level 1 the names are hashed: the CI's name,
    /// the configured router's name in the record's identity, and the port alias's source.
    #[test]
    fn dsc_918_export_hashes_names_at_level_1() {
        let (_d, db) = db();
        populate(&db);
        let s = sources();
        let got = lines(&page(&db, &ctx(&s, 1), None, 100).unwrap());
        let text = got.iter().map(Value::to_string).collect::<String>();
        assert!(!text.contains("kitchen-tablet"), "a CI's name is hashed");
        assert!(
            !text.contains("router"),
            "a configured source's name is hashed"
        );
        let record = got.iter().find(|v| v["type"] == "record").unwrap();
        assert_ne!(record["source_instance"], "cluster-a1/router#devices");
    }

    fn record(db: &CmdbDb, source: &str, skey: &str, ci: &str, seen: i64) {
        db.write(|o| {
            let rec = o.record_upsert(&RecordWrite {
                source: source.into(),
                skey: skey.into(),
                ty: "device".into(),
                attrs: "{}".into(),
                hash: 7,
                seen,
                mac: None,
                serial: None,
                devkey: None,
                host: None,
                net: None,
                owner: None,
                port: None,
                addrs: Vec::new(),
            })?;
            o.record_link(rec.0, None, Some(ci), "device")?;
            Ok(())
        })
        .expect("writes");
    }

    fn ci(db: &CmdbDb, n: u8, name: Option<&str>, parent: Option<&str>, kind: Option<&str>) {
        db.write(|o| {
            o.ci_put(&CiRow {
                id: uid(n),
                ty: if parent.is_some() {
                    "interface"
                } else {
                    "device"
                }
                .into(),
                kind: kind.map(str::to_owned),
                name: name.map(str::to_owned),
                parent: parent.map(str::to_owned),
                flags: 0,
                first_seen: 1_700_000_000 + i64::from(n),
            })
        })
        .expect("writes");
    }

    /// The CMDB of the golden fixture: every line type, a `recdev` key, a wildcard pin, aliases,
    /// port aliases, a long name, a name with control characters, a nameless CI and a key that
    /// is left out. Everything in it is fixed (ids, times, order), so the export is the same text
    /// every run.
    fn golden(db: &CmdbDb) {
        ci(db, 1, Some("kitchen-tablet"), None, None);
        ci(db, 2, Some("Port 3"), Some(&uid(3)), Some("port"));
        ci(db, 3, Some("core-switch"), None, None);
        ci(db, 4, Some(&"long-name-".repeat(70)), None, None);
        ci(db, 5, Some("tab\there\nnewline\u{1f}unit"), None, None);
        ci(db, 6, None, None, None);
        ci(db, 7, Some("keyless-box"), None, None);
        ci(db, 8, Some("\u{e9}\u{4e2d}\u{1f600}"), None, None);
        db.write(|o| {
            o.key_add("mac", "aa:bb:cc:dd:ee:01", &uid(1))?;
            o.key_add("mac", "aa:bb:cc:dd:ee:03", &uid(3))?;
            o.key_add("serial", "FOC12345678", &uid(3))?;
            o.key_add("devkey", "unifi:router|abc123", &uid(1))?;
            o.key_add("recdev", "unifi:router#devices\x1fclient:keyless", &uid(7))?;
            o.key_add("serial", &"S".repeat(300), &uid(3))?;
            o.pin_set(&Pin {
                kind: "nic_device".into(),
                a: "aa:bb:cc:dd:ee:01".into(),
                b: uid(1),
                at: 1_700_000_200,
                by: "admin".into(),
                reason: "moved".into(),
            })?;
            o.pin_set(&Pin {
                kind: "rec_device".into(),
                a: "unifi:router#devices\x1fclient:kitchen".into(),
                b: uid(1),
                at: 1_700_000_210,
                by: "admin".into(),
                reason: "same box".into(),
            })?;
            o.pin_set(&Pin {
                kind: "rec_never".into(),
                a: "unifi:router#devices\x1fclient:other".into(),
                b: uid(3),
                at: 1_700_000_220,
                by: "alice\u{7}".into(),
                reason: "r".repeat(700),
            })?;
            o.pin_set(&Pin {
                kind: "rec_never".into(),
                a: "unifi:router#devices\x1fclient:never-anywhere".into(),
                b: "*".into(),
                at: 1_700_000_230,
                by: "admin".into(),
                reason: String::new(),
            })?;
            o.alias_set(&uid(9), &uid(1), 1_800_000_000)?;
            o.alias_set(&uid(10), &uid(3), 1_800_000_100)?;
            o.port_alias_set(&uid(3), "unifi:router", "Port 3", "3", true)?;
            o.port_alias_set(&uid(3), "snmp", "Gi0/1\u{0}x", "if1", false)?;
            Ok(())
        })
        .expect("writes");
        record(
            db,
            "unifi:router#devices",
            "client:kitchen",
            &uid(1),
            1_700_000_300,
        );
        record(
            db,
            "unifi:router#devices",
            "client:keyless",
            &uid(7),
            1_700_000_310,
        );
        record(db, "ha:unconfigured", "dev|1", &uid(3), 1_700_000_320);
    }

    fn all_pages(db: &CmdbDb, ctx: &Ctx<'_>, limit: usize) -> Vec<String> {
        let mut pages = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let body = page(db, ctx, after.as_deref(), limit).unwrap();
            let end: Value = serde_json::from_str(body.lines().last().unwrap()).unwrap();
            pages.push(body);
            match end["next"].as_str() {
                Some(t) => after = Some(t.to_owned()),
                None => return pages,
            }
        }
    }

    /// REQ: DSC-918 (T31.9c, design section 2.4) - a `recdev` key is carried as the record's
    /// identity joined by U+241F, never the raw control character; a wildcard `rec_never` keeps
    /// `*` as its `b`; the pin of a record carries the same text as `a`.
    #[test]
    fn dsc_918_a_record_key_and_a_wildcard_pin_use_no_control_character() {
        let (_d, db) = db();
        golden(&db);
        let s = sources();
        let got = lines(&page(&db, &ctx(&s, 0), None, 1000).unwrap());
        let text: String = got.iter().map(Value::to_string).collect();
        assert!(
            !text.contains("\\u001f") && !text.contains("\\u0000"),
            "{text}"
        );
        let key = got
            .iter()
            .find(|v| v["type"] == "key" && v["kind"] == "recdev")
            .unwrap();
        assert_eq!(
            key["value"],
            "unifi\u{241f}cluster-a1/router#devices\u{241f}client:keyless"
        );
        let wild = got
            .iter()
            .find(|v| v["type"] == "pin" && v["b"] == "*")
            .unwrap();
        assert_eq!(wild["kind"], "rec_never");
        assert_eq!(
            wild["a"],
            "unifi\u{241f}cluster-a1/router#devices\u{241f}client:never-anywhere"
        );
        assert_eq!(wild["record"]["source_record_id"], "client:never-anywhere");
    }

    /// REQ: DSC-918 (T31.9c, design section 2.4) - one odd text never fails the export: control
    /// characters become U+FFFD, a text over 512 bytes is cut, a key over 255 bytes is left out and
    /// counted on the last page (the companion's test imports the golden fixture with the reader).
    #[test]
    fn dsc_918_odd_text_is_clamped_and_every_line_passes_the_reader() {
        let (_d, db) = db();
        golden(&db);
        let s = sources();
        let pages = all_pages(&db, &ctx(&s, 0), 1000);
        assert_eq!(pages.len(), 1);
        let got = lines(&pages[0]);
        let name = |n: u8| {
            got.iter()
                .find(|v| v["id"] == uid(n).as_str())
                .map(|v| v["name"].clone())
                .unwrap()
        };
        assert_eq!(name(5), "tab\u{fffd}here\u{fffd}newline\u{fffd}unit");
        assert!(name(4).as_str().unwrap().len() <= 512);
        assert!(name(6).is_null());
        let reason = got
            .iter()
            .find(|v| v["type"] == "pin" && v["kind"] == "rec_never" && v["b"] == uid(3).as_str())
            .unwrap();
        assert_eq!(reason["reason"].as_str().unwrap().len(), 512);
        assert_eq!(reason["by"], "alice\u{fffd}");
        assert!(
            got.iter()
                .all(|v| v["value"].as_str().is_none_or(|t| t.len() <= 512))
        );
        let end = got.last().unwrap();
        assert_eq!(end["omitted"], 1, "the 300-byte serial");
    }

    /// REQ: DSC-918 (T31.9c, design section 2.4) - keyset paging: a row added between two pages
    /// makes no row repeat or go missing, and the tokens carry the section and the last key.
    #[test]
    fn dsc_918_paging_does_not_skip_or_repeat_when_the_cmdb_changes_between_pages() {
        let (_d, db) = db();
        golden(&db);
        let s = sources();
        let c = ctx(&s, 0);
        let first = page(&db, &c, None, 3).unwrap();
        let end: Value = serde_json::from_str(first.lines().last().unwrap()).unwrap();
        let t = end["next"].as_str().unwrap().to_owned();
        assert!(t.starts_with("0."), "{t}");
        // A CI that sorts before the token's, one after it, and the removal of a row behind it.
        ci(&db, 0, Some("added-before"), None, None);
        ci(&db, 200, Some("added-after"), None, None);
        db.write(|o| o.ci_delete(&uid(1))).unwrap();
        let mut ids: Vec<String> = Vec::new();
        let mut after = Some(t);
        loop {
            let body = page(&db, &c, after.as_deref(), 3).unwrap();
            let got = lines(&body);
            ids.extend(
                got.iter()
                    .filter(|v| v["type"] == "ci")
                    .map(|v| v["id"].as_str().unwrap().to_owned()),
            );
            match got.last().unwrap()["next"].as_str() {
                Some(t) => after = Some(t.to_owned()),
                None => break,
            }
        }
        let first_ids: Vec<String> = lines(&first)
            .iter()
            .filter(|v| v["type"] == "ci")
            .map(|v| v["id"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(first_ids, [uid(1), uid(2), uid(3)]);
        assert_eq!(
            ids,
            [uid(4), uid(5), uid(6), uid(7), uid(8), uid(200)],
            "every later row once; the earlier insert is for the next export"
        );
    }

    fn fixture_dir() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../wrendns-cmdb/tests/fixtures/cmdb-export-v1")
    }

    /// REQ: DSC-918 (T31.9c; AC cross-parser) - the golden export: the pages the node's real
    /// export code writes for the seeded CMDB above, committed under
    /// `crates/wrendns-cmdb/tests/fixtures/cmdb-export-v1/`, which the companion's test imports
    /// with its own reader. `UPDATE_FIXTURES=1` rewrites them.
    #[test]
    fn dsc_918_the_golden_export_fixture_is_what_the_node_writes() {
        let (_d, db) = db();
        golden(&db);
        let s = sources();
        let pages = all_pages(&db, &ctx(&s, 0), 6);
        assert!(pages.len() >= 3, "{}", pages.len());
        let dir = fixture_dir();
        if std::env::var_os("UPDATE_FIXTURES").is_some() {
            std::fs::create_dir_all(&dir).unwrap();
            for e in std::fs::read_dir(&dir).unwrap() {
                let e = e.unwrap();
                if e.path().extension().is_some_and(|x| x == "ndjson") {
                    std::fs::remove_file(e.path()).unwrap();
                }
            }
            for (i, p) in pages.iter().enumerate() {
                std::fs::write(dir.join(format!("page-{:02}.ndjson", i + 1)), p).unwrap();
            }
        }
        let mut on_disk: Vec<_> = std::fs::read_dir(&dir)
            .expect("the fixture directory (UPDATE_FIXTURES=1 writes it)")
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "ndjson"))
            .collect();
        on_disk.sort();
        assert_eq!(on_disk.len(), pages.len(), "the number of fixture pages");
        for (path, want) in on_disk.iter().zip(&pages) {
            let have = std::fs::read_to_string(path).unwrap().replace("\r\n", "\n");
            assert_eq!(
                &have,
                want,
                "{} (UPDATE_FIXTURES=1 rewrites it)",
                path.display()
            );
        }
    }
}
