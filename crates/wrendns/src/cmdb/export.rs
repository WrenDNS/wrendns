// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.9c, ADR-1118 point 10; design `docs/design/cmdb-companion.md` section 2.4) -
//! the node's side of `wrendns.cmdb-export/1`, the CMDB export the companion imports through
//! `GET /api/v1/cmdb/export`: JSON lines, one page at a time. Each page is a `header` line (the
//! format, the `cmdb.db` schema count and the node), its data lines and an `end` line that names
//! the next page's token (`<section>.<offset>`) or `null` on the last page.
//!
//! Identities are the feed's, at the node's privacy level: a record's `source_instance` and
//! `source_record_id` are built the way the observation feed builds them, so the companion's
//! crosswalk matches what it pulls. Level 1 hashes what the feed hashes (names, the configured
//! source names, the record ids built from them); level 2 and above refuse (the API answers 422).
//! Times are Unix milliseconds: the store keeps seconds, so each is multiplied by 1000 here.

use serde_json::{Value, json};
use wrendns_api::problem::{Code, Problem};
use wrendns_store::cmdb::{CmdbDb, EXPORT_SECTIONS, ExportCursor, ExportRow, schema_count};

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

/// A page token, `<section>.<offset>`, or `None` when it is not one.
pub(crate) fn parse_token(s: &str) -> Option<ExportCursor> {
    let (section, offset) = s.split_once('.')?;
    let section: usize = section.parse().ok()?;
    let offset: i64 = offset.parse().ok()?;
    (section < EXPORT_SECTIONS && offset >= 0).then_some(ExportCursor { section, offset })
}

fn token(c: ExportCursor) -> String {
    format!("{}.{}", c.section, c.offset)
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
    (
        s.kind.clone(),
        format!("{prefix}/{}", instance_label(&s, ctx.level)),
        shown_key(&s, skey, ctx.level),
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
        .read(|o| o.export_page(from, limit))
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
    out.push_str(&line(&json!({
        "type": "end",
        "next": next.map(token),
        "lines": count,
    })));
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
            "ty": ty,
            "kind": kind,
            // An empty name is absent, as the companion reads it (a name is text, never empty).
            "name": name.as_deref().filter(|n| !n.is_empty()).map(|n| shown(n, ctx.level)),
            "parent": parent,
            "first_seen": ms(*first_seen),
        }),
        // A MAC and a serial number are identities the companion matches on: as they are. Any
        // other key may name a source (a device key is `<source>|<id>`): hashed at level 1 unless
        // it names a configured source (the feed's rule for a device key).
        ExportRow::Key { ci, kind, value } => json!({
            "type": "key",
            "ci": ci,
            "kind": kind,
            "value": if matches!(kind.as_str(), "mac" | "serial") {
                value.clone()
            } else {
                ctx.sources.scoped_by_any(value, ctx.level)
            },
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
            "source": source_label(&ctx.sources.resolve(source), ctx.level),
            "raw": shown(raw, ctx.level),
            "port": shown(port, ctx.level),
            "learned": learned,
        }),
    }
}

/// A pin line. A record's pin (`rec_device`, `rec_never`) names the record by its source and key
/// (`source\x1fkey`): its `a` is the record's identity as the feed writes it, never the configured
/// name its source key holds, and the line carries that identity as `record` too.
fn pin_line(ctx: &Ctx<'_>, kind: &str, a: &str, b: &str, at: i64, by: &str, reason: &str) -> Value {
    let record = match (kind, a.split_once('\x1f')) {
        ("rec_device" | "rec_never", Some((source, skey))) => {
            Some(record_identity(ctx, source, skey))
        }
        _ => None,
    };
    let a_out = match &record {
        Some((system, instance, rid)) => format!("{system}\x1f{instance}\x1f{rid}"),
        None => a.to_owned(),
    };
    let mut v = json!({
        "type": "pin",
        "kind": kind,
        "a": a_out,
        "b": b,
        "at": ms(at),
        "by": shown(by, ctx.level),
        "reason": shown(reason, ctx.level),
    });
    if let (Some((system, instance, rid)), Some(obj)) = (record, v.as_object_mut()) {
        obj.insert(
            "record".into(),
            json!({
                "source_system": system,
                "source_instance": instance,
                "source_record_id": rid,
            }),
        );
    }
    v
}

#[cfg(test)]
mod tests {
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
        assert_eq!(got[1], json!({"type": "end", "next": null, "lines": 0}));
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
        assert!(page(&db, &ctx(&s, 0), Some("9.0"), 10).is_err());
        assert!(page(&db, &ctx(&s, 0), Some("1.-1"), 10).is_err());
        assert!(page(&db, &ctx(&s, 0), Some("2.0"), 10).is_ok());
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
}
