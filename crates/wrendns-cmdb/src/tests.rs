// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918, DSC-920 (T31.11a) - the tests of the companion's core.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unused_async,
    clippy::unused_async_trait_impl,
    clippy::assert_is_empty,
    clippy::redundant_closure_for_method_calls
)]

use std::sync::Mutex;

use axum::response::IntoResponse as _;
use serde_json::{Value, json};
use wrendns_observation::{Kind, Mac, Observation, SourceSystem};

use crate::identity;
use crate::ingest::{self, Batch, Channel, OUTBOUND_CAP};
use crate::pull::{self, Feed, FeedError, Page, SnapPage};
use crate::rebuild;
use crate::store::{self, DAY, Db};

const T0: i64 = 1_800_000_000; // a Unix second, on an hour boundary
const HOUR: i64 = 3600;

fn db() -> (tempfile::TempDir, Db) {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(&dir.path().join("cmdb.db")).unwrap();
    (dir, db)
}

/// A record of source `system`, with a MAC (so it makes a CI), seen at `window` (Unix s).
fn rec(system: &str, record: &str, window: i64, at_ms: i64, name: &str, mac: &str) -> Observation {
    let mut o = Observation::new(
        SourceSystem::new(system).unwrap(),
        "node-a/site1",
        "node-a",
        record,
        at_ms,
        window,
        Kind::Full,
    );
    o.name = Some(name.to_owned());
    o.macs = vec![Mac::normalise(mac).unwrap()];
    o.finish().unwrap()
}

fn json_of(o: &Observation) -> Value {
    serde_json::to_value(o).unwrap()
}

fn put(
    db: &Db,
    now_ms: i64,
    ch: Channel,
    vals: Vec<Value>,
) -> (ingest::Summary, Vec<ingest::Refused>) {
    db.write(|tx| {
        let mut b = Batch::start(tx, "node-a", now_ms, 0)?;
        ingest::ingest_values(tx, &mut b, vals, ch)
    })
    .unwrap()
}

fn count(db: &Db, sql: &str) -> i64 {
    db.read(|tx| Ok(tx.c.query_row(sql, [], |r| r.get(0))?))
        .unwrap()
}

fn meta_i(db: &Db, key: &str) -> i64 {
    count(
        db,
        &format!("SELECT CAST(value AS INTEGER) FROM meta WHERE key = '{key}'"),
    )
}

fn mac_of(i: i64) -> String {
    format!("02:00:00:00:{:02x}:{:02x}", i / 256, i % 256)
}

/// 12 hosts with a MAC each, as unifi records.
fn hosts(window: i64, at_ms: i64, tag: &str) -> Vec<Value> {
    (0..12)
        .map(|i| {
            json_of(&rec(
                "unifi",
                &format!("client-{i}"),
                window,
                at_ms,
                &format!("host-{i}{tag}"),
                &mac_of(i),
            ))
        })
        .collect()
}

/// REQ: DSC-920 AC 1 - the same observations ingested twice give no new CI and no new crosswalk
/// row; a later window of the same records is a crosswalk hit too (design 5.1 step 1).
#[test]
fn dsc_920_crosswalk_hit_is_idempotent() {
    let (_d, db) = db();
    let now = (T0 + 5) * 1000;
    let (s1, r1) = put(&db, now, Channel::Feed, hosts(T0, now, ""));
    assert!(r1.is_empty());
    assert_eq!((s1.stored, s1.minted), (12, 12));
    let dump1 = rebuild::identity_dump(&db).unwrap();
    let rows1 = count(&db, "SELECT COUNT(*) FROM obs_window");
    let dec1 = count(&db, "SELECT COUNT(*) FROM decision");

    // The very same records again: nothing is added anywhere.
    let (s2, _) = put(&db, now + 1000, Channel::Feed, hosts(T0, now, ""));
    assert_eq!((s2.duplicate, s2.minted, s2.stored), (12, 0, 0));
    assert_eq!(rebuild::identity_dump(&db).unwrap(), dump1);
    assert_eq!(count(&db, "SELECT COUNT(*) FROM obs_window"), rows1);
    assert_eq!(count(&db, "SELECT COUNT(*) FROM decision"), dec1);

    // The next window, every name changed: new window rows and bodies, but the same CIs.
    let later = now + HOUR * 1000;
    let (s3, _) = put(&db, later, Channel::Feed, hosts(T0 + HOUR, later, "-b"));
    assert_eq!((s3.stored, s3.minted), (12, 0));
    assert_eq!(rebuild::identity_dump(&db).unwrap(), dump1);
    assert_eq!(count(&db, "SELECT COUNT(*) FROM ci"), 12);
    assert_eq!(count(&db, "SELECT COUNT(*) FROM xwalk"), 12);
    assert_eq!(count(&db, "SELECT COUNT(*) FROM obs_window"), rows1 * 2);
}

/// REQ: DSC-920 AC 2 - a rebuild gives the same crosswalk and aliases: the history has merges, a
/// gone record and compacted runs; after the rebuild every uid is the same.
#[test]
fn dsc_920_rebuild_gives_the_same_crosswalk() {
    let (_d, db) = db();
    // Eight windows of the twelve hosts; the names change in window 3.
    for w in 0..8 {
        let at = (T0 + w * HOUR + 7) * 1000;
        let tag = if w >= 3 { "-new" } else { "" };
        put(&db, at, Channel::Feed, hosts(T0 + w * HOUR, at, tag));
    }
    // A host goes away in window 8.
    let at = (T0 + 8 * HOUR + 9) * 1000;
    let mut gone = rec(
        "unifi",
        "client-11",
        T0 + 8 * HOUR,
        at,
        "host-11-new",
        &mac_of(11),
    );
    gone.kind = Kind::Gone;
    put(&db, at, Channel::Feed, vec![json_of(&gone)]);
    // A person merges two CIs, then another into the first (a chain).
    let uids: Vec<String> = db
        .read(|tx| {
            let mut st =
                tx.c.prepare("SELECT uid FROM xwalk ORDER BY source_record_id")?;
            Ok(st
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?)
        })
        .unwrap();
    db.write(|tx| {
        identity::merge(tx, &uids[1], &uids[2], "tester", at)?.unwrap();
        identity::merge(tx, &uids[3], &uids[1], "tester", at + 1)?.unwrap();
        Ok(())
    })
    .unwrap();
    // Compact the old windows into runs.
    let compacted = db.write(|tx| store::compact(tx, T0 + 6 * HOUR)).unwrap();
    assert!(compacted > 0);
    assert!(count(&db, "SELECT COUNT(*) FROM obs_run") > 0);

    let before = rebuild::identity_dump(&db).unwrap();
    assert!(
        before.iter().any(|l| l.starts_with("a|")),
        "aliases present"
    );
    let rep = rebuild::rebuild(&db, at).unwrap();
    assert!(rep.replayed > 0);
    assert_eq!(rep.unreadable, 0);
    assert_eq!(rebuild::identity_dump(&db).unwrap(), before);
    // And a second rebuild changes nothing either.
    rebuild::rebuild(&db, at).unwrap();
    assert_eq!(rebuild::identity_dump(&db).unwrap(), before);
    // The source records came back: 12, one of them gone.
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM source_record WHERE state = 'gone'"
        ),
        1
    );
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM source_record WHERE body IS NOT NULL"
        ),
        12
    );
}

/// REQ: DSC-920 - a uid is `ci_` and 32 hex digits, never reused; aliases are permanent, chains are
/// flattened, and a read of an alias answers the CI that stands.
#[test]
fn dsc_920_aliases_are_permanent_and_flattened() {
    assert!(identity::is_uid(&identity::mint_uid()));
    assert_ne!(identity::mint_uid(), identity::mint_uid());
    assert!(!identity::is_uid("ci_xyz"));
    let (_d, db) = db();
    let now = (T0 + 5) * 1000;
    put(&db, now, Channel::Feed, hosts(T0, now, ""));
    let uid = |n: i64| -> String {
        db.read(|tx| {
            Ok(tx.c.query_row(
                "SELECT uid FROM xwalk WHERE source_record_id = ?1",
                [format!("client-{n}")],
                |r| r.get(0),
            )?)
        })
        .unwrap()
    };
    let (a, b, c) = (uid(0), uid(1), uid(2));
    db.write(|tx| {
        assert_eq!(identity::merge(tx, &a, &b, "t", now)?.unwrap(), a);
        assert_eq!(identity::merge(tx, &c, &a, "t", now)?.unwrap(), c);
        assert!(identity::merge(tx, &c, &c, "t", now)?.is_err());
        assert!(identity::merge(tx, &c, "ci_00000000000000000000000000000000", "t", now)?.is_err());
        // B points at C, not at A.
        assert_eq!(identity::resolve(tx, &b)?, c);
        assert_eq!(identity::resolve(tx, &a)?, c);
        let n: i64 =
            tx.c.query_row("SELECT COUNT(*) FROM ci_alias WHERE uid = ?1", [&c], |r| {
                r.get(0)
            })?;
        assert_eq!(n, 2);
        Ok(())
    })
    .unwrap();
    // The records of B and A are crosswalked to C now; ingesting them again adds nothing.
    let rows = count(&db, "SELECT COUNT(*) FROM xwalk");
    put(
        &db,
        now + 1000,
        Channel::Feed,
        hosts(T0 + HOUR, now + 1000, ""),
    );
    assert_eq!(count(&db, "SELECT COUNT(*) FROM xwalk"), rows);
    assert_eq!(
        count(
            &db,
            &format!("SELECT COUNT(*) FROM xwalk WHERE uid = '{c}'")
        ),
        3
    );
    // No expiry: the retention pass never touches an alias.
    db.write(|tx| store::maintain(tx, now + 500 * DAY * 1000, 0))
        .unwrap();
    assert_eq!(count(&db, "SELECT COUNT(*) FROM ci_alias"), 2);
}

/// REQ: DSC-920 (design 4.3) - a location row stamped by the node never replaces one a person made.
#[test]
fn dsc_920_location_crosswalk_keeps_a_persons_mapping() {
    let (_d, db) = db();
    let mut o = rec("unifi", "client-0", T0, T0 * 1000, "h", &mac_of(1));
    o.location = Some("main".into());
    o.attrs.insert("site".into(), json!("default"));
    let o = o.finish().unwrap();
    put(&db, T0 * 1000, Channel::Feed, vec![json_of(&o)]);
    let loc = |db: &Db| -> (String, String, i64) {
        db.read(|tx| {
            Ok(tx.c.query_row(
                "SELECT location, method, confidence FROM site_xwalk",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .unwrap()
    };
    assert_eq!(loc(&db), ("main".into(), "stamped".into(), 100));
    db.write(|tx| {
        identity::note_site(
            tx,
            "annex",
            "unifi",
            "node-a/site1",
            "default",
            "crosswalk",
            T0 * 1000,
        )
    })
    .unwrap();
    assert_eq!(loc(&db), ("annex".into(), "crosswalk".into(), 90));
    // The node stamps `main` again: the person's row stands.
    let mut o2 = o.clone();
    o2.window = T0 + HOUR;
    o2.observed_at = (T0 + HOUR) * 1000;
    let o2 = o2.finish().unwrap();
    put(&db, o2.observed_at, Channel::Feed, vec![json_of(&o2)]);
    assert_eq!(loc(&db).0, "annex");
}

fn outbound_json(o: &Observation, n: i64, what: &str) -> Value {
    let mut p = o.clone();
    p.observed_at += n;
    let p = p.finish().unwrap();
    let mut v = json_of(&p);
    v["outbound"] = json!({"seq": n, "wrote": what});
    v
}

/// REQ: DSC-918 AC 1 (design 3.5, 6.1; owner decision 2026-11-30) - the window rule: an ordinary
/// observation of a record in one window replaces the window's row; each outbound correction keeps
/// a row of its own, keyed by its `obs_id`, so two corrections in one window never merge; an
/// undo has its own row; a later ordinary record replaces only the ordinary row; and at most 64
/// outbound rows are kept per record per window, the rest counted.
#[test]
fn dsc_918_window_rule_keeps_each_outbound_correction() {
    let (_d, db) = db();
    let base = rec(
        "unifi",
        "client-0",
        T0,
        T0 * 1000 + 100,
        "old-name",
        &mac_of(1),
    );
    let now = (T0 + 60) * 1000;
    let ordinary = |db: &Db, o: &Observation| put(db, now, Channel::Feed, vec![json_of(o)]).0;

    assert_eq!(ordinary(&db, &base).stored, 1);
    // A later ordinary observation in the same window replaces it.
    let mut later = base.clone();
    later.observed_at += 1000;
    later.name = Some("new-name".into());
    let later = later.finish().unwrap();
    let s = ordinary(&db, &later);
    assert_eq!((s.replaced, s.stored), (1, 0));
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM obs_window WHERE outbound = 0"),
        1
    );
    // An older one arriving late does not replace the newer.
    assert_eq!(ordinary(&db, &base).stale, 1);

    // Two corrections within the window: two rows.
    let s = put(
        &db,
        now,
        Channel::Feed,
        vec![
            outbound_json(&later, 10, "name-1"),
            outbound_json(&later, 20, "name-2"),
        ],
    )
    .0;
    assert_eq!(s.outbound_stored, 2);
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM obs_window WHERE outbound = 1"),
        2
    );
    // The same correction sent again is the same row.
    let again = put(
        &db,
        now,
        Channel::Feed,
        vec![outbound_json(&later, 10, "name-1")],
    )
    .0;
    assert_eq!(again.duplicate, 1);
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM obs_window WHERE outbound = 1"),
        2
    );
    // An undo (an outbound too) is a row of its own.
    put(
        &db,
        now,
        Channel::Feed,
        vec![outbound_json(&later, 30, "undo")],
    );
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM obs_window WHERE outbound = 1"),
        3
    );
    // A later ordinary observation replaces only the ordinary row.
    let mut third = later.clone();
    third.observed_at += 5000;
    third.name = Some("third".into());
    let third = third.finish().unwrap();
    assert_eq!(ordinary(&db, &third).replaced, 1);
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM obs_window WHERE outbound = 1"),
        3
    );
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM obs_window WHERE outbound = 0"),
        1
    );
    // The outbound rows did not change what the record says.
    let name: String = db
        .read(|tx| {
            Ok(tx
                .c
                .query_row("SELECT name FROM source_record", [], |r| r.get(0))?)
        })
        .unwrap();
    assert_eq!(name, "third");

    // The cap: 64 outbound rows per record per window, the rest counted and not stored.
    let many: Vec<Value> = (100..180).map(|n| outbound_json(&later, n, "x")).collect();
    let s = put(&db, now, Channel::Feed, many).0;
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM obs_window WHERE outbound = 1"),
        OUTBOUND_CAP
    );
    assert_eq!(s.outbound_stored + s.outbound_capped, 80);
    assert_eq!(s.outbound_stored, 61);
    assert_eq!(meta_i(&db, "outbound_capped"), 19);
    // Another window starts afresh.
    let mut next = later.clone();
    next.window += HOUR;
    next.observed_at += HOUR * 1000;
    let next = next.finish().unwrap();
    assert_eq!(
        put(&db, now, Channel::Feed, vec![outbound_json(&next, 1, "y")])
            .0
            .outbound_stored,
        1
    );
}

/// REQ: DSC-918 (design 3.5) - `outbound` and `echo_of` are refused on `POST /api/v1/observations`
/// and in the file import, with the field named, and accepted from a node's feed; and the route
/// takes only `external_<name>` and `import`.
#[test]
fn dsc_918_outbound_and_echo_of_refused_on_post() {
    let (_d, db) = db();
    let ext = rec(
        "external_cmms",
        "asset-1",
        T0,
        T0 * 1000,
        "pump",
        &mac_of(9),
    );
    let mut with_out = json_of(&ext);
    with_out["outbound"] = json!({"x": 1});
    let mut with_echo = json_of(&ext);
    with_echo["echo_of"] = json!("abc");
    let ok = json_of(&ext);
    let first_party = json_of(&rec("unifi", "c", T0, T0 * 1000, "x", &mac_of(10)));
    let (s, refused) = put(
        &db,
        T0 * 1000,
        Channel::Post,
        vec![with_out.clone(), with_echo, ok, first_party],
    );
    assert_eq!(s.stored, 1);
    assert_eq!(refused.len(), 3);
    assert_eq!(refused[0].field, "outbound");
    assert_eq!(refused[1].field, "echo_of");
    assert_eq!(refused[2].field, "source_system");
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM obs_window WHERE outbound = 1"),
        0
    );
    // The same record from a node's feed is accepted, outbound and all.
    let (s, refused) = put(&db, T0 * 1000, Channel::Feed, vec![with_out.clone()]);
    assert!(refused.is_empty());
    assert_eq!(s.outbound_stored, 1);
    // The file import goes through the same door.
    let line = with_out.to_string();
    let recs = crate::import::jsonl_records(&format!("{line}\n")).unwrap();
    let (_, refused) = put(&db, T0 * 1000, Channel::Post, recs);
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].field, "outbound");
}

/// REQ: DSC-918 - a CSV with a column map and JSON lines make records that meet the same rules.
#[test]
fn dsc_918_file_import_csv_and_jsonl() {
    let (_d, db) = db();
    let csv = "id,hostname,mac_address,sn\nr1,\"pump, east\",aa:bb:cc:00:00:01,SN12345\nr2,valve,aa:bb:cc:00:00:02,\n,orphan,,\n";
    let map =
        crate::import::ColumnMap::parse("record_id:id,name:hostname,mac:mac_address,serial:sn")
            .unwrap();
    let o = crate::import::Options {
        source_system: "import".into(),
        source_instance: "plant".into(),
        window_secs: 3600,
        identity_serials: false,
        now_ms: T0 * 1000,
    };
    let c = crate::import::csv_records(csv, &map, &o).unwrap();
    let (recs, skipped) = (c.records, c.skipped);
    assert_eq!((recs.len(), skipped), (2, 1));
    assert!(c.duplicates.is_empty());
    assert!(crate::import::ColumnMap::parse("nothing:col").is_err());
    let (s, refused) = put(&db, T0 * 1000, Channel::Post, recs);
    assert!(refused.is_empty());
    assert_eq!(s.stored, 2);
    let name: String = db
        .read(|tx| {
            Ok(tx.c.query_row(
                "SELECT name FROM source_record WHERE source_record_id = 'r1'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(name, "pump, east");
    // The serial of a CSV is an asset serial unless the import says it is identity.
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM ci_ident WHERE kind = 'serial'"),
        0
    );
    // A header that lacks a mapped column is an error naming it.
    assert!(
        crate::import::csv_records("x,y\n1,2\n", &map, &o)
            .unwrap_err()
            .contains("id")
    );
    assert_eq!(
        crate::import::csv_rows("a,\"b\"\"c\"\r\n1,2\r\n")
            .unwrap()
            .len(),
        2
    );
    let lines = "{\"not\":\"a record\"}\n\n";
    let recs = crate::import::jsonl_records(lines).unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(put(&db, T0 * 1000, Channel::Post, recs).1.len(), 1);
    assert!(
        crate::import::jsonl_records("not json")
            .unwrap_err()
            .contains("line 1")
    );
}

/// REQ: DSC-920 (design 3.1, 5.1) - a `wren_app` report never mints a CI; a record with no key
/// stays unlinked; a `seen` of a record the store never held is flagged.
#[test]
fn dsc_920_wren_app_and_keyless_records_mint_nothing() {
    let (_d, db) = db();
    let app = rec("wren_app", "dev-1", T0, T0 * 1000, "laptop", &mac_of(21));
    let mut keyless = Observation::new(
        SourceSystem::new("unifi").unwrap(),
        "node-a/site1",
        "node-a",
        "k1",
        T0 * 1000,
        T0,
        Kind::Full,
    );
    keyless.name = Some("nothing to key on".into());
    let keyless = keyless.finish().unwrap();
    let mut seen = rec("unifi", "never-seen", T0, T0 * 1000 + 5, "x", &mac_of(22));
    seen.kind = Kind::Seen;
    let (s, _) = put(
        &db,
        T0 * 1000,
        Channel::Feed,
        vec![json_of(&app), json_of(&keyless), json_of(&seen)],
    );
    assert_eq!(s.minted, 0);
    assert_eq!(s.unlinked, 1);
    assert_eq!(s.unknown_body, 1);
    assert_eq!(count(&db, "SELECT COUNT(*) FROM ci"), 0);
    assert_eq!(count(&db, "SELECT COUNT(*) FROM xwalk"), 0);
    // The reports are stored all the same.
    assert_eq!(count(&db, "SELECT COUNT(*) FROM source_record"), 2);
}

/// REQ: DSC-918 (design 6.3) - compaction keeps what each window said: a run answers for every
/// window it covers, a changed body ends a run, a gap ends it, and a later compaction starts a new
/// run when the body changed.
#[test]
fn dsc_918_compaction_keeps_what_each_window_said() {
    let (_d, db) = db();
    for w in 0..10 {
        // Windows 0..4 the same name, 5 the same after a gap (4 is missing), 6 and 7 another.
        if w == 4 {
            continue;
        }
        let name = if (6..8).contains(&w) { "b" } else { "a" };
        let at = (T0 + w * HOUR + 3) * 1000;
        let o = rec("unifi", "client-0", T0 + w * HOUR, at, name, &mac_of(1));
        put(&db, at, Channel::Feed, vec![json_of(&o)]);
    }
    let n = db.write(|tx| store::compact(tx, T0 + 8 * HOUR)).unwrap();
    assert_eq!(n, 7);
    let runs: Vec<(i64, i64, i64, i64)> = db
        .read(|tx| {
            let mut st = tx.c.prepare("SELECT first_window, last_window, stride, count FROM obs_run ORDER BY first_window")?;
            Ok(st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<rusqlite::Result<_>>()?)
        })
        .unwrap();
    assert_eq!(
        runs,
        vec![
            (T0, T0 + 3 * HOUR, HOUR, 4),
            (T0 + 5 * HOUR, T0 + 5 * HOUR, 0, 1),
            (T0 + 6 * HOUR, T0 + 7 * HOUR, HOUR, 2),
        ]
    );
    // Windows 8 and 9 remain as rows; compacting again later makes them a run of their own.
    assert_eq!(count(&db, "SELECT COUNT(*) FROM obs_window"), 2);
    db.write(|tx| store::compact(tx, T0 + 20 * HOUR)).unwrap();
    assert_eq!(count(&db, "SELECT COUNT(*) FROM obs_window"), 0);
    assert_eq!(count(&db, "SELECT SUM(count) FROM obs_run"), 9);
}

/// REQ: DSC-918 (design 6.3) - retention: runs go after 400 days, an unreferenced body after 90,
/// a referenced body never; a CI, a decision and a crosswalk row are never touched.
#[test]
fn dsc_918_retention_drops_runs_and_idle_bodies_only() {
    let (_d, db) = db();
    let now = (T0 + 5) * 1000;
    // 200 records over 6 windows, each window with a body of its own.
    for w in 0..6 {
        let vals: Vec<Value> = (0..200)
            .map(|i| {
                json_of(&rec(
                    "unifi",
                    &format!("c{i}"),
                    T0 + w * HOUR,
                    now + w * HOUR * 1000,
                    &format!("name-{i}-{w}"),
                    &mac_of(i),
                ))
            })
            .collect();
        put(&db, now, Channel::Feed, vals);
    }
    let cis = count(&db, "SELECT COUNT(*) FROM ci");
    let decisions = count(&db, "SELECT COUNT(*) FROM decision");
    // At 10 days everything is older than the 7-day cutoff and is compacted.
    let m = db
        .write(|tx| store::maintain(tx, now + 10 * DAY * 1000, 0))
        .unwrap();
    assert_eq!(m.compacted, 1200);
    assert_eq!(count(&db, "SELECT COUNT(*) FROM obs_window"), 0);
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM obs_body"),
        1200,
        "every body is still referenced by a run"
    );
    // 120 days on: the runs are kept. 401 days on: they go, and so do the bodies idle for 90 days
    // except the 200 each source record's latest state still names.
    let m = db
        .write(|tx| store::maintain(tx, now + 120 * DAY * 1000, 0))
        .unwrap();
    assert_eq!((m.runs_dropped, m.bodies_dropped), (0, 0));
    let m = db
        .write(|tx| store::maintain(tx, now + 401 * DAY * 1000, 0))
        .unwrap();
    assert_eq!(m.runs_dropped, 1200);
    assert_eq!(m.bodies_dropped, 1000);
    assert_eq!(count(&db, "SELECT COUNT(*) FROM ci"), cis);
    assert_eq!(count(&db, "SELECT COUNT(*) FROM decision"), decisions);
    assert_eq!(count(&db, "SELECT COUNT(*) FROM xwalk"), cis);
}

/// REQ: DSC-918 (design 6.3) - the disk cap compacts, then drops the oldest runs first, and never a
/// CI, a decision, a crosswalk row or an alias.
#[test]
fn dsc_918_disk_cap_drops_oldest_runs_first() {
    let (_d, db) = db();
    let now = (T0 + 5) * 1000;
    // Text that does not compress: a cheap generator, so the bodies take real space.
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut noise = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        format!(
            "{x:016x}{:016x}{:016x}",
            x.rotate_left(17),
            x.rotate_left(31)
        )
    };
    for w in 0..20 {
        let vals: Vec<Value> = (0..300)
            .map(|i| {
                let mut o = rec(
                    "unifi",
                    &format!("c{i}"),
                    T0 + w * HOUR,
                    now + w * HOUR * 1000,
                    // Keep name stable so authored value history (DSC-905) does not fill the 1 MiB cap; blob varies per window.
                    &format!("n-{i}"),
                    &mac_of(i),
                );
                o.attrs.insert("blob".into(), json!(noise().repeat(5)));
                json_of(&o.finish().unwrap())
            })
            .collect();
        put(&db, now, Channel::Feed, vals);
    }
    let used = db.read(|tx| tx.used_bytes()).unwrap();
    assert!(used > 2 << 20, "{used}");
    let cis = count(&db, "SELECT COUNT(*) FROM ci");
    let m = db
        .write(|tx| store::maintain(tx, now + 30 * DAY * 1000, 1))
        .unwrap();
    assert!(m.cap_hit);
    assert!(m.runs_dropped > 0);
    let after = db.read(|tx| tx.used_bytes()).unwrap();
    assert!(after <= 1 << 20, "{after}");
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM ci"),
        cis,
        "a CI is never dropped by the cap"
    );
    assert_eq!(count(&db, "SELECT COUNT(*) FROM xwalk"), cis);
    // The oldest went first: the newest window still has its runs, the oldest has none.
    assert_eq!(
        count(&db, "SELECT MAX(last_window) FROM obs_run"),
        T0 + 19 * HOUR
    );
    assert!(count(&db, "SELECT MIN(first_window) FROM obs_run") > T0);
}

// -- the pull loop -----------------------------------------------------------------------------------

/// A node's feed in memory: a ring of (seq, observation), a floor, an epoch and a count of reads.
/// The `Feed` trait has only reads, so a pull cannot change the node (design 3.3).
struct FakeNode {
    st: Mutex<Ring>,
}

struct Ring {
    epoch: String,
    floor: u64,
    items: Vec<(u64, Value)>,
    /// What a snapshot carries (the latest of every present record).
    present: Vec<Value>,
    reads: u64,
    snapshots_served: u64,
}

impl Ring {
    fn head(&self) -> u64 {
        self.items.last().map_or(self.floor - 1, |i| i.0)
    }
}

impl FakeNode {
    fn new() -> Self {
        Self {
            st: Mutex::new(Ring {
                epoch: "00000000000000aa".into(),
                floor: 1,
                items: Vec::new(),
                present: Vec::new(),
                reads: 0,
                snapshots_served: 0,
            }),
        }
    }

    fn push(&self, v: Value) {
        let mut g = self.st.lock().unwrap();
        let seq = g.head() + 1;
        g.items.push((seq, v));
    }
}

impl Feed for FakeNode {
    async fn page(&self, after: Option<&str>) -> Result<Page, FeedError> {
        let mut g = self.st.lock().unwrap();
        g.reads += 1;
        let Some(after) = after else {
            return Err(FeedError::SnapshotRequired);
        };
        let (epoch, seq) = after.split_once('.').unwrap();
        let seq: u64 = seq.parse().unwrap();
        if epoch != g.epoch || seq + 1 < g.floor {
            return Err(FeedError::SnapshotRequired);
        }
        let take: Vec<&(u64, Value)> = g.items.iter().filter(|i| i.0 > seq).take(5).collect();
        let last = take.last().map_or(seq, |i| i.0);
        let items = take.iter().map(|i| i.1.clone()).collect();
        Ok(Page {
            producer: "node-a".into(),
            epoch: g.epoch.clone(),
            floor: g.floor,
            next: format!("{}.{last}", g.epoch),
            more: last < g.head(),
            items,
        })
    }

    async fn snapshot(&self, after: Option<&str>) -> Result<SnapPage, FeedError> {
        let mut g = self.st.lock().unwrap();
        g.reads += 1;
        let start: usize = after.map_or(0, |a| a.parse().unwrap());
        if start == 0 {
            g.snapshots_served += 1;
        }
        let end = (start + 4).min(g.present.len());
        Ok(SnapPage {
            producer: "node-a".into(),
            epoch: g.epoch.clone(),
            cursor: format!("{}.{}", g.epoch, g.head()),
            next: (end < g.present.len()).then(|| end.to_string()),
            items: g.present[start..end].to_vec(),
        })
    }
}

fn node_rec(i: i64, window: i64, name: &str) -> Value {
    json_of(&rec(
        "unifi",
        &format!("client-{i}"),
        window,
        window * 1000 + 1,
        name,
        &mac_of(i),
    ))
}

/// REQ: DSC-918 AC 5 - a stopped companion changes nothing on the node (the feed has only reads; the
/// node's ring is as it was), and when started again it resumes from its cursor, or takes a
/// snapshot when the cursor can't continue; a record absent from a complete snapshot goes `gone`
/// only at the second.
#[tokio::test]
async fn dsc_918_stopped_companion_resumes_or_takes_a_snapshot() {
    let (_d, db) = db();
    let node = FakeNode::new();
    node.st.lock().unwrap().present = (0..10).map(|i| node_rec(i, T0, "n")).collect();
    // First start: no cursor, so a snapshot (3 pages of up to 4).
    let p = pull::pull_once(&db, &node, "node-a", T0 * 1000)
        .await
        .unwrap();
    assert!(p.snapshot);
    assert_eq!(p.summary.stored, 10);
    assert_eq!(count(&db, "SELECT COUNT(*) FROM ci"), 10);
    let cursor1 = pull::cursor(&db).unwrap().unwrap();
    assert_eq!(meta_i(&db, "pull.snapshots"), 1);

    // The companion stops. The node goes on: 7 observations come into its ring.
    let ring_before = {
        let g = node.st.lock().unwrap();
        (g.epoch.clone(), g.floor, g.items.len(), g.snapshots_served)
    };
    for i in 0..7 {
        node.push(node_rec(i % 10, T0 + HOUR, "renamed"));
    }
    // Started again: it resumes from the cursor (no snapshot), in two pages of 5 and 2.
    let p = pull::pull_once(&db, &node, "node-a", (T0 + HOUR) * 1000)
        .await
        .unwrap();
    assert!(!p.snapshot);
    assert_eq!(p.pages, 2);
    assert_eq!(meta_i(&db, "pull.snapshots"), 1);
    assert_ne!(pull::cursor(&db).unwrap().unwrap(), cursor1);
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM ci"),
        10,
        "no new CI from the same records"
    );
    // Nothing on the node changed because the companion read it: its ring is as it was, plus
    // what its own sources made; no snapshot was asked for.
    {
        let g = node.st.lock().unwrap();
        assert_eq!(
            (g.epoch.clone(), g.floor, g.items.len(), g.snapshots_served),
            (
                ring_before.0,
                ring_before.1,
                ring_before.2 + 7,
                ring_before.3
            )
        );
        assert!(g.reads > 0);
    }

    // It stops again; the ring moves past its cursor (the floor rises): a snapshot. One record
    // has left the node.
    {
        let mut g = node.st.lock().unwrap();
        g.floor = 50;
        g.items.clear();
        g.present.remove(0);
    }
    let p = pull::pull_once(&db, &node, "node-a", (T0 + 2 * HOUR) * 1000)
        .await
        .unwrap();
    assert!(p.snapshot);
    assert_eq!(
        p.gone, 0,
        "missing from one complete snapshot is not yet gone"
    );
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM source_record WHERE state = 'gone'"
        ),
        0
    );
    // A new epoch (a restart or a failover): another snapshot, and now the record is gone.
    node.st.lock().unwrap().epoch = "00000000000000bb".into();
    let p = pull::pull_once(&db, &node, "node-a", (T0 + 3 * HOUR) * 1000)
        .await
        .unwrap();
    assert!(p.snapshot);
    assert_eq!(p.gone, 1);
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM source_record WHERE state = 'gone'"
        ),
        1
    );
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM xwalk WHERE state = 'gone'"),
        1
    );
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM ci WHERE state = 'active'"),
        10,
        "the CI stays; only its source went"
    );
    // The last pull time is kept.
    assert_eq!(meta_i(&db, "pull.last_ok_ms"), (T0 + 3 * HOUR) * 1000);
}

/// REQ: DSC-918 - a failed pull records its error and leaves the cursor, so the next tick resumes.
#[tokio::test]
async fn dsc_918_a_failed_pull_keeps_the_cursor() {
    struct Down;
    impl Feed for Down {
        async fn page(&self, _: Option<&str>) -> Result<Page, FeedError> {
            Err(FeedError::Status(503, "the producer is restarting".into()))
        }
        async fn snapshot(&self, _: Option<&str>) -> Result<SnapPage, FeedError> {
            Err(FeedError::Status(503, "the producer is restarting".into()))
        }
    }
    let (_d, db) = db();
    db.write(|tx| tx.set_meta("pull.cursor", "00000000000000aa.9"))
        .unwrap();
    let e = pull::pull_once(&db, &Down, "node-a", 5).await.unwrap_err();
    assert!(e.to_string().contains("503"));
    assert_eq!(
        pull::cursor(&db).unwrap().as_deref(),
        Some("00000000000000aa.9")
    );
    let err: String = db.read(|tx| Ok(tx.meta("pull.error")?.unwrap())).unwrap();
    assert!(err.contains("restarting"));
}

/// A `seen` for a body the store lacks (after a restore) makes the round take a snapshot.
#[tokio::test]
async fn dsc_918_a_seen_of_an_unknown_body_asks_for_a_snapshot() {
    let (_d, db) = db();
    let node = FakeNode::new();
    node.st.lock().unwrap().present = vec![node_rec(3, T0, "n")];
    pull::pull_once(&db, &node, "node-a", T0 * 1000)
        .await
        .unwrap();
    // The store loses its bodies; the node says `seen` for one.
    db.write(|tx| {
        tx.c.execute("DELETE FROM obs_body", [])?;
        tx.c.execute("DELETE FROM source_record", [])?;
        Ok(())
    })
    .unwrap();
    let mut later = rec(
        "unifi",
        "client-3",
        T0 + HOUR,
        (T0 + HOUR) * 1000,
        "n",
        &mac_of(3),
    );
    later.kind = Kind::Seen;
    node.push(json_of(&later));
    let p = pull::pull_once(&db, &node, "node-a", (T0 + HOUR) * 1000)
        .await
        .unwrap();
    assert!(p.snapshot, "the unknown body made a snapshot");
    assert_eq!(count(&db, "SELECT COUNT(*) FROM source_record"), 1);
}

// -- the HTTP client and the API ---------------------------------------------------------------------------

/// A raw HTTP/1.1 request to `addr`: the status and the JSON body of the answer.
pub(crate) async fn http(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> (u16, Value) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let auth = token.map_or(String::new(), |t| format!("Authorization: Bearer {t}\r\n"));
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out).into_owned();
    let status: u16 = text.split(' ').nth(1).unwrap().parse().unwrap();
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

async fn serve(app: axum::Router) -> std::net::SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    addr
}

/// REQ: DSC-918 - the real client pulls a node's routes over HTTP: the token is sent, a 410
/// `snapshot_required` becomes a snapshot, and the pages are read.
#[tokio::test]
async fn dsc_918_the_http_client_pulls_pages_and_a_snapshot() {
    use axum::Json;
    use axum::routing::get;
    let item = node_rec(1, T0, "n");
    let (i1, i2) = (item.clone(), item);
    let app = axum::Router::new()
        .route(
            "/api/v1/observations",
            get(move |h: axum::http::HeaderMap, q: axum::extract::Query<std::collections::HashMap<String, String>>| {
                let item = i1.clone();
                async move {
                    assert_eq!(h.get("authorization").unwrap(), "Bearer feed-token");
                    if q.get("after").is_none() {
                        return (axum::http::StatusCode::GONE, Json(json!({"code": "snapshot_required", "detail": "x"}))).into_response();
                    }
                    Json(json!({"producer": "node-a", "epoch": "00000000000000aa", "floor": 1, "next": "00000000000000aa.4", "more": false, "items": [item]}))
                        .into_response()
                }
            }),
        )
        .route(
            "/api/v1/observations/snapshot",
            get(move || {
                let item = i2.clone();
                async move { Json(json!({"producer": "node-a", "epoch": "00000000000000aa", "cursor": "00000000000000aa.3", "items": [item]})) }
            }),
        );
    let addr = serve(app).await;
    let feed = crate::client::HttpFeed::new(&format!("http://{addr}"), "feed-token", None).unwrap();
    let (_d, db) = db();
    let p = pull::pull_once(&db, &feed, "node-a", T0 * 1000)
        .await
        .unwrap();
    assert!(p.snapshot);
    assert_eq!(
        p.pages, 2,
        "the snapshot's page, then the page after its cursor"
    );
    assert_eq!(
        pull::cursor(&db).unwrap().as_deref(),
        Some("00000000000000aa.4")
    );
    let p = pull::pull_once(&db, &feed, "node-a", T0 * 1000 + 1)
        .await
        .unwrap();
    assert!(!p.snapshot);
    assert_eq!(
        pull::cursor(&db).unwrap().as_deref(),
        Some("00000000000000aa.4")
    );
    // A bad address is refused with words, and the token is never printed.
    assert!(crate::client::HttpFeed::new("node-a:8443", "t", None).is_err());
    assert!(!format!("{feed:?}").contains("feed-token"));
}

/// REQ: DSC-918 - the API: no sign-in is 401; with the development token a POST stores records,
/// refuses `outbound` and `echo_of` with 422 when nothing else was accepted, and the status shows
/// the counts; the file import takes a CSV.
#[tokio::test]
async fn dsc_918_the_api_takes_observations_and_refuses_outbound() {
    let (_d, db) = db();
    let tok = "dev-token-0123456789";
    let app = crate::api::App {
        db: std::sync::Arc::new(db),
        dev_token: Some(tok.into()),
        dev_operator_token: None,
        max_disk_mib: 1024,
        signin: None,
        settings: std::sync::Arc::default(),
        feed: None,
    };
    let addr = serve(crate::api::router(app)).await;
    let ext = rec(
        "external_cmms",
        "asset-1",
        T0,
        T0 * 1000,
        "pump",
        &mac_of(9),
    );
    let body = json_of(&ext).to_string();
    assert_eq!(http(addr, "GET", "/healthz", None, "").await.0, 200);
    assert_eq!(
        http(addr, "POST", "/api/v1/observations", None, &body)
            .await
            .0,
        401
    );
    assert_eq!(
        http(
            addr,
            "POST",
            "/api/v1/observations",
            Some("wrong-wrong-wrong-1"),
            &body
        )
        .await
        .0,
        401
    );
    let (st, v) = http(addr, "POST", "/api/v1/observations", Some(tok), &body).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["accepted"], 1);
    let mut bad = json_of(&ext);
    bad["outbound"] = json!({"a": 1});
    let (st, v) = http(
        addr,
        "POST",
        "/api/v1/observations",
        Some(tok),
        &bad.to_string(),
    )
    .await;
    assert_eq!(st, 422);
    assert_eq!(v["refused"][0]["field"], "outbound");
    let (st, v) = http(addr, "POST", "/api/v1/observations", Some(tok), "not json").await;
    assert_eq!(st, 422, "{v}");
    let (st, v) = http(addr, "GET", "/api/v1/status", Some(tok), "").await;
    assert_eq!(st, 200);
    assert_eq!(
        (v["source_records"].as_i64(), v["cis"].as_i64()),
        (Some(1), Some(1))
    );
    assert_eq!(v["schemas_read"][0], "wrendns.observation/1");
    let (st, v) = http(
        addr,
        "POST",
        "/api/v1/import?format=csv&source=import&instance=plant&map=record_id:id,name:n,mac:m",
        Some(tok),
        "id,n,m\nr1,a,aa:bb:cc:00:00:07\nr2,b,\n",
    )
    .await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(
        (
            v["accepted"].as_i64(),
            v["summary"]["minted"].as_i64(),
            v["summary"]["unlinked"].as_i64()
        ),
        (Some(2), Some(1), Some(1))
    );
}

/// REQ: DSC-918, ADR-1118 note (e) - the development-only sign-in is refused by a release build.
#[test]
fn dsc_918_dev_signin_is_refused_in_a_release_build() {
    use crate::config::{Config, dev_signin_allowed};
    assert!(dev_signin_allowed(false));
    assert!(!dev_signin_allowed(true));
    let none = |_: &str| None;
    let args: Vec<String> = ["--dev-token", "0123456789abcdef"]
        .map(String::from)
        .to_vec();
    assert!(Config::from_args(&args, none, false).is_ok());
    let e = Config::from_args(&args, none, true).unwrap_err();
    assert!(e.contains("dev-signin"), "{e}");
    // The environment is no way round it.
    let env = |k: &str| (k == "WRENDNS_CMDB_DEV_TOKEN").then(|| "0123456789abcdef".to_owned());
    assert!(Config::from_args(&[], env, true).is_err());
    // Without a token a release build starts (and answers every call 401).
    assert!(Config::from_args(&[], none, true).is_ok());
    // The token is at least 16 characters, and never in the debug output.
    assert!(Config::from_args(&["--dev-token".into(), "short".into()], none, false).is_err());
    let c = Config::from_args(&args, none, false).unwrap();
    assert!(!format!("{c:?}").contains("0123456789abcdef"));
}

// -- the review fixes ------------------------------------------------------------------------------

/// REQ: DSC-918 (review H1) - a snapshot after compaction sends the old full again; it must not
/// make a second row that compaction would turn into a run replacing the first one.
#[test]
fn dsc_918_a_snapshot_after_compaction_keeps_the_history() {
    let (_d, db) = db();
    let make = |w: i64, name: &str| {
        rec(
            "unifi",
            "client-0",
            T0 + w * HOUR,
            (T0 + w * HOUR + 3) * 1000,
            name,
            &mac_of(1),
        )
    };
    for w in 0..6 {
        let o = make(w, "same");
        put(&db, o.observed_at, Channel::Feed, vec![json_of(&o)]);
    }
    db.write(|tx| store::compact(tx, T0 + 10 * HOUR)).unwrap();
    let runs = |db: &Db| {
        (
            count(db, "SELECT COUNT(*) FROM obs_run"),
            count(db, "SELECT SUM(count) FROM obs_run"),
            count(db, "SELECT COUNT(*) FROM obs_window"),
        )
    };
    assert_eq!(runs(&db), (1, 6, 0));
    // The snapshot sends the record's first full again: the same observation, in a covered window.
    let again = make(0, "same");
    let (s, _) = put(&db, again.observed_at, Channel::Feed, vec![json_of(&again)]);
    assert_eq!((s.duplicate, s.stored), (1, 0));
    // A different body for a covered window is history too, and does not change it.
    let other = make(2, "other");
    let (s, _) = put(&db, other.observed_at, Channel::Feed, vec![json_of(&other)]);
    assert_eq!((s.stale, s.stored), (1, 0));
    assert_eq!(runs(&db), (1, 6, 0));
    db.write(|tx| store::compact(tx, T0 + 20 * HOUR)).unwrap();
    assert_eq!(runs(&db), (1, 6, 0), "the history is intact");
    // A compaction that finds a covered row in the window table (as an older build could have
    // left) drops it and never replaces the run.
    db.write(|tx| {
        tx.c.execute(
            "INSERT INTO obs_window (obs_id, rid, window, kind, body, outbound, observed_at, ingested_at)
             SELECT randomblob(16), rid, first_window, 0, body, 0, 1, 1 FROM obs_run",
            [],
        )?;
        store::compact(tx, T0 + 20 * HOUR)
    })
    .unwrap();
    assert_eq!(runs(&db), (1, 6, 0));
}

/// REQ: DSC-918 (review H2, M4) - a full record's claimed body hash is checked, the window must
/// start at or before the observation and at most a day before it, and the same observation under
/// another window is the same observation.
#[test]
fn dsc_918_a_wrong_hash_or_window_is_refused() {
    let (_d, db) = db();
    let mut a = json_of(&rec(
        "external_x",
        "client-0",
        T0,
        T0 * 1000,
        "a",
        &mac_of(1),
    ));
    let b = json_of(&rec(
        "external_x",
        "client-1",
        T0,
        T0 * 1000,
        "b",
        &mac_of(2),
    ));
    a["body_hash"] = b["body_hash"].clone();
    let late = {
        let mut v = json_of(&rec(
            "external_x",
            "client-2",
            T0,
            T0 * 1000,
            "c",
            &mac_of(3),
        ));
        v["window"] = json!(T0 + HOUR);
        v
    };
    let old = {
        let mut v = json_of(&rec(
            "external_x",
            "client-3",
            T0,
            T0 * 1000,
            "d",
            &mac_of(4),
        ));
        v["window"] = json!(T0 - 2 * 86_400);
        v
    };
    let (s, refused) = put(&db, T0 * 1000, Channel::Post, vec![a, late, old, b]);
    assert_eq!(s.stored, 1);
    let fields: Vec<&str> = refused.iter().map(|r| r.field.as_str()).collect();
    assert_eq!(fields, ["body_hash", "window", "window"]);
    // The same observation (same obs_id) under another valid window: a duplicate, not an error.
    let first = rec("unifi", "client-5", T0, (T0 + 600) * 1000, "e", &mac_of(5));
    let mut moved = json_of(&first);
    moved["window"] = json!(T0 - HOUR);
    let (s1, _) = put(&db, T0 * 1000, Channel::Feed, vec![json_of(&first)]);
    let (s2, r2) = put(&db, T0 * 1000, Channel::Feed, vec![moved]);
    assert_eq!((s1.stored, s2.duplicate, r2.len()), (1, 1, 0));
}

/// REQ: DSC-920 (review M1) - observations dropped by retention take no CI or crosswalk row with
/// them: a rebuild puts them back from the decision log, so a replayed merge still finds its CIs.
#[test]
fn dsc_920_rebuild_keeps_cis_whose_observations_were_dropped() {
    let (_d, db) = db();
    let now = (T0 + 5) * 1000;
    put(&db, now, Channel::Feed, hosts(T0, now, ""));
    let uids: Vec<String> = db
        .read(|tx| {
            let mut st =
                tx.c.prepare("SELECT uid FROM xwalk ORDER BY source_record_id")?;
            Ok(st
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?)
        })
        .unwrap();
    db.write(|tx| Ok(identity::merge(tx, &uids[0], &uids[1], "t", now)?.unwrap()))
        .unwrap();
    // 401 days on, every run is gone.
    db.write(|tx| store::maintain(tx, now + 401 * DAY * 1000, 0))
        .unwrap();
    assert_eq!(count(&db, "SELECT COUNT(*) FROM obs_run"), 0);
    let before = rebuild::identity_dump(&db).unwrap();
    assert_eq!(before.iter().filter(|l| l.starts_with("x|")).count(), 12);
    rebuild::rebuild(&db, now).unwrap();
    assert_eq!(rebuild::identity_dump(&db).unwrap(), before);
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM ci WHERE state = 'active'"),
        11
    );
}

/// REQ: DSC-920 (review M2, M3) - a record the sweep marked gone stays gone through a rebuild;
/// one a later snapshot carries is present again, crosswalk row and all.
#[tokio::test]
async fn dsc_920_rebuild_keeps_what_the_sweep_decided() {
    let (_d, db) = db();
    let node = FakeNode::new();
    node.st.lock().unwrap().present = (0..4).map(|i| node_rec(i, T0, "n")).collect();
    pull::pull_once(&db, &node, "node-a", T0 * 1000)
        .await
        .unwrap();
    let gone = node.st.lock().unwrap().present.remove(0);
    for (k, epoch) in [(1, "00000000000000bb"), (2, "00000000000000cc")] {
        node.st.lock().unwrap().epoch = epoch.into();
        pull::pull_once(&db, &node, "node-a", (T0 + k * HOUR) * 1000)
            .await
            .unwrap();
    }
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM xwalk WHERE state = 'gone'"),
        1
    );
    let before = rebuild::identity_dump(&db).unwrap();
    assert!(
        before
            .iter()
            .any(|l| l.starts_with("x|") && l.ends_with("|gone"))
    );
    rebuild::rebuild(&db, T0 * 1000).unwrap();
    assert_eq!(rebuild::identity_dump(&db).unwrap(), before);
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM source_record WHERE state = 'gone'"
        ),
        1
    );
    // The node carries it again (the same observation): present, and active in the crosswalk.
    node.st.lock().unwrap().present.insert(0, gone);
    node.st.lock().unwrap().epoch = "00000000000000dd".into();
    pull::pull_once(&db, &node, "node-a", (T0 + 3 * HOUR) * 1000)
        .await
        .unwrap();
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM source_record WHERE state = 'gone'"
        ),
        0
    );
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM xwalk WHERE state = 'gone'"),
        0
    );
}

/// REQ: DSC-918 (review M3) - pages of one snapshot from two producers are not one snapshot: it
/// is abandoned, nothing is swept, and the cursor does not move.
#[tokio::test]
async fn dsc_918_a_snapshot_across_two_epochs_is_not_swept() {
    struct Failover;
    impl Feed for Failover {
        async fn page(&self, _: Option<&str>) -> Result<Page, FeedError> {
            Err(FeedError::SnapshotRequired)
        }
        async fn snapshot(&self, after: Option<&str>) -> Result<SnapPage, FeedError> {
            let first = after.is_none();
            Ok(SnapPage {
                producer: if first { "node-a" } else { "node-b" }.into(),
                epoch: if first {
                    "00000000000000aa"
                } else {
                    "00000000000000bb"
                }
                .into(),
                cursor: "00000000000000aa.1".into(),
                next: first.then(|| "1".to_owned()),
                items: vec![node_rec(if first { 1 } else { 2 }, T0, "n")],
            })
        }
    }
    let (_d, db) = db();
    // A record an earlier snapshot made, which this half-snapshot does not carry.
    let now = T0 * 1000;
    db.write(|tx| {
        let mut b = Batch::start(tx, "node-a", now, 0)?;
        ingest::ingest_values(tx, &mut b, vec![node_rec(7, T0, "old")], Channel::Feed)
    })
    .unwrap();
    db.write(|tx| {
        tx.c.execute("UPDATE source_record SET miss = 1", [])
            .map_err(Into::into)
    })
    .unwrap();
    let e = pull::pull_once(&db, &Failover, "node-a", now)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("changed"), "{e}");
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM source_record WHERE state = 'gone'"
        ),
        0
    );
    assert_eq!(
        count(
            &db,
            "SELECT miss FROM source_record WHERE source_record_id = 'client-7'"
        ),
        1
    );
    assert_eq!(pull::cursor(&db).unwrap(), None);
}

/// REQ: DSC-918 (review L1) - a body that stays missing after a snapshot does not make a snapshot
/// every tick, and a `seen` that carries `outbound` asks for none.
#[tokio::test]
async fn dsc_918_a_missing_body_does_not_loop_snapshots() {
    let (_d, db) = db();
    let node = FakeNode::new();
    node.st.lock().unwrap().present = vec![node_rec(1, T0, "n")];
    let mut ghost = rec("unifi", "ghost", T0, T0 * 1000, "g", &mac_of(9));
    ghost.kind = Kind::Seen;
    node.push(json_of(&ghost));
    // The first round: no cursor, so a snapshot.
    pull::pull_once(&db, &node, "node-a", T0 * 1000)
        .await
        .unwrap();
    let served = |n: &FakeNode| n.st.lock().unwrap().snapshots_served;
    assert_eq!(served(&node), 1);
    // The `seen` of a body that no snapshot brings: one snapshot, then ten minutes without.
    node.push(json_of(&ghost));
    pull::pull_once(&db, &node, "node-a", (T0 + 60) * 1000)
        .await
        .unwrap();
    assert_eq!(served(&node), 2);
    node.push(json_of(&ghost));
    pull::pull_once(&db, &node, "node-a", (T0 + 120) * 1000)
        .await
        .unwrap();
    node.push(json_of(&ghost));
    pull::pull_once(&db, &node, "node-a", (T0 + 180) * 1000)
        .await
        .unwrap();
    assert_eq!(served(&node), 2, "no snapshot while the backoff lasts");
    node.push(json_of(&ghost));
    pull::pull_once(&db, &node, "node-a", (T0 + 700) * 1000)
        .await
        .unwrap();
    assert_eq!(served(&node), 3, "and one more once it is over");
    // A `seen` with `outbound` has no body to look for.
    let mut out = rec("unifi", "client-1", T0, (T0 + 10) * 1000, "n", &mac_of(1));
    out.kind = Kind::Seen;
    let mut v = json_of(&out);
    v["outbound"] = json!({"a": 1});
    let (s, _) = put(&db, T0 * 1000, Channel::Feed, vec![v]);
    assert_eq!((s.unknown_body, s.stale), (0, 1));
}

/// REQ: DSC-920 (review L2) - only the newest observation of a record sets its crosswalk state: a
/// late, older one does not bring a gone record back.
#[test]
fn dsc_920_a_late_old_observation_does_not_flip_the_crosswalk() {
    let (_d, db) = db();
    let at = |w: i64| (T0 + w * HOUR + 5) * 1000;
    let full = |w: i64| rec("unifi", "client-0", T0 + w * HOUR, at(w), "n", &mac_of(1));
    put(&db, at(0), Channel::Feed, vec![json_of(&full(0))]);
    let mut gone = full(2);
    gone.kind = Kind::Gone;
    put(&db, at(2), Channel::Feed, vec![json_of(&gone)]);
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM xwalk WHERE state = 'gone'"),
        1
    );
    put(&db, at(3), Channel::Feed, vec![json_of(&full(1))]);
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM xwalk WHERE state = 'gone'"),
        1
    );
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM source_record WHERE state = 'gone'"
        ),
        1
    );
}

/// REQ: DSC-918 (review L3) - outbound rows go after 400 days, with their bodies.
#[test]
fn dsc_918_outbound_rows_have_retention() {
    let (_d, db) = db();
    let base = rec("unifi", "client-0", T0, (T0 + 1) * 1000, "n", &mac_of(1));
    let now = (T0 + 5) * 1000;
    put(&db, now, Channel::Feed, vec![json_of(&base)]);
    let many: Vec<Value> = (0..20).map(|n| outbound_json(&base, 10 + n, "x")).collect();
    put(&db, now, Channel::Feed, many);
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM obs_window WHERE outbound = 1"),
        20
    );
    // Compaction leaves them; 30 days on they are still kept.
    db.write(|tx| store::maintain(tx, now + 30 * DAY * 1000, 0))
        .unwrap();
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM obs_window WHERE outbound = 1"),
        20
    );
    // 401 days on they are gone, with their bodies.
    db.write(|tx| store::maintain(tx, now + 401 * DAY * 1000, 0))
        .unwrap();
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM obs_window WHERE outbound = 1"),
        0
    );
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM obs_body WHERE key LIKE 'o:%'"),
        0
    );
}

/// REQ: DSC-918 (review L3) - past the cap, with no run left, the oldest outbound rows are taken.
#[test]
fn dsc_918_the_cap_takes_outbound_rows_when_no_run_is_left() {
    let (_d, db) = db();
    let base = rec("unifi", "client-0", T0, (T0 + 1) * 1000, "n", &mac_of(1));
    let now = (T0 + 5) * 1000;
    put(&db, now, Channel::Feed, vec![json_of(&base)]);
    let many: Vec<Value> = (0..64).map(|n| outbound_json(&base, 10 + n, "x")).collect();
    put(&db, now, Channel::Feed, many);
    // Make the bodies big and incompressible, so 64 of them pass a 1 MiB cap.
    db.write(|tx| {
        tx.c.execute(
            "UPDATE obs_body SET body = randomblob(40000) WHERE key LIKE 'o:%'",
            [],
        )?;
        Ok(())
    })
    .unwrap();
    assert!(db.read(|tx| tx.used_bytes()).unwrap() > 1 << 20);
    let m = db
        .write(|tx| store::maintain(tx, now + 30 * DAY * 1000, 1))
        .unwrap();
    assert!(m.cap_hit);
    assert!(db.read(|tx| tx.used_bytes()).unwrap() <= 1 << 20);
    assert!(count(&db, "SELECT COUNT(*) FROM obs_window WHERE outbound = 1") < 64);
}

/// REQ: DSC-918 (review L4) - the sign-in is checked before the body is read, and an oversize
/// body is 413.
#[tokio::test]
async fn dsc_918_the_body_is_read_only_after_the_sign_in() {
    let (_d, db) = db();
    let key = "dev-sign-in-1234567890";
    let app = crate::api::App {
        db: std::sync::Arc::new(db),
        dev_token: Some(key.into()),
        dev_operator_token: None,
        max_disk_mib: 1024,
        signin: None,
        settings: std::sync::Arc::default(),
        feed: None,
    };
    let addr = serve(crate::api::router(app)).await;
    let big = "x".repeat(crate::api::MAX_BODY + 1);
    let (st, _) = http(addr, "POST", "/api/v1/observations", Some(key), &big).await;
    assert_eq!(st, 413);
    let (st, _) = http(addr, "POST", "/api/v1/observations", None, "{}").await;
    assert_eq!(st, 401);
    let (st, v) = http(addr, "GET", "/api/v1/status", Some(key), "").await;
    assert_eq!((st, v["dev_signin"].as_bool()), (200, Some(true)));
}

/// REQ: DSC-918 (review L6) - the name a node's records are kept under is its host: no port, no
/// user information, an IPv6 literal without brackets.
#[test]
fn dsc_918_peer_name_is_the_host() {
    let peer = |u: &str| {
        crate::config::Config::from_args(&["--node-url".into(), u.into()], |_| None, false)
            .unwrap()
            .peer
    };
    assert_eq!(
        peer("https://node-a.example.test:8443/x"),
        "node-a.example.test"
    );
    assert_eq!(peer("https://[2001:db8::1]:8443"), "2001:db8::1");
    assert_eq!(peer("https://[2001:db8::1]"), "2001:db8::1");
    assert_eq!(
        peer("http://someone@node-a.example.test"),
        "node-a.example.test"
    );
}

/// REQ: DSC-918 (review L7) - an unterminated quote is an error, and a record id on two rows is
/// reported.
#[test]
fn dsc_918_csv_unterminated_quote_and_duplicate_ids() {
    assert!(
        crate::import::csv_rows("a,b\n1,\"oops\n2,3\n")
            .unwrap_err()
            .contains("never closed")
    );
    let map = crate::import::ColumnMap::parse("record_id:id,name:n").unwrap();
    let o = crate::import::Options {
        source_system: "import".into(),
        source_instance: "plant".into(),
        window_secs: 3600,
        identity_serials: false,
        now_ms: T0 * 1000,
    };
    let c = crate::import::csv_records("id,n\nr1,a\nr2,b\nr1,c\n", &map, &o).unwrap();
    assert_eq!(c.duplicates, ["r1"]);
    assert_eq!(c.records.len(), 3);
    assert!(crate::import::csv_records("id,n\nr1,\"a\n", &map, &o).is_err());
}

/// REQ: DSC-918 (review M-new) - the claimed hash is refused only on POST and import: a node newer
/// than the companion may hash with fields this build lacks. Its record is kept under the hash
/// computed here, a `seen` that names the node's own hash finds the record's body, and a rebuild
/// reads it back.
#[test]
fn dsc_918_a_hash_this_build_does_not_compute_is_kept_from_a_node() {
    let (_d, db) = db();
    let o = rec("unifi", "client-0", T0, (T0 + 5) * 1000, "n", &mac_of(1));
    let mut full = json_of(&o);
    full["body_hash"] = json!("00ff00ff00ff00ff");
    let (s, refused) = put(&db, T0 * 1000, Channel::Feed, vec![full]);
    assert_eq!((s.stored, refused.len()), (1, 0));
    assert_eq!(
        count(
            &db,
            &format!(
                "SELECT COUNT(*) FROM obs_body WHERE key = '{}'",
                o.body_hash
            )
        ),
        1
    );
    // The same body from the same node, a window later, as a `seen` of the node's hash.
    let mut seen = rec(
        "unifi",
        "client-0",
        T0 + HOUR,
        (T0 + HOUR + 5) * 1000,
        "n",
        &mac_of(1),
    );
    seen.kind = Kind::Seen;
    let mut seen = json_of(&seen);
    seen["body_hash"] = json!("00ff00ff00ff00ff");
    let (s, _) = put(&db, T0 * 1000, Channel::Feed, vec![seen]);
    assert_eq!((s.stored, s.unknown_body), (1, 0));
    // The same wrong hash on the POST route is refused.
    let mut ext = json_of(&rec("external_x", "a", T0, T0 * 1000, "n", &mac_of(2)));
    ext["body_hash"] = json!("00ff00ff00ff00ff");
    assert_eq!(put(&db, T0 * 1000, Channel::Post, vec![ext]).1.len(), 1);
    let before = rebuild::identity_dump(&db).unwrap();
    let rep = rebuild::rebuild(&db, T0 * 1000).unwrap();
    assert_eq!(rep.unreadable, 0);
    assert_eq!(rebuild::identity_dump(&db).unwrap(), before);
}

/// REQ: DSC-918 (recheck of the node-hash fallback) - a `seen` naming a hash no full record
/// mapped (the companion missed the full that changed the body) is an unknown body, so a
/// snapshot is asked for; the record's older body does not stand in for it.
#[test]
fn dsc_918_a_seen_after_a_missed_full_is_an_unknown_body() {
    let (_d, db) = db();
    let o = rec("unifi", "client-0", T0, (T0 + 5) * 1000, "n", &mac_of(1));
    let (s, _) = put(&db, T0 * 1000, Channel::Feed, vec![json_of(&o)]);
    assert_eq!(s.stored, 1);
    // The node changed the body (a full the companion never got), then sends a `seen` of it.
    let mut seen = rec(
        "unifi",
        "client-0",
        T0 + HOUR,
        (T0 + HOUR + 5) * 1000,
        "renamed",
        &mac_of(1),
    );
    seen.kind = Kind::Seen;
    let mut seen = json_of(&seen);
    seen["body_hash"] = json!("0123456789abcdef");
    let (s, _) = put(&db, T0 * 1000, Channel::Feed, vec![seen]);
    assert_eq!((s.stored, s.unknown_body), (0, 1));
}

/// REQ: DSC-918 (review L-new-1) - the disk cap compacts everything but each record's newest
/// window, so a changed observation of the current window still replaces its row.
#[test]
fn dsc_918_the_cap_leaves_the_current_window_alone() {
    let (_d, db) = db();
    let at = |w: i64| (T0 + w * HOUR + 5) * 1000;
    for w in 0..2 {
        let vals: Vec<Value> = (0..40)
            .map(|i| {
                json_of(&rec(
                    "unifi",
                    &format!("c{i}"),
                    T0 + w * HOUR,
                    at(w),
                    "n",
                    &mac_of(i),
                ))
            })
            .collect();
        put(&db, at(w), Channel::Feed, vals);
    }
    db.write(|tx| {
        tx.c.execute("UPDATE obs_body SET body = randomblob(40000)", [])?;
        Ok(())
    })
    .unwrap();
    let m = db
        .write(|tx| store::maintain(tx, at(1) + 60_000, 1))
        .unwrap();
    assert!(m.cap_hit);
    // The newest window of every record is still a row; the older one went into runs.
    assert_eq!(
        count(
            &db,
            &format!(
                "SELECT COUNT(*) FROM obs_window WHERE window = {}",
                T0 + HOUR
            )
        ),
        40
    );
    // A changed observation of that window replaces its row; it is not Stale.
    let changed = rec(
        "unifi",
        "c0",
        T0 + HOUR,
        at(1) + 30_000,
        "renamed",
        &mac_of(0),
    );
    let (s, _) = put(&db, at(1), Channel::Feed, vec![json_of(&changed)]);
    assert_eq!((s.replaced, s.stale), (1, 0));
}

/// REQ: DSC-920 (review L-new-2, L-new-3) - a record whose observations are all gone keeps its
/// identity evidence and its stamped location through a rebuild, and the replay of a run does not
/// move its `last_seen` back.
#[test]
fn dsc_920_rebuild_keeps_the_evidence_and_last_seen_of_a_dropped_record() {
    let (_d, db) = db();
    let at = |w: i64| (T0 + w * HOUR + 7) * 1000;
    for w in 0..6 {
        let mut o = rec("unifi", "client-0", T0 + w * HOUR, at(w), "n", &mac_of(1));
        o.location = Some("main".into());
        o.fqdn = Some("n.example.test".into());
        let o = o.finish().unwrap();
        put(&db, at(w), Channel::Feed, vec![json_of(&o)]);
    }
    // Everything into one run, then the run is past retention: no observation is left.
    db.write(|tx| store::compact(tx, T0 + 10 * HOUR)).unwrap();
    let last_seen = |db: &Db| count(db, "SELECT last_seen FROM source_record");
    assert_eq!(last_seen(&db), at(5));
    let ident = count(&db, "SELECT COUNT(*) FROM ci_ident");
    assert!(ident >= 2);
    rebuild::rebuild(&db, at(5)).unwrap();
    assert_eq!(
        last_seen(&db),
        at(5),
        "the run's synthetic time did not move it back"
    );
    assert_eq!(count(&db, "SELECT COUNT(*) FROM ci_ident"), ident);
    assert_eq!(count(&db, "SELECT last_obs FROM source_record"), at(5));
    // Now with no retained observation at all.
    db.write(|tx| store::maintain(tx, at(5) + 401 * DAY * 1000, 0))
        .unwrap();
    assert_eq!(count(&db, "SELECT COUNT(*) FROM obs_run"), 0);
    rebuild::rebuild(&db, at(5)).unwrap();
    assert_eq!(count(&db, "SELECT COUNT(*) FROM ci_ident"), ident);
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM site_xwalk WHERE method = 'stamped'"
        ),
        1
    );
    assert_eq!(last_seen(&db), at(5));
}
