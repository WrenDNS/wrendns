// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-920 (T31.11b) - the tests of the node's CMDB import and the encrypted backup. The
//! sign-in's are in `tests_11b_signin.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::format_collect
)]

use std::sync::Arc;

use axum::Router;
use axum::routing::get;
use serde_json::{Value, json};
use wrendns_observation::{Kind, Mac, Observation, SourceSystem};

use crate::backup::{self, BackupError};
use crate::ingest::{self, Batch, Channel};
use crate::node_import::{self, ImportError};
use crate::store::Db;

pub(crate) fn db() -> (tempfile::TempDir, Db) {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(&dir.path().join("cmdb.db")).unwrap();
    (dir, db)
}

pub(crate) fn count(db: &Db, sql: &str) -> i64 {
    db.read(|tx| Ok(tx.c.query_row(sql, [], |r| r.get(0))?))
        .unwrap()
}

pub(crate) async fn serve(app: Router) -> std::net::SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            l,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    addr
}

// -- A. the import of a node's CMDB -------------------------------------------------------------------

const CI_A: &str = "ci_0000000000000000000000000000000a";
const CI_B: &str = "ci_0000000000000000000000000000000b";
const CI_OLD: &str = "ci_00000000000000000000000000000001";

/// The test's read credential for the node's export (made at run time).
fn reader() -> String {
    "r".repeat(24)
}

fn page(lines: &[Value], next: Option<&str>, schema: &str) -> String {
    let mut out =
        json!({"type": "header", "schema": schema, "cmdb_schema": 1, "node": "node-a"}).to_string();
    out.push('\n');
    for l in lines {
        out.push_str(&l.to_string());
        out.push('\n');
    }
    out.push_str(&json!({"type": "end", "next": next, "lines": lines.len()}).to_string());
    out.push('\n');
    out
}

fn rec_ref(id: &str) -> Value {
    json!({"source_system": "unifi", "source_instance": "c1/gw#devices", "source_record_id": id})
}

fn record(ci: &str, id: &str, first: i64, last: i64) -> Value {
    let mut r = json!({"type": "record", "ci": ci, "first_seen": first, "last_seen": last});
    r.as_object_mut()
        .unwrap()
        .extend(rec_ref(id).as_object().unwrap().clone());
    r
}

/// A two-page export: two CIs with keys, three records, a pin of each record kind and another
/// pin, an alias and a port alias.
fn export_pages(schema: &str) -> Vec<String> {
    vec![
        page(
            &[
                json!({"type": "ci", "id": CI_A, "ty": "device", "kind": "phone", "name": "alice-phone", "parent": null, "first_seen": 900}),
                json!({"type": "ci", "id": CI_B, "ty": "device", "kind": null, "name": "printer", "first_seen": 900}),
                json!({"type": "key", "ci": CI_A, "kind": "mac", "value": "020000000001"}),
                json!({"type": "key", "ci": CI_B, "kind": "serial", "value": "SN123"}),
                record(CI_A, "client:aa", 1000, 2000),
                record(CI_B, "client:bb", 1000, 3000),
            ],
            Some("p2"),
            schema,
        ),
        page(
            &[
                record(CI_A, "client:cc", 1500, 2500),
                json!({"type": "pin", "kind": "rec_device", "a": "unifi\u{241f}c1/gw#devices\u{241f}client:cc", "b": CI_B, "at": 1700, "by": "alice", "reason": "same box", "record": rec_ref("client:cc")}),
                json!({"type": "pin", "kind": "rec_never", "a": "unifi\u{241f}c1/gw#devices\u{241f}client:aa", "b": CI_B, "at": 1800, "by": "alice", "reason": "", "record": rec_ref("client:aa")}),
                json!({"type": "pin", "kind": "nic_device", "a": "020000000001", "b": CI_A, "at": 1900, "by": "bob", "reason": ""}),
                json!({"type": "alias", "old": CI_OLD, "new": CI_A, "until": 99_999}),
                json!({"type": "port_alias", "device": CI_B, "source": "snmp", "raw": "Gi0/1", "port": "if1", "learned": true}),
            ],
            None,
            schema,
        ),
    ]
}

/// A node that answers `/api/v1/cmdb/export` with the pages, by `after`.
async fn export_node(pages: Vec<String>) -> std::net::SocketAddr {
    let pages = Arc::new(pages);
    let app = Router::new().route(
        node_import::ROUTE,
        get(
            move |axum::extract::Query(q): axum::extract::Query<
                std::collections::HashMap<String, String>,
            >,
                  h: axum::http::HeaderMap| {
                let pages = pages.clone();
                async move {
                    let want = format!("Bearer {}", reader());
                    if h.get("authorization").and_then(|v| v.to_str().ok()) != Some(want.as_str()) {
                        return (axum::http::StatusCode::UNAUTHORIZED, String::new());
                    }
                    let i = match q.get("after").map(String::as_str) {
                        None => 0,
                        Some("p2") => 1,
                        Some(_) => return (axum::http::StatusCode::BAD_REQUEST, String::new()),
                    };
                    (axum::http::StatusCode::OK, pages[i].clone())
                }
            },
        ),
    );
    serve(app).await
}

fn identity(db: &Db) -> Vec<String> {
    crate::rebuild::identity_dump(db).unwrap()
}

fn feed(addr: std::net::SocketAddr, cred: &str) -> crate::client::HttpFeed {
    crate::client::HttpFeed::new(&format!("http://{addr}"), cred, None).unwrap()
}

/// REQ: DSC-920 (T31.11 criterion 3) - the node's CI ids become uids, its records' keys become
/// crosswalk rows with `migrated`, its pins become decisions and its aliases permanent aliases;
/// a second run changes nothing; a rebuild keeps all of it.
#[tokio::test]
async fn dsc_920_node_import_maps_ids_keys_pins_and_aliases() {
    let (_d, db) = db();
    let addr = export_node(export_pages(node_import::SCHEMA)).await;
    let feed = feed(addr, &reader());
    let r = node_import::import(&db, &feed, 5_000).await.unwrap();
    assert_eq!(
        (r.pages, r.cis, r.crosswalk_rows, r.aliases, r.conflicts),
        (2, 2, 3, 1, 0)
    );
    // CI ids verbatim, with their type, kind, name and identity values.
    assert_eq!(
        count(
            &db,
            &format!(
                "SELECT COUNT(*) FROM ci WHERE uid = '{CI_A}' AND category = 'device' AND class = 'phone' AND name = 'alice-phone'"
            )
        ),
        1
    );
    assert_eq!(
        count(
            &db,
            &format!(
                "SELECT COUNT(*) FROM ci_ident WHERE uid = '{CI_A}' AND kind = 'mac' AND value = '020000000001'"
            )
        ),
        1
    );
    // Every record a crosswalk row with `migrated`; the pinned record on the pin's CI.
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM xwalk WHERE method = 'migrated'"),
        3
    );
    assert_eq!(
        count(
            &db,
            &format!(
                "SELECT COUNT(*) FROM xwalk WHERE source_record_id = 'client:cc' AND uid = '{CI_B}'"
            )
        ),
        1
    );
    // Pins as decisions.
    assert_eq!(
        count(
            &db,
            &format!(
                "SELECT COUNT(*) FROM decision WHERE kind = 'link' AND uid = '{CI_B}' AND source_record_id = 'client:cc' AND method = 'migrated'"
            )
        ),
        1
    );
    assert_eq!(
        count(
            &db,
            &format!(
                "SELECT COUNT(*) FROM decision WHERE kind = 'unlink' AND uid = '{CI_B}' AND source_record_id = 'client:aa'"
            )
        ),
        1
    );
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM decision WHERE kind = 'pin' AND detail LIKE '%nic_device%'"
        ),
        1
    );
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM decision WHERE kind = 'port_alias'"
        ),
        1
    );
    // The alias is permanent, and reads of the old uid answer the new one.
    assert_eq!(
        count(
            &db,
            &format!(
                "SELECT COUNT(*) FROM ci_alias WHERE alias = '{CI_OLD}' AND uid = '{CI_A}' AND reverted = 0"
            )
        ),
        1
    );
    let resolved = db.read(|tx| crate::identity::resolve(tx, CI_OLD)).unwrap();
    assert_eq!(resolved, CI_A);
    // A second run changes nothing.
    let before = identity(&db);
    let decisions = count(&db, "SELECT COUNT(*) FROM decision");
    let again = node_import::import(&db, &feed, 6_000).await.unwrap();
    assert_eq!(
        (
            again.cis,
            again.crosswalk_rows,
            again.decisions,
            again.aliases,
            again.idents
        ),
        (0, 0, 0, 0, 0)
    );
    assert_eq!(identity(&db), before, "a second run changes nothing");
    assert_eq!(count(&db, "SELECT COUNT(*) FROM decision"), decisions);
    // A rebuild keeps what the import wrote.
    let rep = crate::rebuild::rebuild(&db, 7_000).unwrap();
    assert_eq!(rep.crosswalk_rows, 3);
    assert_eq!(
        identity(&db),
        before,
        "a rebuild keeps what the import wrote"
    );
    assert_eq!(
        count(
            &db,
            &format!(
                "SELECT COUNT(*) FROM ci WHERE uid = '{CI_A}' AND class = 'phone' AND name = 'alice-phone'"
            )
        ),
        1
    );
    assert_eq!(
        count(
            &db,
            &format!("SELECT COUNT(*) FROM ci_ident WHERE uid = '{CI_B}' AND kind = 'serial'")
        ),
        1
    );
}

/// REQ: DSC-920 (T31.11 criterion 3) - an export of another format is refused before anything
/// is written, on the first page or a later one; a line type the format does not have is refused.
#[tokio::test]
async fn dsc_920_node_import_refuses_a_schema_mismatch() {
    let (_d, db) = db();
    let addr = export_node(export_pages("wrendns.cmdb-export/2")).await;
    let e = node_import::import(&db, &feed(addr, &reader()), 5_000)
        .await
        .unwrap_err();
    assert_eq!(e, ImportError::Schema("wrendns.cmdb-export/2".into()));
    assert!(e.to_string().contains("nothing was imported"));
    // The second page in another format: still nothing written.
    let mut pages = export_pages(node_import::SCHEMA);
    pages[1] = pages[1].replace(node_import::SCHEMA, "wrendns.cmdb-export/9");
    let addr = export_node(pages).await;
    assert!(matches!(
        node_import::import(&db, &feed(addr, &reader()), 5_000).await,
        Err(ImportError::Schema(_))
    ));
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM ci")
            + count(&db, "SELECT COUNT(*) FROM decision")
            + count(&db, "SELECT COUNT(*) FROM xwalk"),
        0
    );
    // A node that refuses the credential: a refusal, not a failure.
    let addr = export_node(export_pages(node_import::SCHEMA)).await;
    assert!(matches!(
        node_import::import(&db, &feed(addr, &"w".repeat(24)), 5_000).await,
        Err(ImportError::Refused { status: 401, .. })
    ));
    // A line type the format does not carry.
    let text = page(
        &[json!({"type": "macd", "id": 1})],
        None,
        node_import::SCHEMA,
    );
    let e = node_import::from_text(&text).unwrap_err();
    assert!(e.to_string().contains("`macd`"), "{e}");
    // A page without its end line, and a bad uid.
    assert!(node_import::from_text(text.lines().next().unwrap()).is_err());
    let bad = page(
        &[json!({"type": "ci", "id": "dev_1", "ty": "device"})],
        None,
        node_import::SCHEMA,
    );
    assert!(node_import::from_text(&bad).is_err());
}

/// REQ: DSC-920 - a saved export (the pages one after another) imports the same; a record the
/// companion already links to another CI is a conflict, left alone.
#[test]
fn dsc_920_node_import_from_a_file_and_conflicts() {
    let (_d, db) = db();
    // The companion minted its own CI for client:bb before the import.
    db.write(|tx| {
        tx.c.execute(
            "INSERT INTO xwalk (uid, source_system, source_instance, source_record_id, method, first_seen, last_seen)
             VALUES ('ci_ffffffffffffffffffffffffffffffff', 'unifi', 'c1/gw#devices', 'client:bb', 'minted', 1, 1)",
            [],
        )?;
        Ok(())
    })
    .unwrap();
    let text = export_pages(node_import::SCHEMA).concat();
    let ex = node_import::from_text(&text).unwrap();
    let r = node_import::apply(&db, &ex, 5_000).unwrap();
    assert_eq!((r.conflicts, r.crosswalk_rows), (1, 2));
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM xwalk WHERE source_record_id = 'client:bb' AND method = 'minted'"
        ),
        1
    );
}

// -- B. the encrypted backup ---------------------------------------------------------------------------

const PASS: &str = "correct horse battery staple";
const MARKER: &str = "PLAINTEXT-MARKER-alice-living-room-tv";

fn observation(record: &str, i: u8) -> Value {
    let mut o = Observation::new(
        SourceSystem::new("unifi").unwrap(),
        "node-a/site1",
        "node-a",
        record,
        1_800_000_000_000,
        1_800_000_000,
        Kind::Full,
    );
    o.name = Some(format!("{MARKER}-{i}"));
    o.macs = vec![Mac::normalise(&format!("02:00:00:00:00:{i:02x}")).unwrap()];
    serde_json::to_value(o.finish().unwrap()).unwrap()
}

fn ingest_all(db: &Db, now_ms: i64) {
    let vals: Vec<Value> = (1..=6)
        .map(|i| observation(&format!("client-{i}"), i))
        .collect();
    db.write(|tx| {
        let mut b = Batch::start(tx, "node-a", now_ms, 0)?;
        ingest::ingest_values(tx, &mut b, vals, Channel::Feed)
    })
    .unwrap();
}

/// A store with observations, minted CIs, a merge and the import of a node's CMDB.
fn filled() -> (tempfile::TempDir, Db) {
    let (d, db) = db();
    ingest_all(&db, 1_800_000_000_000);
    let uids: Vec<String> = db
        .read(|tx| {
            let mut st = tx.c.prepare("SELECT uid FROM ci ORDER BY uid")?;
            let v = st
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            Ok(v)
        })
        .unwrap();
    db.write(|tx| {
        crate::identity::merge(tx, &uids[0], &uids[1], MARKER, 1_800_000_100_000)?.unwrap();
        Ok(())
    })
    .unwrap();
    let ex = node_import::from_text(&export_pages(node_import::SCHEMA).concat()).unwrap();
    node_import::apply(&db, &ex, 1_800_000_200_000).unwrap();
    (d, db)
}

/// REQ: DSC-920 (T31.11 criterion 6) - a backup with and without observations restores the same
/// identity (every crosswalk row, alias and CI) into an empty store.
#[test]
fn dsc_920_backup_round_trip() {
    let (_d, src) = filled();
    let want = identity(&src);
    for with in [true, false] {
        let (bytes, counts) = backup::create(&src, PASS, with, 1_800_000_300_000).unwrap();
        assert_eq!(counts.with_observations, with);
        let (_d2, dst) = db();
        let got = backup::restore(&dst, &bytes, PASS, false, 1_800_000_400_000).unwrap();
        assert_eq!(got.with_observations, with);
        for t in ["decision", "ci_alias"] {
            assert_eq!(
                count(&dst, &format!("SELECT COUNT(*) FROM {t}")),
                count(&src, &format!("SELECT COUNT(*) FROM {t}")),
                "{t}"
            );
        }
        if with {
            assert_eq!(
                identity(&dst),
                want,
                "with observations everything comes back"
            );
            assert_eq!(
                count(&dst, "SELECT COUNT(*) FROM obs_body"),
                count(&src, "SELECT COUNT(*) FROM obs_body")
            );
        } else {
            // Without observations: the authored part (the import's rows, the aliases) is back,
            // the pull cursor is empty so the next pull takes a snapshot, and the minted rows
            // come back with their uids from the decision log when it arrives.
            assert_eq!(count(&dst, "SELECT COUNT(*) FROM obs_body"), 0);
            assert_eq!(
                count(&dst, "SELECT COUNT(*) FROM xwalk WHERE method = 'migrated'"),
                3
            );
            assert_eq!(
                count(&dst, "SELECT COUNT(*) FROM meta WHERE key = 'pull.cursor'"),
                0
            );
            ingest_all(&dst, 1_800_000_500_000);
            crate::rebuild::rebuild(&dst, 1_800_000_600_000).unwrap();
            assert_eq!(
                identity(&dst),
                want,
                "the snapshot gives back the same uids"
            );
        }
        // A second restore into the now full store needs --force.
        let e = backup::restore(&dst, &bytes, PASS, false, 1_800_000_700_000).unwrap_err();
        assert!(e.to_string().contains("not empty"), "{e}");
        backup::restore(&dst, &bytes, PASS, true, 1_800_000_700_000).unwrap();
    }
}

/// REQ: DSC-920 (T31.11 criterion 6) - a wrong passphrase fails cleanly and writes nothing.
#[test]
fn dsc_920_backup_wrong_passphrase_fails_cleanly() {
    let (_d, src) = filled();
    let (bytes, _) = backup::create(&src, PASS, true, 1).unwrap();
    let (_d2, dst) = db();
    let e = backup::restore(&dst, &bytes, "another passphrase!", false, 2).unwrap_err();
    assert_eq!(e, BackupError::Wrong);
    assert_eq!(e.to_string(), backup::WRONG);
    assert_eq!(
        count(&dst, "SELECT COUNT(*) FROM decision") + count(&dst, "SELECT COUNT(*) FROM ci"),
        0
    );
    // A short passphrase is refused when the backup is made.
    assert!(backup::create(&src, "short", false, 1).is_err());
}

/// REQ: DSC-920 (T31.11 criterion 6) - a changed byte anywhere (the ciphertext, the tag, the
/// header) or a cut file fails, and nothing is written.
#[test]
fn dsc_920_backup_tampered_file_fails() {
    let (_d, src) = filled();
    let (bytes, _) = backup::create(&src, PASS, false, 1).unwrap();
    let (_h, at) = backup::header_of(&bytes).unwrap();
    let (_d2, dst) = db();
    for i in [at, at + 10, bytes.len() - 1] {
        let mut b = bytes.clone();
        b[i] ^= 0x01;
        assert_eq!(
            backup::restore(&dst, &b, PASS, false, 2).unwrap_err(),
            BackupError::Wrong,
            "byte {i}"
        );
    }
    // The header claims observations: it is authenticated, so the change is caught.
    let head = String::from_utf8_lossy(&bytes[..at])
        .replace("\"with_observations\":false", "\"with_observations\":true ");
    let mut b = head.into_bytes();
    b.extend_from_slice(&bytes[at..]);
    assert_eq!(
        backup::restore(&dst, &b, PASS, false, 2).unwrap_err(),
        BackupError::Wrong
    );
    // A cost no restore runs is refused before any work.
    let head = String::from_utf8_lossy(&bytes[..at]).replace("\"m_kib\":19456", "\"m_kib\":999999");
    let mut b = head.into_bytes();
    b.extend_from_slice(&bytes[at..]);
    assert!(matches!(
        backup::restore(&dst, &b, PASS, false, 2),
        Err(BackupError::Message(_))
    ));
    assert!(backup::restore(&dst, &bytes[..bytes.len() - 20], PASS, false, 2).is_err());
    assert!(backup::restore(&dst, b"not a backup", PASS, false, 2).is_err());
    assert_eq!(count(&dst, "SELECT COUNT(*) FROM decision"), 0);
}

/// REQ: DSC-920 (T31.11 criterion 6; ADR-1005 section 7) - no plaintext of a known value is in
/// the file, with or without observations; there is no unencrypted form.
#[test]
fn dsc_920_backup_holds_no_plaintext() {
    let (_d, src) = filled();
    for with in [false, true] {
        let (bytes, _) = backup::create(&src, PASS, with, 1).unwrap();
        let hay = String::from_utf8_lossy(&bytes);
        for needle in [MARKER, "alice-phone", "client:aa", CI_A, "020000000001"] {
            assert!(!hay.contains(needle), "{needle} is readable in the backup");
        }
        assert!(hay.starts_with(backup::MAGIC));
    }
}

/// REQ: DSC-920 (T31.11 criterion 6) - a passphrase never comes from an argument; a file, the
/// environment and the terminal do.
#[test]
fn dsc_920_backup_passphrase_sources() {
    let none = |_: &str| None;
    let args = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert!(backup::source_of(&args(&["--passphrase", "x"]), none).is_err());
    assert!(backup::source_of(&args(&["--passphrase=x"]), none).is_err());
    assert_eq!(
        backup::source_of(&args(&["--passphrase-file", "/p"]), none).unwrap(),
        backup::Source::File("/p".into())
    );
    let env = |k: &str| (k == backup::PASSPHRASE_ENV).then(|| PASS.to_owned());
    assert_eq!(backup::source_of(&[], env).unwrap(), backup::Source::Env);
    assert_eq!(
        backup::source_of(&[], none).unwrap(),
        backup::Source::Prompt
    );
    assert_eq!(
        *backup::read_passphrase(&backup::Source::Env, false, env).unwrap(),
        PASS
    );
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("p");
    std::fs::write(&f, format!("{PASS}\nsecond line\n")).unwrap();
    assert_eq!(
        *backup::read_passphrase(&backup::Source::File(f), false, none).unwrap(),
        PASS
    );
    // The file a backup is written to is owner-only, and an existing one needs --force.
    let out = dir.path().join("b.bak");
    backup::write_private(&out, b"x", false).unwrap();
    assert!(backup::write_private(&out, b"y", false).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&out).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

// -- the review's fixes (T31.11b) ---------------------------------------------------------------------

/// An export that carries the old side of an alias as a CI of its own, with a key and a record.
fn aliased_export() -> String {
    page(
        &[
            json!({"type": "ci", "id": CI_A, "ty": "device", "kind": "phone", "name": "alice-phone", "first_seen": 900}),
            json!({"type": "ci", "id": CI_OLD, "ty": "device", "name": "old-phone", "first_seen": 800}),
            json!({"type": "key", "ci": CI_A, "kind": "mac", "value": "020000000001"}),
            json!({"type": "key", "ci": CI_OLD, "kind": "serial", "value": "SN-OLD"}),
            record(CI_A, "client:aa", 1000, 2000),
            record(CI_OLD, "client:old", 800, 900),
            json!({"type": "alias", "old": CI_OLD, "new": CI_A, "until": 99_999}),
        ],
        None,
        node_import::SCHEMA,
    )
}

/// REQ: DSC-920 (design section 2.4) - a second run is idempotent when an exported CI is also the
/// old side of an alias: the rows the alias moved are not put back under the old uid, and the
/// record that moved with them is no conflict.
#[test]
fn dsc_920_node_import_reimport_with_an_aliased_ci_changes_nothing() {
    let (_d, db) = db();
    let ex = node_import::from_text(&aliased_export()).unwrap();
    let r = node_import::apply(&db, &ex, 5_000).unwrap();
    assert_eq!((r.cis, r.aliases), (2, 1));
    assert_eq!(
        count(
            &db,
            &format!("SELECT COUNT(*) FROM ci_ident WHERE uid = '{CI_OLD}'")
        ),
        0,
        "the alias moved the old CI's identity values"
    );
    let before = identity(&db);
    let again = node_import::apply(&db, &ex, 6_000).unwrap();
    assert_eq!(
        (
            again.cis,
            again.idents,
            again.crosswalk_rows,
            again.decisions,
            again.aliases,
            again.conflicts
        ),
        (0, 0, 0, 0, 0, 0)
    );
    assert_eq!(identity(&db), before, "a second run changes nothing");
    crate::rebuild::rebuild(&db, 7_000).unwrap();
    assert_eq!(identity(&db), before, "a rebuild agrees");
}

/// REQ: DSC-920 (design section 2.4) - a re-import of a CI the store already holds writes
/// nothing for it (no new `migrate_ci` decision, no new identity value), so the live store and a
/// rebuild agree.
#[test]
fn dsc_920_node_import_reimport_writes_nothing_for_an_existing_ci() {
    let (_d, db) = db();
    let ex = node_import::from_text(&export_pages(node_import::SCHEMA).concat()).unwrap();
    node_import::apply(&db, &ex, 5_000).unwrap();
    let before = identity(&db);
    let decisions = count(&db, "SELECT COUNT(*) FROM decision");
    // The node renamed CI_A and learned another key for it.
    let changed = export_pages(node_import::SCHEMA)
        .concat()
        .replace("alice-phone", "bob-phone")
        .replace("SN123", "SN999");
    let ex2 = node_import::from_text(&changed).unwrap();
    let r = node_import::apply(&db, &ex2, 6_000).unwrap();
    assert_eq!((r.cis, r.idents, r.decisions), (0, 0, 0));
    assert_eq!(count(&db, "SELECT COUNT(*) FROM decision"), decisions);
    assert_eq!(identity(&db), before);
    crate::rebuild::rebuild(&db, 7_000).unwrap();
    assert_eq!(identity(&db), before, "a rebuild gives back what is live");
    assert_eq!(
        count(
            &db,
            &format!("SELECT COUNT(*) FROM ci WHERE uid = '{CI_A}' AND name = 'alice-phone'")
        ),
        1
    );
}

/// REQ: DSC-920 - an alias onto a CI that is neither in the export nor in the store is left out
/// and counted, like a key, a record or a pin of an unknown CI.
#[test]
fn dsc_920_node_import_skips_an_alias_onto_an_unknown_ci() {
    let (_d, db) = db();
    let text = page(
        &[
            json!({"type": "ci", "id": CI_A, "ty": "device", "first_seen": 900}),
            json!({"type": "alias", "old": CI_OLD, "new": CI_B}),
        ],
        None,
        node_import::SCHEMA,
    );
    let r = node_import::apply(&db, &node_import::from_text(&text).unwrap(), 5_000).unwrap();
    assert_eq!((r.aliases, r.skipped, r.decisions), (0, 1, 1));
    assert_eq!(count(&db, "SELECT COUNT(*) FROM ci_alias"), 0);
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM decision WHERE kind = 'alias'"),
        0
    );
    // An alias onto a CI the store already holds is taken.
    let text = page(
        &[json!({"type": "alias", "old": CI_OLD, "new": CI_A})],
        None,
        node_import::SCHEMA,
    );
    let r = node_import::apply(&db, &node_import::from_text(&text).unwrap(), 6_000).unwrap();
    assert_eq!((r.aliases, r.skipped), (1, 0));
}

/// A source of pages that fails `fail` times, then serves `pages`.
struct Flaky {
    fail: std::sync::Mutex<u32>,
    calls: std::sync::Mutex<u32>,
    pages: Vec<String>,
}

impl node_import::Pages for Flaky {
    #[allow(clippy::unused_async_trait_impl)]
    async fn page(&self, after: Option<&str>) -> Result<String, ImportError> {
        *self.calls.lock().unwrap() += 1;
        if after.is_none() {
            let mut f = self.fail.lock().unwrap();
            if *f > 0 {
                *f -= 1;
                return Err(ImportError::Node("connection refused".into()));
            }
        }
        Ok(match after {
            None => self.pages[0].clone(),
            Some(_) => self.pages[1].clone(),
        })
    }
}

/// REQ: DSC-920 (design section 2.4) - the first start's import is tried again until it
/// succeeds (the pull waits for it), and ends at once when the node has no CMDB (404) or an
/// empty export.
#[tokio::test]
async fn dsc_920_first_import_retries_until_it_succeeds() {
    let (_d, db) = db();
    let src = Flaky {
        fail: std::sync::Mutex::new(2),
        calls: std::sync::Mutex::new(0),
        pages: export_pages(node_import::SCHEMA),
    };
    let r = node_import::first_import(
        &db,
        &src,
        std::time::Duration::ZERO,
        std::time::Duration::ZERO,
    )
    .await;
    let node_import::FirstImport::Imported(r) = r else {
        panic!("{r:?}")
    };
    assert_eq!(r.cis, 2);
    assert_eq!(
        *src.calls.lock().unwrap(),
        4,
        "two failures, then two pages"
    );
    assert!(
        db.read(|tx| tx.meta("node_import.last_ms"))
            .unwrap()
            .is_some()
    );
    // A node without a CMDB answers 404: no retry.
    let app = Router::new().route(
        node_import::ROUTE,
        get(|| async {
            (
                axum::http::StatusCode::NOT_FOUND,
                "{\"code\":\"not_found\"}",
            )
        }),
    );
    let addr = serve(app).await;
    let (_d2, db2) = crate::tests_11b::db();
    let r = node_import::first_import(
        &db2,
        &feed(addr, &reader()),
        std::time::Duration::from_secs(3600),
        std::time::Duration::from_secs(3600),
    )
    .await;
    assert_eq!(r, node_import::FirstImport::NoCmdb);
    // An empty export imports nothing and ends the wait.
    let empty = Flaky {
        fail: std::sync::Mutex::new(0),
        calls: std::sync::Mutex::new(0),
        pages: vec![page(&[], None, node_import::SCHEMA)],
    };
    let r = node_import::first_import(
        &db2,
        &empty,
        std::time::Duration::from_secs(3600),
        std::time::Duration::from_secs(3600),
    )
    .await;
    assert!(matches!(r, node_import::FirstImport::Imported(ref i) if i.lines == 0));
}

/// REQ: DSC-920 (T31.11 criterion 6) - a backup made by a newer schema is refused, and nothing is
/// written.
#[test]
fn dsc_920_backup_from_a_newer_schema_is_refused() {
    let (_d, src) = filled();
    let schema: i64 = src
        .read(|tx| tx.meta("schema"))
        .unwrap()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    src.write(|tx| tx.set_meta("schema", &(schema + 1).to_string()))
        .unwrap();
    let (bytes, _) = backup::create(&src, PASS, false, 1).unwrap();
    let (_d2, dst) = db();
    let e = backup::restore(&dst, &bytes, PASS, false, 2).unwrap_err();
    assert!(e.to_string().contains("newer"), "{e}");
    assert_eq!(count(&dst, "SELECT COUNT(*) FROM decision"), 0);
}

/// The plaintext with a row added right after the `meta` table's line.
fn with_meta_row(text: &str, row: &str) -> String {
    let mut out = String::new();
    let mut added = false;
    for l in text.lines() {
        out.push_str(l);
        out.push('\n');
        if !added && l.starts_with('{') && l.contains("\"table\":\"meta\"") {
            out.push_str(row);
            out.push('\n');
            added = true;
        }
    }
    assert!(added, "the plaintext has a meta table");
    out
}

/// REQ: DSC-920 (T31.11 criterion 6) - with --force into a store that holds data, a wrong
/// passphrase, a changed byte or a refused content leaves the store as it was.
#[test]
fn dsc_920_backup_force_into_a_full_store_keeps_it_on_failure() {
    let (_d, src) = filled();
    let (bytes, _) = backup::create(&src, PASS, true, 1).unwrap();
    let (_d2, dst) = filled();
    let before = identity(&dst);
    let decisions = count(&dst, "SELECT COUNT(*) FROM decision");
    assert_eq!(
        backup::restore(&dst, &bytes, "another passphrase!", true, 2).unwrap_err(),
        BackupError::Wrong
    );
    let mut b = bytes.clone();
    let last = b.len() - 1;
    b[last] ^= 0x01;
    assert_eq!(
        backup::restore(&dst, &b, PASS, true, 2).unwrap_err(),
        BackupError::Wrong
    );
    // Authentic, but refused by a check made after the store was emptied: rolled back.
    let (header, plain) = backup::open_raw(&bytes, PASS).unwrap();
    let text = with_meta_row(
        &String::from_utf8(plain).unwrap(),
        "[\"pull.cursor\",\"x\"]",
    );
    let sealed = backup::seal_raw(backup::MAGIC, &header, text.as_bytes(), PASS).unwrap();
    assert!(backup::restore(&dst, &sealed, PASS, true, 2).is_err());
    assert_eq!(identity(&dst), before, "the store is as it was");
    assert_eq!(count(&dst, "SELECT COUNT(*) FROM decision"), decisions);
}

/// REQ: DSC-920 (T31.11 criterion 6) - an authenticated backup (sealed with the real
/// construction, so the tag verifies) is still refused for its content: a `meta` key it may not
/// set, a column the store does not have, another first line, format or version.
#[test]
fn dsc_920_backup_semantic_checks_refuse_an_authentic_file() {
    let (_d, src) = filled();
    let (bytes, _) = backup::create(&src, PASS, false, 1).unwrap();
    let (header, plain) = backup::open_raw(&bytes, PASS).unwrap();
    let text = String::from_utf8(plain).unwrap();
    let restore = |magic: &str, h: &Value, t: &str| {
        let (_d2, dst) = db();
        let f = backup::seal_raw(magic, h, t.as_bytes(), PASS).unwrap();
        let r = backup::restore(&dst, &f, PASS, false, 2).map(|_| ());
        assert_eq!(
            count(&dst, "SELECT COUNT(*) FROM decision"),
            if r.is_ok() {
                count(&src, "SELECT COUNT(*) FROM decision")
            } else {
                0
            }
        );
        r
    };
    // The control: the same plaintext sealed again restores.
    restore(backup::MAGIC, &header, &text).unwrap();
    let forbidden = with_meta_row(&text, "[\"pull.cursor\",\"x\"]");
    let e = restore(backup::MAGIC, &header, &forbidden).unwrap_err();
    assert!(e.to_string().contains("meta key"), "{e}");
    let unknown = text.replacen("\"cols\":[\"", "\"cols\":[\"evil_column\",\"", 1);
    let unknown = {
        // Give the first table's rows a value for the extra column.
        let mut out = String::new();
        let mut in_first = false;
        let mut seen_table = false;
        for l in unknown.lines() {
            if l.starts_with('{') {
                in_first = !seen_table;
                seen_table = true;
                out.push_str(l);
            } else if in_first {
                out.push_str(&l.replacen('[', "[null,", 1));
            } else {
                out.push_str(l);
            }
            out.push('\n');
        }
        out
    };
    let e = restore(backup::MAGIC, &header, &unknown).unwrap_err();
    assert!(e.to_string().contains("evil_column"), "{e}");
    let e = restore("WRENDNS-OTHER-BACKUP", &header, &text).unwrap_err();
    assert!(e.to_string().contains("not a CMDB companion backup"), "{e}");
    let mut h = header.clone();
    h["format"] = json!("another-format");
    let e = restore(backup::MAGIC, &h, &text).unwrap_err();
    assert!(e.to_string().contains("format"), "{e}");
    let mut h = header.clone();
    h["version"] = json!(backup::VERSION + 1);
    let e = restore(backup::MAGIC, &h, &text).unwrap_err();
    assert!(e.to_string().contains("version"), "{e}");
}

/// REQ: DSC-920 (design section 6.4; T31.11b review, item 3) - restore always leaves the pull
/// cursor empty, with or without observations: a cursor in the store before the restore is not
/// the backup's, so the next pull takes a fresh snapshot. With observations, the restored records'
/// miss counts start again and the snapshot number continues past theirs, so the first snapshot
/// marks nothing gone and the second marks a record gone only if both missed it.
#[test]
fn dsc_920_restore_always_leaves_the_pull_cursor_empty() {
    let (_d, src) = filled();
    src.write(|tx| {
        tx.c.execute("UPDATE source_record SET snap = 7, miss = 1", [])?;
        tx.set_meta("snap.no", "7")?;
        tx.set_meta("pull.cursor", "c-src")
    })
    .unwrap();
    for with in [true, false] {
        let (bytes, _) = backup::create(&src, PASS, with, 1).unwrap();
        let (_d2, dst) = db();
        dst.write(|tx| {
            tx.set_meta("pull.cursor", "c-42")?;
            tx.set_meta("pull.epoch", "e-1")
        })
        .unwrap();
        backup::restore(&dst, &bytes, PASS, false, 2).unwrap();
        assert_eq!(
            count(&dst, "SELECT COUNT(*) FROM meta WHERE key LIKE 'pull.%'"),
            0,
            "with observations: {with}"
        );
        if with {
            assert!(count(&dst, "SELECT COUNT(*) FROM source_record") > 0);
            assert_eq!(
                count(&dst, "SELECT COUNT(*) FROM source_record WHERE miss <> 0"),
                0
            );
            let snap: i64 = dst
                .read(|tx| tx.meta("snap.no"))
                .unwrap()
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(
                snap, 7,
                "the next snapshot is number 8, past every restored record's"
            );
            // The first snapshot after the restore carries none of them: none is gone yet.
            let origin: String = dst
                .read(|tx| {
                    Ok(tx
                        .c
                        .query_row("SELECT origin FROM source_record LIMIT 1", [], |r| r.get(0))?)
                })
                .unwrap();
            let gone = dst.write(|tx| ingest::sweep(tx, &origin, 8)).unwrap();
            assert_eq!(gone, 0, "one missed snapshot marks nothing gone");
        }
    }
}

/// A node that refuses the export (401 or 403), counting the tries.
struct Refusing {
    calls: std::sync::Mutex<u32>,
}

impl node_import::Pages for Refusing {
    #[allow(clippy::unused_async_trait_impl)]
    async fn page(&self, _after: Option<&str>) -> Result<String, ImportError> {
        *self.calls.lock().unwrap() += 1;
        Err(ImportError::Refused {
            status: 403,
            code: "forbidden".into(),
        })
    }
}

/// REQ: DSC-920 (T31.11b review, item 1) - a node that refuses the export (401 or 403) is a
/// refusal, not a failure: the pull still waits, the status and the health answer say why (the
/// health reason the node's Companions card shows), and `skip-node-import` lets the pull start
/// without the import, seen by a waiting first start.
#[tokio::test]
async fn dsc_920_a_refused_import_is_shown_and_can_be_skipped() {
    // 403 from the node over HTTP is a refusal, with the node's code.
    let app = Router::new().route(
        node_import::ROUTE,
        get(|| async {
            (
                axum::http::StatusCode::FORBIDDEN,
                "{\"code\":\"forbidden\"}",
            )
        }),
    );
    let addr = serve(app).await;
    let (_d0, db0) = db();
    let e = node_import::import(&db0, &feed(addr, &reader()), 5_000)
        .await
        .unwrap_err();
    assert_eq!(
        e,
        ImportError::Refused {
            status: 403,
            code: "forbidden".into()
        }
    );
    assert!(e.to_string().contains("ops:cmdb_export"), "{e}");
    assert!(e.to_string().contains("skip-node-import"), "{e}");

    // The first start waits on the refusal, and says so.
    let (_d, db) = db();
    let db = Arc::new(db);
    assert!(node_import::import_pending(&db).unwrap());
    let src = Arc::new(Refusing {
        calls: std::sync::Mutex::new(0),
    });
    let (db2, src2) = (db.clone(), src.clone());
    let task = tokio::spawn(async move {
        node_import::first_import_polling(
            &db2,
            &*src2,
            std::time::Duration::from_millis(30),
            std::time::Duration::from_secs(3600),
            std::time::Duration::from_millis(20),
        )
        .await
    });
    let tok = "dev-token-0123456789";
    let api = serve(crate::api::router(crate::api::App {
        db: db.clone(),
        dev_token: Some(tok.into()),
        dev_operator_token: None,
        max_disk_mib: 1024,
        signin: None,
        settings: std::sync::Arc::default(),
        feed: None,
    }))
    .await;
    let mut waited = 0;
    while *src.calls.lock().unwrap() < 2 {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        waited += 1;
        assert!(waited < 500, "the refusal is tried again");
    }
    assert!(!task.is_finished(), "the pull still waits for the import");
    let (st, h) = crate::tests::http(api, "GET", crate::api::HEALTH_PATH, None, "").await;
    assert_eq!(st, 200, "the probe needs no sign-in");
    assert_eq!(h["status"], "degraded");
    assert_eq!(h["reason"], crate::api::REASON_IMPORT_REFUSED);
    let reason = h["reason"].as_str().unwrap();
    assert!(
        (1..=64).contains(&reason.len())
            && reason
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
        "the node shows only ^[a-z0-9_]{{1,64}}$"
    );
    assert!(h["time"].as_str().unwrap().ends_with('Z'));
    let (st, v) = crate::tests::http(api, "GET", "/api/v1/status", Some(tok), "").await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["node_import"]["waiting"]["state"], "refused");
    assert!(
        v["node_import"]["waiting"]["error"]
            .as_str()
            .unwrap()
            .contains("ops:cmdb_export")
    );
    assert!(v["node_import"]["last_ms"].is_null());

    // The operator's way out: recorded, seen by the waiting first start, the wait cleared.
    node_import::skip(&db, false, 9_000).unwrap();
    let r = tokio::time::timeout(std::time::Duration::from_secs(5), task)
        .await
        .expect("the skip is seen while the first start waits")
        .unwrap();
    assert_eq!(r, node_import::FirstImport::Skipped);
    assert!(!node_import::import_pending(&db).unwrap());
    let (_, h) = crate::tests::http(api, "GET", crate::api::HEALTH_PATH, None, "").await;
    assert_eq!(h["status"], "ok");
    assert!(h.get("reason").is_none());
    let (_, v) = crate::tests::http(api, "GET", "/api/v1/status", Some(tok), "").await;
    assert_eq!(v["node_import"]["skipped_ms"], 9_000);
    assert!(v["node_import"]["waiting"].is_null());
    // A first start after the skip does not ask the node at all.
    let calls = *src.calls.lock().unwrap();
    let r = node_import::first_import(
        &db,
        &*src,
        std::time::Duration::from_secs(3600),
        std::time::Duration::from_secs(3600),
    )
    .await;
    assert_eq!(r, node_import::FirstImport::Skipped);
    assert_eq!(*src.calls.lock().unwrap(), calls);
    // --undo forgets the choice.
    node_import::skip(&db, true, 9_500).unwrap();
    assert!(node_import::import_pending(&db).unwrap());

    // `import-node` (from a saved export) beside a waiting first start ends the wait too.
    let (_d3, db3) = crate::tests_11b::db();
    let db3 = Arc::new(db3);
    let (db4, src4) = (db3.clone(), src.clone());
    let task = tokio::spawn(async move {
        node_import::first_import_polling(
            &db4,
            &*src4,
            std::time::Duration::from_secs(3600),
            std::time::Duration::from_secs(3600),
            std::time::Duration::from_millis(20),
        )
        .await
    });
    let mut waited = 0;
    while db3
        .read(|tx| tx.meta(node_import::WAIT_STATE_KEY))
        .unwrap()
        .is_none()
    {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        waited += 1;
        assert!(waited < 500);
    }
    let ex = node_import::from_text(&export_pages(node_import::SCHEMA).concat()).unwrap();
    node_import::apply(&db3, &ex, 10_000).unwrap();
    let r = tokio::time::timeout(std::time::Duration::from_secs(5), task)
        .await
        .expect("the import is seen while the first start waits")
        .unwrap();
    assert!(matches!(r, node_import::FirstImport::Imported(_)));
    assert!(
        db3.read(node_import::wait_state).unwrap().is_none(),
        "the wait is cleared"
    );
}

/// REQ: DSC-920 (T31.11b review, item 1) - the setting: `--skip-node-import` or
/// `WRENDNS_CMDB_SKIP_NODE_IMPORT`; anything else in the variable is refused.
#[test]
fn dsc_920_skip_node_import_setting() {
    let none = |_: &str| None;
    let cfg = crate::config::Config::from_args(&[], none, true).unwrap();
    assert!(!cfg.skip_node_import);
    let cfg = crate::config::Config::from_args(&["--skip-node-import".into()], none, true).unwrap();
    assert!(cfg.skip_node_import);
    for (v, want) in [
        ("1", Some(true)),
        ("true", Some(true)),
        ("0", Some(false)),
        ("maybe", None),
    ] {
        let env = |k: &str| (k == "WRENDNS_CMDB_SKIP_NODE_IMPORT").then(|| v.to_owned());
        let r = crate::config::Config::from_args(&[], env, true);
        assert_eq!(r.as_ref().ok().map(|c| c.skip_node_import), want, "{v}");
    }
}

/// REQ: DSC-918 (T31.11b review, item 2) - writes of one file at once each use their own file
/// beside it: every one succeeds, the file holds one whole write, and nothing is left beside it.
#[test]
fn dsc_918_concurrent_private_writes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("signin.json");
    let bodies: Vec<String> = (0..16).map(|i| format!("{i:02}").repeat(4096)).collect();
    std::thread::scope(|s| {
        let hs: Vec<_> = bodies
            .iter()
            .map(|b| {
                let path = path.clone();
                s.spawn(move || {
                    for _ in 0..8 {
                        backup::write_private(&path, b.as_bytes(), true).unwrap();
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
    });
    let got = std::fs::read_to_string(&path).unwrap();
    assert!(bodies.contains(&got), "one whole write");
    let names: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, vec![std::ffi::OsString::from("signin.json")]);
    // Without --force an existing file is still refused, and nothing is left beside it.
    assert!(backup::write_private(&path, b"x", false).is_err());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

/// REQ: DSC-918 (#361) - a temp file a crashed write left beside the backup is swept by the next
/// write once it is an hour old; a younger one (a write still running) is kept.
#[test]
fn dsc_918_stale_temp_files_of_a_crashed_write_are_swept() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("b.bak");
    let stale = dir.path().join("b.bak.tmp-wrendns-cmdb-999-0");
    let fresh = dir.path().join("b.bak.tmp-wrendns-cmdb-998-0");
    std::fs::write(&stale, b"half").unwrap();
    std::fs::write(&fresh, b"a write still running").unwrap();
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(7200);
    std::fs::File::options()
        .write(true)
        .open(&stale)
        .unwrap()
        .set_modified(old)
        .unwrap();
    backup::write_private(&out, b"x", false).unwrap();
    assert!(!stale.exists(), "the crashed write's temp file is swept");
    assert!(fresh.exists(), "a younger temp file is left alone");
    assert_eq!(std::fs::read(&out).unwrap(), b"x");
}

/// REQ: DSC-920 (#361) - a wait state an earlier process stored is dropped when no import waits.
#[test]
fn dsc_920_a_stale_wait_state_is_dropped_when_no_import_runs() {
    let (_d, db) = db();
    db.write(|tx| {
        tx.set_meta(node_import::WAIT_STATE_KEY, "failed")?;
        tx.set_meta(node_import::WAIT_ERROR_KEY, "old")?;
        Ok(())
    })
    .unwrap();
    assert!(db.read(node_import::wait_state).unwrap().is_some());
    node_import::clear_wait(&db);
    assert!(db.read(node_import::wait_state).unwrap().is_none());
}
