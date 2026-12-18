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
                json!({"type": "pin", "kind": "rec_device", "a": "unifi\u{1f}client:cc", "b": CI_B, "at": 1700, "by": "alice", "reason": "same box", "record": rec_ref("client:cc")}),
                json!({"type": "pin", "kind": "rec_never", "a": "unifi\u{1f}client:aa", "b": CI_B, "at": 1800, "by": "alice", "reason": "", "record": rec_ref("client:aa")}),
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
    // A node that refuses the credential.
    let addr = export_node(export_pages(node_import::SCHEMA)).await;
    assert!(matches!(
        node_import::import(&db, &feed(addr, &"w".repeat(24)), 5_000).await,
        Err(ImportError::Node(_))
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
