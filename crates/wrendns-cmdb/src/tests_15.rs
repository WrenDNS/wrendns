// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-905, DSC-926 (T31.15; ADR-1004 §§7–10, ADR-1118, ADR-1184) — tests for the companion
//! MACD lifecycle, state-machine transition table, per-source change detection, settle/debounce/
//! reversion (`Withdrawn`), learning period, approval rights (`protected`, `require_second_approver`,
//! agent `owner`), acknowledged baselines and `Clear flag`, deciding-source flip silence,
//! CI-level `days_seen` disappearance detection, agent caps (`429` + `Retry-After`), detected queue
//! overflow, retention pruning, backup/restart/rebuild durability, and the DSC-926 alert caller.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::redundant_closure_for_method_calls,
    clippy::type_complexity,
    clippy::cast_possible_wrap,
    clippy::single_match_else,
    clippy::unused_async_trait_impl
)]

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use wrendns_observation::{Address, CiCategory, Kind, Mac, Observation, SourceSystem};

use crate::alerts::{self, AlertPayload, AlertPostOutcome, AlertSink};
use crate::backup;
use crate::ingest::{self, Batch, Channel};
use crate::macd::{self, Action, MacdFilter, MacdRequestInput, MacdSettings};
use crate::matching::MatchingSettings;
use crate::rebuild;
use crate::resolve::{self, AttrEditInput, PrecedenceRule};
use crate::signin::{Principal, Role};
use crate::store::{DAY, Db};
use crate::tests_11b::serve;
use crate::tests_11c::raw;

const T0: i64 = 1_800_000_000;
const DAY_MS: i64 = DAY * 1_000;
const MIN_MS: i64 = 60_000;
const HOUR_MS: i64 = 3_600 * 1_000;
const PASS: &str = "correct-horse-battery-staple";

fn db() -> (tempfile::TempDir, Db) {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(&dir.path().join("cmdb.db")).unwrap();
    (dir, db)
}

fn obs(system: &str, inst: &str, rec_id: &str, window: i64, at_ms: i64) -> Observation {
    Observation::new(
        SourceSystem::new(system).unwrap(),
        inst,
        "node-a",
        rec_id,
        at_ms,
        window,
        Kind::Full,
    )
}

fn ingest_at(db: &Db, now_ms: i64, list: Vec<Observation>) {
    let vals: Vec<Value> = list
        .into_iter()
        .map(|o| serde_json::to_value(o.finish().unwrap()).unwrap())
        .collect();
    db.write(|tx| {
        let mut b = Batch::start(tx, "node-a", now_ms, 0)?;
        ingest::ingest_values(tx, &mut b, vals, Channel::Feed)
    })
    .unwrap();
}

fn mac(i: usize) -> Mac {
    let s = format!("00:53:00:00:{:02x}:{:02x}", (i >> 8) & 0xff, i & 0xff);
    Mac::normalise(&s).unwrap()
}

fn ip(s: &str) -> Address {
    Address {
        ip: s.parse::<IpAddr>().unwrap(),
        class: 1,
    }
}

fn uid_of(db: &Db, sys: &str, inst: &str, rec: &str) -> String {
    db.read(|tx| {
        Ok(tx
            .c
            .query_row(
                "SELECT uid FROM xwalk WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3",
                rusqlite::params![sys, inst, rec],
                |r| r.get::<_, String>(0),
            )
            .unwrap())
    })
    .unwrap()
}

fn human(name: &str, role: Role) -> Principal {
    Principal {
        role,
        name: name.into(),
        source: "wrendns",
        iss: None,
        sub: None,
        node: None,
        sid: None,
        owner: None,
    }
}

fn agent(name: &str, token_id: &str, owner: Option<&str>) -> Principal {
    Principal {
        role: Role::Operator,
        name: name.into(),
        source: "wrendns_token",
        iss: None,
        sub: Some(token_id.into()),
        node: None,
        sid: None,
        owner: owner.map(str::to_owned),
    }
}

fn end_learning(db: &Db, started_ms: i64) {
    db.write(|tx| {
        tx.set_meta("macd.learning_started_ms", &started_ms.to_string())?;
        Ok(())
    })
    .unwrap();
}

fn seed_device(db: &Db, mac_idx: usize, name: &str, port: &str, now_ms: i64) -> String {
    let mut r = obs(
        "unifi",
        "u1",
        &format!("dev-{mac_idx}"),
        now_ms / 1_000,
        now_ms,
    );
    r.ci_category = Some(CiCategory::Device);
    r.ci_class = Some("computer".into());
    r.name = Some(name.into());
    r.port = Some(port.into());
    r.macs = vec![mac(mac_idx)];
    ingest_at(db, now_ms, vec![r]);
    uid_of(db, "unifi", "u1", &format!("dev-{mac_idx}"))
}

fn insert_raw_macd(db: &Db, observed: bool, state: &str, uid: &str, now_ms: i64) -> i64 {
    db.write(|tx| {
        tx.c.execute(
            "INSERT INTO macd (
                kind, uid, attribute, from_value, to_value, origin, source_key,
                observed, state, reason, requested_by, created_at, updated_at
            ) VALUES ('change', ?1, 'port', 'gi1/0/1', 'gi1/0/2', ?2, 'unifi:u1', ?3, ?4, 'test', 'alice', ?5, ?5)",
            rusqlite::params![
                uid,
                if observed { "detected:unifi:u1" } else { "user:alice" },
                i64::from(observed),
                state,
                now_ms
            ],
        )?;
        Ok(tx.c.last_insert_rowid())
    })
    .unwrap()
}

/// REQ: DSC-905 (AC 1) — every legal `(observed, state, action)` transition succeeds with
/// `macd_event` and `cmdb.macd.*` audit rows, and every illegal transition is refused with 409.
#[test]
fn dsc_905_macd_state_machine_table() {
    let (_d, db) = db();
    let t0 = T0 * 1_000;
    let uid = seed_device(&db, 1, "box-1", "gi1/0/1", t0);
    let op = human("op-1", Role::Operator);

    let cases: &[(bool, &str, Action, Option<&str>, Option<&str>)] = &[
        // observed = true
        (true, "requested", Action::Approve, Some("done"), None),
        (
            true,
            "requested",
            Action::Reject,
            Some("rejected"),
            Some("rejected"),
        ),
        (true, "requested", Action::Close, None, None),
        (true, "done", Action::Approve, None, None),
        (true, "done", Action::Reject, None, None),
        (true, "done", Action::Close, None, None),
        (true, "rejected", Action::Approve, None, None),
        (true, "rejected", Action::Reject, None, None),
        (true, "rejected", Action::Close, None, None),
        // observed = false
        (false, "requested", Action::Approve, Some("approved"), None),
        (
            false,
            "requested",
            Action::Reject,
            Some("rejected"),
            Some("rejected"),
        ),
        (false, "requested", Action::Close, None, None),
        (false, "approved", Action::Approve, None, None),
        (
            false,
            "approved",
            Action::Reject,
            Some("rejected"),
            Some("rejected"),
        ),
        (false, "approved", Action::Close, Some("done"), None),
        (false, "done", Action::Approve, None, None),
        (false, "done", Action::Reject, None, None),
        (false, "done", Action::Close, None, None),
        (false, "rejected", Action::Approve, None, None),
        (false, "rejected", Action::Reject, None, None),
        (false, "rejected", Action::Close, None, None),
    ];

    for (idx, &(observed, state, action, expect_state, expect_closure)) in cases.iter().enumerate()
    {
        let id = insert_raw_macd(&db, observed, state, &uid, t0 + idx as i64 * 1_000);
        let res = db
            .write(|tx| {
                macd::transition(
                    tx,
                    id,
                    action,
                    Some("table check"),
                    &op,
                    false,
                    t0 + idx as i64 * 1_000 + 500,
                )
            })
            .unwrap();
        match expect_state {
            Some(next) => {
                let v = res.unwrap_or_else(|e| {
                    panic!("expected ok for ({observed}, {state}, {action:?}), got {e:?}")
                });
                assert_eq!(v["item"]["state"].as_str(), Some(next));
                assert_eq!(v["item"]["closure_reason"].as_str(), expect_closure);
                let events: i64 = db
                    .read(|tx| {
                        Ok(tx.c.query_row(
                            "SELECT COUNT(*) FROM macd_event WHERE macd_id = ?1 AND to_state = ?2",
                            rusqlite::params![id, next],
                            |r| r.get(0),
                        )?)
                    })
                    .unwrap();
                assert_eq!(events, 1);
                let audit_kind = match action {
                    Action::Approve => "cmdb.macd.approve",
                    Action::Reject => "cmdb.macd.reject",
                    Action::Close => "cmdb.macd.close",
                };
                let audited: i64 = db
                    .read(|tx| {
                        Ok(tx.c.query_row(
                            "SELECT COUNT(*) FROM decision WHERE uid = ?1 AND kind = ?2",
                            rusqlite::params![uid, audit_kind],
                            |r| r.get(0),
                        )?)
                    })
                    .unwrap();
                assert!(audited >= 1);
            }
            None => {
                let err = res.expect_err(&format!(
                    "expected 409 for ({observed}, {state}, {action:?})"
                ));
                assert_eq!(err.status, 409);
            }
        }
    }
}

/// REQ: DSC-905 (AC 2) — detected change approved goes straight to `done`; planned change waits
/// for verification by observation or expires after `plan_expiry_days`.
#[test]
fn dsc_905_observed_approves_to_done_and_planned_verifies_or_expires() {
    let (_d, db) = db();
    let t0 = T0 * 1_000;
    let uid = seed_device(&db, 2, "sw-client", "gi1/0/1", t0);
    end_learning(&db, t0 - 2 * DAY_MS);
    let op = human("op-1", Role::Operator);

    // 1. Detected port move -> two settled batches -> Approve -> straight to `done`.
    let t1 = t0 + 10 * MIN_MS;
    let t2 = t1 + 12 * MIN_MS;
    for at in [t1, t2] {
        let mut r = obs("unifi", "u1", "dev-2", at / 1_000, at);
        r.ci_category = Some(CiCategory::Device);
        r.ci_class = Some("computer".into());
        r.port = Some("gi1/0/2".into());
        r.macs = vec![mac(2)];
        ingest_at(&db, at, vec![r]);
    }
    let list = db
        .read(|tx| macd::list_macd(tx, &MacdFilter::default(), t2))
        .unwrap();
    let det_id = list["items"][0]["id"].as_i64().unwrap();
    assert_eq!(list["items"][0]["observed"], true);
    let appr = db
        .write(|tx| macd::transition(tx, det_id, Action::Approve, None, &op, false, t2 + 1_000))
        .unwrap()
        .unwrap();
    assert_eq!(appr["item"]["state"], "done");

    // 2. Planned port move -> Approve -> `approved` -> matching observation verifies to `done`.
    let p1 = db
        .write(|tx| {
            macd::request_planned(
                tx,
                &MacdRequestInput {
                    kind: "move".into(),
                    uid: uid.clone(),
                    attribute: Some("port".into()),
                    from_value: Some("gi1/0/2".into()),
                    to_value: Some("gi1/0/5".into()),
                    reason: Some("patch panel move".into()),
                    dry_run: false,
                },
                &op,
                t2 + 2_000,
            )
        })
        .unwrap()
        .unwrap();
    let p1_id = p1["id"].as_i64().unwrap();
    let p1_ap = db
        .write(|tx| macd::transition(tx, p1_id, Action::Approve, None, &op, false, t2 + 3_000))
        .unwrap()
        .unwrap();
    assert_eq!(p1_ap["item"]["state"], "approved");

    let tv = t2 + 5 * MIN_MS;
    let mut r_verify = obs("unifi", "u1", "dev-2", tv / 1_000, tv);
    r_verify.ci_category = Some(CiCategory::Device);
    r_verify.ci_class = Some("computer".into());
    r_verify.port = Some("gi1/0/5".into());
    r_verify.macs = vec![mac(2)];
    ingest_at(&db, tv, vec![r_verify]);

    let p1_done = db
        .read(|tx| macd::get_macd(tx, p1_id, tv))
        .unwrap()
        .unwrap();
    assert_eq!(p1_done["state"], "done");

    // 3. Second planned change approved but never verified expires after `plan_expiry_days`.
    let p2 = db
        .write(|tx| {
            macd::request_planned(
                tx,
                &MacdRequestInput {
                    kind: "change".into(),
                    uid: uid.clone(),
                    attribute: Some("port".into()),
                    from_value: Some("gi1/0/5".into()),
                    to_value: Some("gi1/0/9".into()),
                    reason: Some("planned move never done".into()),
                    dry_run: false,
                },
                &op,
                tv + 1_000,
            )
        })
        .unwrap()
        .unwrap();
    let p2_id = p2["id"].as_i64().unwrap();
    db.write(|tx| macd::transition(tx, p2_id, Action::Approve, None, &op, false, tv + 2_000))
        .unwrap()
        .unwrap();
    let later = tv + 31 * DAY_MS;
    let expired = db.write(|tx| macd::expire_plans(tx, later)).unwrap();
    assert_eq!(expired, 1);
    let p2_after = db
        .read(|tx| macd::get_macd(tx, p2_id, later))
        .unwrap()
        .unwrap();
    assert_eq!(p2_after["state"], "rejected");
    assert_eq!(p2_after["closure_reason"], "expired");
}

/// REQ: DSC-905 (AC 3) — AP roaming, wireless clients, address changes, and non-infrastructure
/// model changes raise nothing; wired port moves and infrastructure model/role changes raise MACDs.
#[test]
fn dsc_905_detection_scope_wired_move_vs_ap_and_addresses() {
    let (_d, db) = db();
    let t0 = T0 * 1_000;

    // Seed: wireless laptop, wired workstation, and infrastructure switch.
    let mut lap = obs("unifi", "u1", "lap-1", t0 / 1_000, t0);
    lap.ci_category = Some(CiCategory::Device);
    lap.ci_class = Some("computer".into());
    lap.port = Some("ap-a".into());
    lap.attrs.insert("ap".into(), json!("ap-a"));
    lap.addresses = vec![ip("192.0.2.10")];
    lap.macs = vec![mac(10)];

    let mut ws = obs("unifi", "u1", "ws-1", t0 / 1_000, t0);
    ws.ci_category = Some(CiCategory::Device);
    ws.ci_class = Some("computer".into());
    ws.port = Some("gi1/0/1".into());
    ws.model = Some("WS-A".into());
    ws.addresses = vec![ip("192.0.2.11")];
    ws.macs = vec![mac(11)];

    let mut sw = obs("unifi", "u1", "sw-1", t0 / 1_000, t0);
    sw.ci_category = Some(CiCategory::Device);
    sw.ci_class = Some("network".into());
    sw.model = Some("SW-24".into());
    sw.macs = vec![mac(12)];

    ingest_at(&db, t0, vec![lap, ws, sw]);
    end_learning(&db, t0 - 2 * DAY_MS);

    let t1 = t0 + 5 * MIN_MS;
    let t2 = t1 + 12 * MIN_MS;
    for at in [t1, t2] {
        // AP roaming + IP change on wireless laptop -> no MACD
        let mut l = obs("unifi", "u1", "lap-1", at / 1_000, at);
        l.ci_category = Some(CiCategory::Device);
        l.ci_class = Some("computer".into());
        l.port = Some("ap-b".into());
        l.attrs.insert("ap".into(), json!("ap-b"));
        l.addresses = vec![ip("192.0.2.50")];
        l.macs = vec![mac(10)];

        // IP change + non-infra model change + wired port move on workstation -> ONLY port move
        let mut w = obs("unifi", "u1", "ws-1", at / 1_000, at);
        w.ci_category = Some(CiCategory::Device);
        w.ci_class = Some("computer".into());
        w.port = Some("gi1/0/8".into());
        w.model = Some("WS-B".into());
        w.addresses = vec![ip("192.0.2.51")];
        w.macs = vec![mac(11)];

        // Infrastructure model change -> detected `change`
        let mut s = obs("unifi", "u1", "sw-1", at / 1_000, at);
        s.ci_category = Some(CiCategory::Device);
        s.ci_class = Some("network".into());
        s.model = Some("SW-48".into());
        s.macs = vec![mac(12)];

        ingest_at(&db, at, vec![l, w, s]);
    }

    let list = db
        .read(|tx| macd::list_macd(tx, &MacdFilter::default(), t2))
        .unwrap();
    let items = list["items"].as_array().unwrap();
    assert_eq!(
        items.len(),
        2,
        "expected wired port move + infra model change only: {items:?}"
    );
    assert!(
        items
            .iter()
            .any(|i| i["kind"] == "move" && i["attribute"] == "port")
    );
    assert!(
        items
            .iter()
            .any(|i| i["kind"] == "change" && i["attribute"] == "model")
    );
}

/// REQ: DSC-905 (AC 4) — flapping inside the settle window raises nothing; two settled batches
/// raise one record; reverting to the acknowledged baseline closes it as `Withdrawn`.
#[test]
fn dsc_905_settle_debounce_flapping_and_reversion_withdrawn() {
    let (_d, db) = db();
    let t0 = T0 * 1_000;
    let uid = seed_device(&db, 20, "flap-dev", "gi1/0/1", t0);
    end_learning(&db, t0 - 2 * DAY_MS);

    let send_port = |at: i64, p: &str| {
        let mut r = obs("unifi", "u1", "dev-20", at / 1_000, at);
        r.ci_category = Some(CiCategory::Device);
        r.ci_class = Some("computer".into());
        r.port = Some(p.into());
        r.macs = vec![mac(20)];
        ingest_at(&db, at, vec![r]);
    };

    // Single batch + flap back inside settle time -> nothing raised.
    send_port(t0 + MIN_MS, "gi1/0/2");
    send_port(t0 + 2 * MIN_MS, "gi1/0/3");
    send_port(t0 + 3 * MIN_MS, "gi1/0/2");
    send_port(t0 + 4 * MIN_MS, "gi1/0/1");
    let count0 = db
        .read(|tx| macd::list_macd(tx, &MacdFilter::default(), t0 + 5 * MIN_MS))
        .unwrap()["total"]
        .as_u64()
        .unwrap();
    assert_eq!(count0, 0);

    // 1 batch of gi1/0/4 -> still pending (needs 2 batches >= 600s apart).
    send_port(t0 + 10 * MIN_MS, "gi1/0/4");
    let count1 = db
        .read(|tx| macd::list_macd(tx, &MacdFilter::default(), t0 + 10 * MIN_MS))
        .unwrap()["total"]
        .as_u64()
        .unwrap();
    assert_eq!(count1, 0);

    // 2nd batch after 12 min -> raises one detected `move`.
    send_port(t0 + 22 * MIN_MS, "gi1/0/4");
    let list = db
        .read(|tx| macd::list_macd(tx, &MacdFilter::default(), t0 + 22 * MIN_MS))
        .unwrap();
    assert_eq!(list["total"], 1);
    let mid = list["items"][0]["id"].as_i64().unwrap();

    // 3rd batch still on gi1/0/4 while open -> still 1 open MACD and NO premature baseline.
    send_port(t0 + 30 * MIN_MS, "gi1/0/4");
    let list3 = db
        .read(|tx| macd::list_macd(tx, &MacdFilter::default(), t0 + 30 * MIN_MS))
        .unwrap();
    assert_eq!(list3["total"], 1);

    // Revert back to gi1/0/1 -> closed as rejected/reverted (`Withdrawn`).
    send_port(t0 + 35 * MIN_MS, "gi1/0/1");
    let after = db
        .read(|tx| macd::get_macd(tx, mid, t0 + 35 * MIN_MS))
        .unwrap()
        .unwrap();
    assert_eq!(after["uid"], uid);
    assert_eq!(after["state"], "rejected");
    assert_eq!(after["closure_reason"], "reverted");
    assert_eq!(after["display_state"], "Withdrawn");
}

/// REQ: DSC-905 (AC 5) — empty start and learning period raise no MACDs; after 24 h, new devices
/// and changes raise MACDs; `dev_learning_secs` override works in debug/dev-signin builds.
#[test]
fn dsc_905_learning_period_and_empty_start_raise_nothing() {
    let (_d, db) = db();
    let t0 = T0 * 1_000;

    // Empty start enters learning for 24 h.
    seed_device(&db, 30, "init-dev", "gi1/0/1", t0);
    assert!(db.read(|tx| macd::in_learning(tx, t0 + HOUR_MS)).unwrap());

    // New device and port change inside 24 h raise 0 MACDs.
    seed_device(&db, 31, "second-dev", "gi1/0/2", t0 + 2 * HOUR_MS);
    let mut moved = obs(
        "unifi",
        "u1",
        "dev-30",
        (t0 + 3 * HOUR_MS) / 1_000,
        t0 + 3 * HOUR_MS,
    );
    moved.ci_category = Some(CiCategory::Device);
    moved.ci_class = Some("computer".into());
    moved.port = Some("gi1/0/9".into());
    moved.macs = vec![mac(30)];
    ingest_at(&db, t0 + 3 * HOUR_MS, vec![moved]);
    assert_eq!(
        db.read(|tx| macd::list_macd(tx, &MacdFilter::default(), t0 + 3 * HOUR_MS))
            .unwrap()["total"],
        0
    );

    // After 24 h, a new device seen twice >= 10 min apart raises detected `add`.
    let t_post = t0 + DAY_MS + MIN_MS;
    assert!(!db.read(|tx| macd::in_learning(tx, t_post)).unwrap());
    seed_device(&db, 32, "late-dev", "gi1/0/3", t_post);
    seed_device(&db, 32, "late-dev", "gi1/0/3", t_post + 12 * MIN_MS);
    let list = db
        .read(|tx| macd::list_macd(tx, &MacdFilter::default(), t_post + 12 * MIN_MS))
        .unwrap();
    assert_eq!(list["total"], 1);
    assert_eq!(list["items"][0]["kind"], "add");

    // Verify `dev_learning_secs = 0` works in debug/dev-signin builds.
    let (_d2, db2) = self::db();
    db2.write(|tx| tx.set_meta("macd.dev_learning_secs", "0"))
        .unwrap();
    assert!(!db2.read(|tx| macd::in_learning(tx, t0)).unwrap());
}

/// REQ: DSC-905 (AC 6) — Viewer 403 on write, Operator 403 on protected planned changes (Admin ok),
/// `require_second_approver`, agent `owner` + mandatory reason, and agents 403 on approve/reject/
/// close/bulk-approve/clear-flag.
#[tokio::test]
async fn dsc_905_approval_rights_protected_second_approver_and_agent_owner() {
    let (_d, db_raw) = db();
    let db = Arc::new(db_raw);
    let t0 = T0 * 1_000;
    let uid = seed_device(&db, 40, "core-fw", "gi1/0/1", t0);

    // HTTP checks for role enforcement on /api/v1/macd/settings and protected planned MACD.
    let admin_tok = "admin-dev-token-0123456789abcdef";
    let op_tok = "oper-dev-token-0123456789abcdefg";
    let app = crate::api::App {
        db: db.clone(),
        dev_token: Some(admin_tok.into()),
        dev_operator_token: Some(op_tok.into()),
        max_disk_mib: 1024,
        signin: None,
        settings: Arc::default(),
        feed: None,
    };
    let addr = serve(crate::api::router(app)).await;
    let ah = format!("Authorization: Bearer {admin_tok}\r\nContent-Type: application/json\r\n");
    let oh = format!("Authorization: Bearer {op_tok}\r\nContent-Type: application/json\r\n");

    let settings_body = serde_json::to_string(&MacdSettings {
        require_second_approver: true,
        ..MacdSettings::default()
    })
    .unwrap();
    let (st, _, _) = raw(addr, "PUT", "/api/v1/macd/settings", &oh, &settings_body).await;
    assert_eq!(st, 403);
    let (st, _, _) = raw(addr, "PUT", "/api/v1/macd/settings", &ah, &settings_body).await;
    assert_eq!(st, 200);

    // Protect the CI as Admin via HTTP.
    let (st, _, _) = raw(
        addr,
        "PUT",
        &format!("/api/v1/cis/{uid}/attributes/protected"),
        &ah,
        r#"{"protected":true}"#,
    )
    .await;
    assert_eq!(st, 200);

    let viewer = human("view-1", Role::Viewer);
    let op_a = human("op-a", Role::Operator);
    let op_b = human("op-b", Role::Operator);
    let adm = human("adm-1", Role::Admin);
    let bot = agent("triage-bot", "tok-1", Some("ops-owner"));

    // Viewer refused.
    let err = db
        .write(|tx| {
            macd::request_planned(
                tx,
                &MacdRequestInput {
                    kind: "change".into(),
                    uid: uid.clone(),
                    attribute: Some("port".into()),
                    from_value: None,
                    to_value: Some("gi1/0/2".into()),
                    reason: Some("nope".into()),
                    dry_run: false,
                },
                &viewer,
                t0 + 1_000,
            )
        })
        .unwrap()
        .unwrap_err();
    assert_eq!(err.status, 403);

    // Agent without reason refused (422); with reason succeeds and records owner.
    let err = db
        .write(|tx| {
            macd::request_planned(
                tx,
                &MacdRequestInput {
                    kind: "change".into(),
                    uid: uid.clone(),
                    attribute: Some("port".into()),
                    from_value: None,
                    to_value: Some("gi1/0/2".into()),
                    reason: None,
                    dry_run: false,
                },
                &bot,
                t0 + 2_000,
            )
        })
        .unwrap()
        .unwrap_err();
    assert_eq!(err.status, 422);

    let created = db
        .write(|tx| {
            macd::request_planned(
                tx,
                &MacdRequestInput {
                    kind: "change".into(),
                    uid: uid.clone(),
                    attribute: Some("port".into()),
                    from_value: None,
                    to_value: Some("gi1/0/2".into()),
                    reason: Some("re-patch per ticket".into()),
                    dry_run: false,
                },
                &bot,
                t0 + 3_000,
            )
        })
        .unwrap()
        .unwrap();
    let bot_id = created["id"].as_i64().unwrap();
    assert_eq!(
        created["item"]["origin"],
        "agent:triage-bot (owner: ops-owner)"
    );

    // Agent refused on approve, reject, close, bulk-approve, clear-flag.
    for action in [Action::Approve, Action::Reject, Action::Close] {
        let e = db
            .write(|tx| macd::transition(tx, bot_id, action, None, &bot, false, t0 + 4_000))
            .unwrap()
            .unwrap_err();
        assert_eq!(e.status, 403);
    }
    assert_eq!(
        db.write(|tx| macd::bulk_approve_adds(tx, None, None, &bot, false, t0 + 4_000))
            .unwrap()
            .unwrap_err()
            .status,
        403
    );
    assert_eq!(
        db.write(|tx| macd::clear_flag(tx, &uid, "port", None, None, &bot, false, t0 + 4_000))
            .unwrap()
            .unwrap_err()
            .status,
        403
    );

    // Operator refused on protected CI planned change; Admin succeeds.
    assert_eq!(
        db.write(|tx| macd::transition(
            tx,
            bot_id,
            Action::Approve,
            None,
            &op_a,
            false,
            t0 + 5_000
        ))
        .unwrap()
        .unwrap_err()
        .status,
        403
    );
    let ok = db
        .write(|tx| macd::transition(tx, bot_id, Action::Approve, None, &adm, false, t0 + 5_000))
        .unwrap()
        .unwrap();
    assert_eq!(ok["item"]["state"], "approved");

    // Unprotect CI via HTTP and verify `require_second_approver`.
    let (st, _, _) = raw(
        addr,
        "PUT",
        &format!("/api/v1/cis/{uid}/attributes/protected"),
        &ah,
        r#"{"protected":false}"#,
    )
    .await;
    assert_eq!(st, 200);

    let self_req = db
        .write(|tx| {
            macd::request_planned(
                tx,
                &MacdRequestInput {
                    kind: "change".into(),
                    uid: uid.clone(),
                    attribute: Some("port".into()),
                    from_value: None,
                    to_value: Some("gi1/0/3".into()),
                    reason: Some("self test".into()),
                    dry_run: false,
                },
                &op_a,
                t0 + 6_000,
            )
        })
        .unwrap()
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    assert_eq!(
        db.write(|tx| macd::transition(
            tx,
            self_req,
            Action::Approve,
            None,
            &op_a,
            false,
            t0 + 7_000
        ))
        .unwrap()
        .unwrap_err()
        .status,
        403
    );
    let second = db
        .write(|tx| {
            macd::transition(
                tx,
                self_req,
                Action::Approve,
                None,
                &op_b,
                false,
                t0 + 7_000,
            )
        })
        .unwrap()
        .unwrap();
    assert_eq!(second["item"]["state"], "approved");
}

struct MockSink {
    sent: Mutex<Vec<AlertPayload>>,
    replies: Mutex<VecDeque<AlertPostOutcome>>,
}

impl MockSink {
    fn new(replies: Vec<AlertPostOutcome>) -> Self {
        Self {
            sent: Mutex::new(Vec::new()),
            replies: Mutex::new(replies.into()),
        }
    }

    fn take_sent(&self) -> Vec<AlertPayload> {
        std::mem::take(&mut *self.sent.lock().unwrap())
    }
}

impl AlertSink for MockSink {
    async fn send(&self, payload: &AlertPayload) -> AlertPostOutcome {
        self.sent.lock().unwrap().push(payload.clone());
        self.replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(AlertPostOutcome {
                status: 202,
                accepted: true,
                sent: true,
                reason: None,
                error: None,
                primary: Some("https://primary-a.example".into()),
                retry_after: None,
            })
    }
}

/// REQ: DSC-905, DSC-926 (AC 7) — `scrub_summary` plain-text safety, `unconfirmed_change` and
/// `review_queue_full` firing/resolved lifecycle, `pull.epoch` & primary-change re-fire, daily
/// keepalive, `409 privacy_level` -> `privacy_blocked`, and `202 sent:false` -> `suppressed`.
#[tokio::test]
async fn dsc_905_and_dsc_926_companion_alert_caller_lifecycle_failover_and_privacy() {
    // Summary scrubbing: strips ctrl/bidi, `://`, `www.`, `@`, truncates <= 255 B on UTF-8 boundary.
    let dirty = "move\u{202E}\x07 https://evil.example WWW.Test.Example alice@example.com "
        .to_owned()
        + &"é".repeat(200);
    let scrubbed = alerts::scrub_summary(&dirty);
    assert!(!scrubbed.contains("://"));
    assert!(!scrubbed.to_ascii_lowercase().contains("www."));
    assert!(!scrubbed.contains('@'));
    assert!(!scrubbed.chars().any(|c| c.is_control() || c == '\u{202E}'));
    assert!(scrubbed.len() <= 255);

    let (_d, db) = db();
    let t0 = T0 * 1_000;
    let uid = seed_device(&db, 50, "alert-dev", "gi1/0/1", t0);
    let mid = insert_raw_macd(&db, false, "requested", &uid, t0);

    // Seed review_cap open review items to trigger `review_queue_full`.
    let rev_cap = db.read(MatchingSettings::load).unwrap().review_cap;
    db.write(|tx| {
        for i in 0..rev_cap {
            tx.c.execute(
                "INSERT INTO review (kind, reason, source_system, source_instance, source_record_id, candidates, state, first_seen, last_seen)
                 VALUES ('single', 'keyless', 'unifi', 'u1', ?1, '[]', 'open', ?2, ?2)",
                rusqlite::params![format!("r-{i}"), t0],
            )?;
        }
        tx.set_meta("pull.epoch", "ep-1")?;
        Ok(())
    })
    .unwrap();

    // Before unconfirmed_alert_hours (24 h), only `review_queue_full` fires.
    let sink = MockSink::new(vec![]);
    let rep = alerts::sync_once(&db, Some(&sink), t0 + HOUR_MS)
        .await
        .unwrap();
    assert_eq!(rep.state, "ok");
    assert_eq!(rep.sent_firing, 1);
    let sent = sink.take_sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].kind, "review_queue_full");
    assert_eq!(sent[0].state, "firing");

    // Past 24 h: `unconfirmed_change` fires; daily keepalive also re-fires `review_queue_full`.
    let t25 = t0 + 25 * HOUR_MS;
    let rep = alerts::sync_once(&db, Some(&sink), t25).await.unwrap();
    assert_eq!(rep.sent_firing, 2);
    let sent = sink.take_sent();
    assert!(
        sent.iter()
            .any(|p| p.kind == "unconfirmed_change" && p.subject == format!("macd:{mid}"))
    );
    assert!(sent.iter().any(|p| p.kind == "review_queue_full"));

    // Epoch change -> both re-fire immediately even 1 min later.
    db.write(|tx| tx.set_meta("pull.epoch", "ep-2")).unwrap();
    let rep = alerts::sync_once(&db, Some(&sink), t25 + MIN_MS)
        .await
        .unwrap();
    assert_eq!(rep.sent_firing, 2);
    sink.take_sent();

    // Primary change on first alert marks sibling alert for immediate resend in the same pass.
    let failover_sink = MockSink::new(vec![
        AlertPostOutcome {
            status: 202,
            accepted: true,
            sent: true,
            reason: None,
            error: None,
            primary: Some("https://primary-b.example".into()),
            retry_after: None,
        },
        AlertPostOutcome {
            status: 202,
            accepted: true,
            sent: true,
            reason: None,
            error: None,
            primary: Some("https://primary-b.example".into()),
            retry_after: None,
        },
    ]);
    db.write(|tx| {
        tx.c.execute(
            "UPDATE companion_alert SET needs_resend = 1 WHERE kind = 'unconfirmed_change'",
            [],
        )?;
        Ok(())
    })
    .unwrap();
    let rep = alerts::sync_once(&db, Some(&failover_sink), t25 + 2 * MIN_MS)
        .await
        .unwrap();
    assert_eq!(rep.sent_firing, 2);

    // 409 privacy_level -> `privacy_blocked`.
    let priv_sink = MockSink::new(vec![AlertPostOutcome {
        status: 409,
        accepted: false,
        sent: false,
        reason: Some("privacy_level".into()),
        error: Some("privacy level too high".into()),
        primary: Some("https://primary-b.example".into()),
        retry_after: None,
    }]);
    db.write(|tx| tx.set_meta("pull.epoch", "ep-3")).unwrap();
    let rep = alerts::sync_once(&db, Some(&priv_sink), t25 + 3 * MIN_MS)
        .await
        .unwrap();
    assert_eq!(rep.state, "privacy_blocked");
    let status = db.read(alerts::status_view).unwrap();
    assert_eq!(status["state"], "privacy_blocked");
    assert_eq!(status["reason"], "privacy_level");

    // 202 sent: false -> `suppressed`.
    let sup_sink = MockSink::new(vec![
        AlertPostOutcome {
            status: 202,
            accepted: true,
            sent: false,
            reason: Some("no_matching_rule".into()),
            error: None,
            primary: Some("https://primary-b.example".into()),
            retry_after: None,
        },
        AlertPostOutcome {
            status: 202,
            accepted: true,
            sent: false,
            reason: Some("no_matching_rule".into()),
            error: None,
            primary: Some("https://primary-b.example".into()),
            retry_after: None,
        },
    ]);
    let rep = alerts::sync_once(&db, Some(&sup_sink), t25 + 4 * MIN_MS)
        .await
        .unwrap();
    assert_eq!(rep.state, "suppressed");

    // Clear both conditions -> resolved notices sent and open count drops to 0.
    db.write(|tx| {
        tx.c.execute("UPDATE macd SET state = 'done' WHERE id = ?1", [mid])?;
        tx.c.execute("DELETE FROM review", [])?;
        Ok(())
    })
    .unwrap();
    let rep = alerts::sync_once(&db, Some(&sink), t25 + 5 * MIN_MS)
        .await
        .unwrap();
    assert_eq!(rep.sent_resolved, 2);
    assert_eq!(db.read(alerts::open_count).unwrap(), 0);
}

/// REQ: DSC-905 (AC 8) — restart, encrypted backup/restore, and rebuild preserve `macd`,
/// `macd_event`, `macd_baseline`, and `ci_attr_history`, and rebuild reconstructs presence stats.
#[test]
fn dsc_905_restart_and_backup_keep_every_macd_and_history() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("src.db");
    let dst_dir = tempfile::tempdir().unwrap();
    let dst = Db::open(&dst_dir.path().join("dst.db")).unwrap();

    let t0 = T0 * 1_000;
    let uid;
    let mid;
    {
        let src = Db::open(&path).unwrap();
        uid = seed_device(&src, 60, "bk-dev", "gi1/0/1", t0);
        // Add a second day of presence + manual history edit.
        seed_device(&src, 60, "bk-dev", "gi1/0/1", t0 + DAY_MS);
        src.write(|tx| {
            resolve::put_ci_attribute(
                tx,
                &uid,
                "name",
                &AttrEditInput {
                    manual_value: Some(Some("renamed-bk".into())),
                    pin_source: None,
                    protected: None,
                    reason: Some("history test".into()),
                    dry_run: false,
                },
                true,
                "admin",
                t0 + DAY_MS + 1_000,
            )?
            .unwrap();
            Ok(())
        })
        .unwrap();
        mid = insert_raw_macd(&src, false, "requested", &uid, t0 + DAY_MS + 2_000);
        src.write(|tx| {
            macd::transition(
                tx,
                mid,
                Action::Approve,
                Some("ok"),
                &human("adm", Role::Admin),
                false,
                t0 + DAY_MS + 3_000,
            )?
            .unwrap();
            Ok(())
        })
        .unwrap();
        src.checkpoint().unwrap();
    }

    // Reopen from disk (restart) and rebuild.
    let reopened = Db::open(&path).unwrap();
    rebuild::rebuild(&reopened, t0 + DAY_MS + 4_000).unwrap();
    let (days_seen, hist_len, macd_len): (i64, usize, usize) = reopened
        .read(|tx| {
            let ds: i64 =
                tx.c.query_row("SELECT days_seen FROM ci WHERE uid = ?1", [&uid], |r| {
                    r.get(0)
                })?;
            let hl = macd::list_ci_history(tx, &uid, 50)?.len();
            let ml = macd::list_ci_macd(tx, &uid)?.len();
            Ok((ds, hl, ml))
        })
        .unwrap();
    assert_eq!(days_seen, 2);
    assert_eq!(hist_len, 1);
    assert_eq!(macd_len, 1);

    // Backup -> restore preserves every MACD, event, baseline, and history row.
    let (bytes, _) = backup::create(&reopened, PASS, true, t0 + DAY_MS + 5_000).unwrap();
    backup::restore(&dst, &bytes, PASS, false, t0 + DAY_MS + 6_000).unwrap();
    let restored = dst
        .read(|tx| macd::get_macd(tx, mid, t0 + DAY_MS + 6_000))
        .unwrap()
        .unwrap();
    assert_eq!(restored["state"], "approved");
    assert_eq!(restored["events"].as_array().unwrap().len(), 1);
    assert_eq!(
        dst.read(|tx| macd::list_ci_history(tx, &uid, 50))
            .unwrap()
            .len(),
        1
    );
    let baselines: i64 = dst
        .read(|tx| {
            Ok(tx
                .c
                .query_row("SELECT COUNT(*) FROM macd_baseline", [], |r| r.get(0))?)
        })
        .unwrap();
    assert!(baselines >= 1);
}

/// REQ: DSC-905 (AC 9) — approve advances baseline unflagged; reject advances baseline and sets
/// unexpected-change flag; same value raises no repeat; further change raises a new MACD;
/// `clear_flag` clears the flag and audits it (agents refused with 403).
#[test]
fn dsc_905_acknowledged_value_and_clear_flag_table() {
    let (_d, db) = db();
    let t0 = T0 * 1_000;
    let uid = seed_device(&db, 70, "ack-dev", "gi1/0/1", t0);
    end_learning(&db, t0 - 2 * DAY_MS);
    let op = human("op-1", Role::Operator);
    let bot = agent("bot-1", "tok-70", Some("owner"));

    let send_port = |at: i64, p: &str| {
        let mut r = obs("unifi", "u1", "dev-70", at / 1_000, at);
        r.ci_category = Some(CiCategory::Device);
        r.ci_class = Some("computer".into());
        r.port = Some(p.into());
        r.macs = vec![mac(70)];
        ingest_at(&db, at, vec![r]);
    };

    // Change 1: gi1/0/1 -> gi1/0/2, Reject -> baseline advances to gi1/0/2 and flag is set.
    send_port(t0 + 10 * MIN_MS, "gi1/0/2");
    send_port(t0 + 22 * MIN_MS, "gi1/0/2");
    let m1 = db
        .read(|tx| macd::list_macd(tx, &MacdFilter::default(), t0 + 22 * MIN_MS))
        .unwrap()["items"][0]["id"]
        .as_i64()
        .unwrap();
    db.write(|tx| {
        macd::transition(
            tx,
            m1,
            Action::Reject,
            Some("unexpected"),
            &op,
            false,
            t0 + 23 * MIN_MS,
        )
    })
    .unwrap()
    .unwrap();
    assert!(
        db.read(|tx| macd::is_attr_flagged(tx, &uid, "port"))
            .unwrap()
    );

    // Subsequent settled batches still on gi1/0/2 raise NO new MACD.
    send_port(t0 + 40 * MIN_MS, "gi1/0/2");
    send_port(t0 + 60 * MIN_MS, "gi1/0/2");
    assert_eq!(
        db.read(|tx| macd::list_macd(
            tx,
            &MacdFilter {
                state: Some("open".into()),
                ..MacdFilter::default()
            },
            t0 + 60 * MIN_MS,
        ))
        .unwrap()["total"],
        0
    );

    // Clear flag: agent gets 403; operator succeeds and writes `cmdb.macd.clear_flag`.
    assert_eq!(
        db.write(|tx| macd::clear_flag(
            tx,
            &uid,
            "port",
            None,
            None,
            &bot,
            false,
            t0 + 61 * MIN_MS
        ))
        .unwrap()
        .unwrap_err()
        .status,
        403
    );
    db.write(|tx| {
        macd::clear_flag(
            tx,
            &uid,
            "port",
            None,
            Some("verified"),
            &op,
            false,
            t0 + 62 * MIN_MS,
        )
    })
    .unwrap()
    .unwrap();
    assert!(
        !db.read(|tx| macd::is_attr_flagged(tx, &uid, "port"))
            .unwrap()
    );
    let audited: i64 = db
        .read(|tx| {
            Ok(tx.c.query_row(
                "SELECT COUNT(*) FROM decision WHERE uid = ?1 AND kind = 'cmdb.macd.clear_flag'",
                [&uid],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(audited, 1);

    // Further change by same source gi1/0/2 -> gi1/0/3 raises a new MACD; Approve advances cleanly without flag.
    send_port(t0 + 70 * MIN_MS, "gi1/0/3");
    send_port(t0 + 82 * MIN_MS, "gi1/0/3");
    let m2 = db
        .read(|tx| {
            macd::list_macd(
                tx,
                &MacdFilter {
                    state: Some("open".into()),
                    ..MacdFilter::default()
                },
                t0 + 82 * MIN_MS,
            )
        })
        .unwrap()["items"][0]["id"]
        .as_i64()
        .unwrap();
    db.write(|tx| macd::transition(tx, m2, Action::Approve, None, &op, false, t0 + 83 * MIN_MS))
        .unwrap()
        .unwrap();
    assert!(
        !db.read(|tx| macd::is_attr_flagged(tx, &uid, "port"))
            .unwrap()
    );
}

/// REQ: DSC-905 (AC 10) — when the definitive source goes silent and resolution falls back to a
/// secondary source with a different value, then returns, zero MACDs and zero history rows are
/// written; a manual edit writes one history row with `deciding_source = "manual"`.
#[test]
fn dsc_905_deciding_source_flip_raises_no_macd_and_writes_no_history() {
    let (_d, db) = db();
    let t0 = T0 * 1_000;

    let mut r_snmp = obs("snmp", "s1", "sw-p1", t0 / 1_000, t0);
    r_snmp.ci_category = Some(CiCategory::Device);
    r_snmp.ci_class = Some("computer".into());
    r_snmp.port = Some("gi1/0/1".into());
    r_snmp.macs = vec![mac(80)];

    let mut r_unifi = obs("unifi", "u1", "sw-u1", t0 / 1_000, t0);
    r_unifi.ci_category = Some(CiCategory::Device);
    r_unifi.ci_class = Some("computer".into());
    r_unifi.port = Some("port-1".into());
    r_unifi.macs = vec![mac(80)];

    ingest_at(&db, t0, vec![r_snmp, r_unifi]);
    let uid = uid_of(&db, "snmp", "s1", "sw-p1");
    end_learning(&db, t0 - 2 * DAY_MS);

    db.write(|tx| {
        resolve::replace_precedence(
            tx,
            &[PrecedenceRule {
                id: None,
                position: 0,
                ci_type: "device".into(),
                attribute: "port".into(),
                scope: String::new(),
                sources: vec!["snmp".into(), "unifi".into()],
                silent: "next".into(),
                hold_days: 7,
            }],
            "admin",
            "",
            false,
            t0 + 1_000,
        )?
        .unwrap();
        Ok(())
    })
    .unwrap();

    // Advance 30 h with only `unifi` still reporting `"port-1"` (`snmp` silent -> fallback).
    let t_sil = t0 + 30 * HOUR_MS;
    let mut u_fresh = obs("unifi", "u1", "sw-u1", t_sil / 1_000, t_sil);
    u_fresh.ci_category = Some(CiCategory::Device);
    u_fresh.ci_class = Some("computer".into());
    u_fresh.port = Some("port-1".into());
    u_fresh.macs = vec![mac(80)];
    ingest_at(&db, t_sil, vec![u_fresh]);

    let mid_res = db
        .read(|tx| resolve::resolve_ci(tx, &uid, t_sil))
        .unwrap()
        .unwrap();
    let mid_port = mid_res
        .attributes
        .iter()
        .find(|a| a.name == "port")
        .unwrap();
    assert_eq!(mid_port.value.as_deref(), Some("port-1"));
    assert!(mid_port.fallback.is_some());

    // `snmp` returns with its original `"gi1/0/1"`.
    let t_ret = t_sil + 15 * MIN_MS;
    let mut s_ret = obs("snmp", "s1", "sw-p1", t_ret / 1_000, t_ret);
    s_ret.ci_category = Some(CiCategory::Device);
    s_ret.ci_class = Some("computer".into());
    s_ret.port = Some("gi1/0/1".into());
    s_ret.macs = vec![mac(80)];
    ingest_at(&db, t_ret, vec![s_ret]);

    assert_eq!(
        db.read(|tx| macd::list_macd(tx, &MacdFilter::default(), t_ret))
            .unwrap()["total"],
        0
    );
    assert_eq!(
        db.read(|tx| macd::list_ci_history(tx, &uid, 50))
            .unwrap()
            .len(),
        0
    );

    // Manual edit writes 1 history row with `deciding_source = "manual"`.
    db.write(|tx| {
        resolve::put_ci_attribute(
            tx,
            &uid,
            "name",
            &AttrEditInput {
                manual_value: Some(Some("edge-host".into())),
                pin_source: None,
                protected: None,
                reason: Some("label".into()),
                dry_run: false,
            },
            true,
            "admin",
            t_ret + 1_000,
        )?
        .unwrap();
        Ok(())
    })
    .unwrap();
    let hist = db.read(|tx| macd::list_ci_history(tx, &uid, 50)).unwrap();
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0]["deciding_source"], "manual");
    assert_eq!(hist[0]["new_value"], "edge-host");
}

/// REQ: DSC-905 (AC 11) — `delete` fires for a non-randomised CI with `days_seen >= 3` whose
/// records have gone and whose CI-level `last_seen_ms` is older than 14 days; re-seeing withdraws
/// it; `days_seen < 3` and `randomised = 1` never trigger `delete`.
#[test]
fn dsc_905_delete_fires_from_registry_days_seen_after_record_expiry() {
    let (_d, db) = db();
    let t0 = T0 * 1_000;

    let see_reg = |mac_idx: usize, rec: &str, at: i64| {
        let mut r = obs("wrendns_registry", "node-a", rec, at / 1_000, at);
        r.ci_category = Some(CiCategory::Device);
        r.ci_class = Some("computer".into());
        r.macs = vec![mac(mac_idx)];
        ingest_at(&db, at, vec![r]);
    };

    // Device 90: seen on 3 distinct days.
    see_reg(90, "reg-90", t0);
    see_reg(90, "reg-90", t0 + DAY_MS);
    see_reg(90, "reg-90", t0 + 2 * DAY_MS);
    let uid90 = uid_of(&db, "wrendns_registry", "node-a", "reg-90");

    // Device 91: seen on only 2 distinct days -> must NOT fire delete.
    see_reg(91, "reg-91", t0);
    see_reg(91, "reg-91", t0 + DAY_MS);

    // Device 92: randomised MAC seen on 3 distinct days -> must NOT fire delete.
    for d in 0..3 {
        let at = t0 + d * DAY_MS;
        let mut r = obs("wrendns_registry", "node-a", "reg-92", at / 1_000, at);
        r.ci_category = Some(CiCategory::Device);
        r.ci_class = Some("phone".into());
        r.macs = vec![Mac::normalise("02:53:00:00:00:92").unwrap()];
        ingest_at(&db, at, vec![r]);
    }
    let uid92 = uid_of(&db, "wrendns_registry", "node-a", "reg-92");
    db.write(|tx| {
        Ok(tx
            .c
            .execute("UPDATE ci SET randomised = 1 WHERE uid = ?1", [&uid92])?)
    })
    .unwrap();

    end_learning(&db, t0 - 2 * DAY_MS);

    // Expire source records after 7 days; CI-level `last_seen_ms` remains intact.
    db.write(|tx| Ok(tx.c.execute("DELETE FROM source_record", [])?))
        .unwrap();

    let t_gone = t0 + 17 * DAY_MS;
    let raised = db.write(|tx| macd::scan_deletes(tx, t_gone)).unwrap();
    assert_eq!(raised, 1);
    let list = db
        .read(|tx| macd::list_macd(tx, &MacdFilter::default(), t_gone))
        .unwrap();
    assert_eq!(list["total"], 1);
    assert_eq!(list["items"][0]["kind"], "delete");
    assert_eq!(list["items"][0]["uid"], uid90);
    let del_id = list["items"][0]["id"].as_i64().unwrap();

    // Re-seeing device 90 withdraws the open delete MACD.
    see_reg(90, "reg-90", t_gone + MIN_MS);
    let withdrawn = db
        .read(|tx| macd::get_macd(tx, del_id, t_gone + MIN_MS))
        .unwrap()
        .unwrap();
    assert_eq!(withdrawn["state"], "rejected");
    assert_eq!(withdrawn["closure_reason"], "reverted");
    assert_eq!(withdrawn["display_state"], "Withdrawn");
}

/// REQ: DSC-905 (AC 12) — agent caps return 429 with `Retry-After` at 10/hour and 50 open;
/// detected queue caps at 200 open with `macd_detected_overflow`; pruning drops old closed MACDs
/// and history without ever dropping open MACDs.
#[test]
fn dsc_905_agent_caps_detected_overflow_and_retention() {
    let (_d, db) = db();
    let t0 = T0 * 1_000;
    let uid = seed_device(&db, 100, "cap-dev", "gi1/0/1", t0);
    let bot = agent("cap-bot", "tok-cap", Some("ops"));

    // 10 creations in an hour succeed; 11th returns 429 with Retry-After.
    for i in 0..10 {
        db.write(|tx| {
            macd::request_planned(
                tx,
                &MacdRequestInput {
                    kind: "change".into(),
                    uid: uid.clone(),
                    attribute: Some("port".into()),
                    from_value: None,
                    to_value: Some(format!("gi1/0/{i}")),
                    reason: Some("batch".into()),
                    dry_run: false,
                },
                &bot,
                t0 + i * 1_000,
            )
        })
        .unwrap()
        .unwrap();
    }
    let e_hr = db
        .write(|tx| {
            macd::request_planned(
                tx,
                &MacdRequestInput {
                    kind: "change".into(),
                    uid: uid.clone(),
                    attribute: Some("port".into()),
                    from_value: None,
                    to_value: Some("gi1/0/99".into()),
                    reason: Some("over hour cap".into()),
                    dry_run: false,
                },
                &bot,
                t0 + 11_000,
            )
        })
        .unwrap()
        .unwrap_err();
    assert_eq!(e_hr.status, 429);
    assert!(e_hr.retry_after.unwrap() >= 1);

    // Spread remaining 40 open requests across later hours to hit the 50 open cap.
    let mut now = t0 + 2 * HOUR_MS;
    for batch in 0..4 {
        for j in 0..10 {
            db.write(|tx| {
                macd::request_planned(
                    tx,
                    &MacdRequestInput {
                        kind: "change".into(),
                        uid: uid.clone(),
                        attribute: Some("port".into()),
                        from_value: None,
                        to_value: Some(format!("gi2/{batch}/{j}")),
                        reason: Some("spread".into()),
                        dry_run: false,
                    },
                    &bot,
                    now + j * 1_000,
                )
            })
            .unwrap()
            .unwrap();
        }
        now += 2 * HOUR_MS;
    }
    let e_open = db
        .write(|tx| {
            macd::request_planned(
                tx,
                &MacdRequestInput {
                    kind: "change".into(),
                    uid: uid.clone(),
                    attribute: Some("port".into()),
                    from_value: None,
                    to_value: Some("gi9/0/1".into()),
                    reason: Some("over open cap".into()),
                    dry_run: false,
                },
                &bot,
                now,
            )
        })
        .unwrap()
        .unwrap_err();
    assert_eq!(e_open.status, 429);
    assert!(e_open.retry_after.unwrap() >= 1);

    // Detected queue overflow at MAX_OPEN_DETECTED = 200.
    let (_d2, db2) = self::db();
    db2.write(|tx| {
        tx.set_meta("macd.dev_learning_secs", "0")?;
        tx.set_meta("macd.learning_started_ms", &(t0 - DAY_MS).to_string())?;
        Ok(())
    })
    .unwrap();
    for i in 0..201 {
        let u = seed_device(&db2, 200 + i, &format!("ov-{i}"), "gi1/0/1", t0);
        // Settle 2nd batch so `add` fires for each CI.
        let mut r = obs(
            "unifi",
            "u1",
            &format!("dev-{}", 200 + i),
            (t0 + 12 * MIN_MS) / 1_000,
            t0 + 12 * MIN_MS,
        );
        r.ci_category = Some(CiCategory::Device);
        r.ci_class = Some("computer".into());
        r.port = Some("gi1/0/1".into());
        r.macs = vec![mac(200 + i)];
        ingest_at(&db2, t0 + 12 * MIN_MS, vec![r]);
        let _ = u;
    }
    let overflow: i64 = db2
        .read(|tx| {
            Ok(tx
                .meta("macd_detected_overflow")?
                .and_then(|s| s.parse().ok())
                .unwrap_or(0))
        })
        .unwrap();
    assert_eq!(overflow, 1);

    // Retention pruning drops old closed MACDs and old history, keeps open MACDs.
    let old_ms = t0;
    let new_ms = t0 + 400 * DAY_MS;
    let open_id = insert_raw_macd(&db2, false, "requested", &uid, old_ms);
    let closed_id = insert_raw_macd(&db2, true, "done", &uid, old_ms);
    db2.write(|tx| {
        tx.c.execute("UPDATE macd SET closed_at = ?2 WHERE id = ?1", rusqlite::params![closed_id, old_ms])?;
        tx.c.execute(
            "INSERT INTO ci_attr_history (uid, attribute, old_value, new_value, deciding_source, at_ms)
             VALUES (?1, 'name', 'old', 'mid', 'manual', ?2)",
            rusqlite::params![uid, old_ms],
        )?;
        tx.c.execute(
            "INSERT INTO ci_attr_history (uid, attribute, old_value, new_value, deciding_source, at_ms)
             VALUES (?1, 'name', 'mid', 'new', 'manual', ?2)",
            rusqlite::params![uid, new_ms],
        )?;
        macd::prune(tx, new_ms)
    })
    .unwrap();
    assert!(
        db2.read(|tx| macd::get_macd(tx, open_id, new_ms))
            .unwrap()
            .is_some()
    );
    assert!(
        db2.read(|tx| macd::get_macd(tx, closed_id, new_ms))
            .unwrap()
            .is_none()
    );
    let hist_left: i64 = db2
        .read(|tx| {
            Ok(tx
                .c
                .query_row("SELECT COUNT(*) FROM ci_attr_history", [], |r| r.get(0))?)
        })
        .unwrap();
    assert_eq!(hist_left, 1);
}
