// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-904 (T31.14; ADR-1004 §§5–6, ADR-1118; Proposed ADR-1181) — tests for the attribute
//! catalog, five-step definitive-source resolution, silence handling (`next` fallback, `hold`,
//! stale hold with no fresh next, `source_silent` > 24 h), conflict detection/Accept/Keep/MACD,
//! ADR-910 default parity, admin-only `protected` and precedence, caps, backup/rebuild survival,
//! and `wren_app` isolation.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::redundant_closure_for_method_calls
)]

use std::net::IpAddr;
use std::sync::Arc;

use serde_json::{Value, json};
use wrendns_observation::{Address, CiCategory, Kind, Mac, NameKind, Observation, SourceSystem};

use crate::backup;
use crate::catalog::{
    self, DEVICE_NAME_ORDER, MAX_CONFLICT_MUTES, MAX_MANUAL_PER_CI, MAX_PINS_PER_CI,
    MAX_PRECEDENCE_RULES,
};
use crate::ingest::{self, Batch, Channel};
use crate::rebuild;
use crate::resolve::{self, AttrEditInput, ConflictFilter, PrecedenceRule};
use crate::store::{DAY, Db};
use crate::tests_11b::serve;
use crate::tests_11c::raw;

const T0: i64 = 1_800_000_000;
const MIN_MS: i64 = 60_000;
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

fn ingest(db: &Db, now_ms: i64, list: Vec<Observation>) {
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

fn ip(s: &str, class: u8) -> Address {
    Address {
        ip: s.parse::<IpAddr>().unwrap(),
        class,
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

fn attr_of<'a>(res: &'a resolve::CiResolution, name: &str) -> &'a resolve::ResolvedAttr {
    res.attributes.iter().find(|a| a.name == name).unwrap()
}

/// REQ: DSC-904 (T31.3 AC 1) — each of the five resolution steps overrides the next.
#[test]
fn dsc_904_five_step_resolution_order() {
    let (_d, db) = db();
    let now_ms = (T0 + 60) * 1_000;

    let mut r_unifi = obs("unifi", "u1", "sw-u1", T0, now_ms);
    r_unifi.location = Some("hq".into());
    r_unifi.ci_category = Some(CiCategory::Device);
    r_unifi.ci_class = Some("computer".into());
    r_unifi.model = Some("UnifiModel".into());
    r_unifi.macs = vec![mac(1)];

    let mut r_snmp = obs("snmp", "s1", "sw-s1", T0, now_ms);
    r_snmp.location = Some("hq".into());
    r_snmp.ci_category = Some(CiCategory::Device);
    r_snmp.ci_class = Some("computer".into());
    r_snmp.model = Some("SnmpModel".into());
    r_snmp.macs = vec![mac(1)];

    let mut r_ha = obs("home_assistant", "h1", "sw-h1", T0, now_ms);
    r_ha.location = Some("hq".into());
    r_ha.ci_category = Some(CiCategory::Device);
    r_ha.ci_class = Some("computer".into());
    r_ha.model = Some("HaModel".into());
    r_ha.macs = vec![mac(1)];

    let mut r_imp = obs("import", "i1", "sw-i1", T0, now_ms);
    r_imp.location = Some("hq".into());
    r_imp.ci_category = Some(CiCategory::Device);
    r_imp.ci_class = Some("computer".into());
    r_imp.model = Some("ImportModel".into());
    r_imp.macs = vec![mac(1)];

    ingest(&db, now_ms, vec![r_unifi, r_snmp, r_ha, r_imp]);
    let uid = uid_of(&db, "unifi", "u1", "sw-u1");

    // Step 5: built-in default (device.model => manual, unifi, snmp, home_assistant, import).
    let r5 = db
        .read(|tx| resolve::resolve_ci(tx, &uid, now_ms))
        .unwrap()
        .unwrap();
    let a5 = attr_of(&r5, "model");
    assert_eq!(a5.value.as_deref(), Some("UnifiModel"));
    assert_eq!(a5.decided_by_step, Some(5));

    // Step 4: global type+attribute rule overrides Step 5.
    db.write(|tx| {
        let rules = vec![PrecedenceRule {
            id: None,
            position: 0,
            ci_type: "device".into(),
            attribute: "model".into(),
            scope: String::new(),
            sources: vec!["snmp".into(), "unifi".into()],
            silent: "next".into(),
            hold_days: 7,
        }];
        assert!(resolve::replace_precedence(tx, &rules, "admin", "step4", false, now_ms)?.is_ok());
        Ok(())
    })
    .unwrap();
    let r4 = db
        .read(|tx| resolve::resolve_ci(tx, &uid, now_ms))
        .unwrap()
        .unwrap();
    let a4 = attr_of(&r4, "model");
    assert_eq!(a4.value.as_deref(), Some("SnmpModel"));
    assert_eq!(a4.decided_by_step, Some(4));

    // Step 3: scoped rule overrides Step 4.
    db.write(|tx| {
        let rules = vec![
            PrecedenceRule {
                id: None,
                position: 0,
                ci_type: "device".into(),
                attribute: "model".into(),
                scope: "location:hq".into(),
                sources: vec!["home_assistant".into(), "snmp".into()],
                silent: "next".into(),
                hold_days: 7,
            },
            PrecedenceRule {
                id: None,
                position: 1,
                ci_type: "device".into(),
                attribute: "model".into(),
                scope: String::new(),
                sources: vec!["snmp".into(), "unifi".into()],
                silent: "next".into(),
                hold_days: 7,
            },
        ];
        assert!(resolve::replace_precedence(tx, &rules, "admin", "step3", false, now_ms)?.is_ok());
        Ok(())
    })
    .unwrap();
    let r3 = db
        .read(|tx| resolve::resolve_ci(tx, &uid, now_ms))
        .unwrap()
        .unwrap();
    let a3 = attr_of(&r3, "model");
    assert_eq!(a3.value.as_deref(), Some("HaModel"));
    assert_eq!(a3.decided_by_step, Some(3));

    // Step 2: per-CI override list overrides Step 3.
    db.write(|tx| {
        assert!(
            resolve::put_ci_override(
                tx,
                &uid,
                &["import".into(), "unifi".into()],
                false,
                "op",
                "step2",
                false,
                now_ms
            )?
            .is_ok()
        );
        Ok(())
    })
    .unwrap();
    let r2 = db
        .read(|tx| resolve::resolve_ci(tx, &uid, now_ms))
        .unwrap()
        .unwrap();
    let a2 = attr_of(&r2, "model");
    assert_eq!(a2.value.as_deref(), Some("ImportModel"));
    assert_eq!(a2.decided_by_step, Some(2));

    // Step 1: per-CI attribute pin overrides Step 2.
    db.write(|tx| {
        let inp = AttrEditInput {
            pin_source: Some(Some("unifi:u1".into())),
            reason: Some("step1".into()),
            ..Default::default()
        };
        assert!(resolve::put_ci_attribute(tx, &uid, "model", &inp, false, "op", now_ms)?.is_ok());
        Ok(())
    })
    .unwrap();
    let r1 = db
        .read(|tx| resolve::resolve_ci(tx, &uid, now_ms))
        .unwrap()
        .unwrap();
    let a1 = attr_of(&r1, "model");
    assert_eq!(a1.value.as_deref(), Some("UnifiModel"));
    assert_eq!(a1.decided_by_step, Some(1));

    // Manual value + manual pin beats everything else.
    db.write(|tx| {
        let inp = AttrEditInput {
            manual_value: Some(Some("ManualModel".into())),
            pin_source: Some(Some("manual".into())),
            reason: Some("manual".into()),
            ..Default::default()
        };
        assert!(resolve::put_ci_attribute(tx, &uid, "model", &inp, false, "op", now_ms)?.is_ok());
        Ok(())
    })
    .unwrap();
    let rm = db
        .read(|tx| resolve::resolve_ci(tx, &uid, now_ms))
        .unwrap()
        .unwrap();
    let am = attr_of(&rm, "model");
    assert_eq!(am.value.as_deref(), Some("ManualModel"));
    assert_eq!(am.deciding_source.as_deref(), Some("manual"));
    assert_eq!(am.decided_by_step, Some(1));
}

/// REQ: DSC-904 (T31.3 AC 2) — silent definitive source falls back with badge under `next`,
/// holds stale value within `hold_days` under `hold` then falls back after, and raises
/// `source_silent` past 24 hours.
#[test]
fn dsc_904_silent_definitive_fallback_and_hold() {
    let (_d, db) = db();
    let old_ms = T0 * 1_000;
    let fresh_ms = (T0 + 2 * DAY) * 1_000; // 48 h later

    let mut r_unifi = obs("unifi", "u1", "dev-1", T0, old_ms);
    r_unifi.ci_category = Some(CiCategory::Device);
    r_unifi.model = Some("OldUnifiModel".into());
    r_unifi.macs = vec![mac(2)];

    let mut r_snmp = obs("snmp", "s1", "dev-1", T0 + 2 * DAY, fresh_ms);
    r_snmp.ci_category = Some(CiCategory::Device);
    r_snmp.model = Some("FreshSnmpModel".into());
    r_snmp.macs = vec![mac(2)];

    ingest(&db, old_ms, vec![r_unifi]);
    ingest(&db, fresh_ms, vec![r_snmp]);
    let uid = uid_of(&db, "unifi", "u1", "dev-1");

    // Default silent = "next": falls back to snmp with fallback badge referencing unifi.
    let res = db
        .read(|tx| resolve::resolve_ci(tx, &uid, fresh_ms))
        .unwrap()
        .unwrap();
    let a = attr_of(&res, "model");
    assert_eq!(a.value.as_deref(), Some("FreshSnmpModel"));
    assert_eq!(a.deciding_source.as_deref(), Some("snmp:s1"));
    assert!(!a.stale);
    let fb = a.fallback.as_ref().unwrap();
    assert_eq!(fb.definitive_source, "unifi:u1");
    assert_eq!(fb.definitive_value, "OldUnifiModel");
    assert_eq!(fb.age_secs, 2 * DAY);

    // source_silent finding for unifi:u1 (> 24 h silent), not snmp:s1.
    let silent = db
        .read(|tx| resolve::silent_findings(tx, fresh_ms))
        .unwrap();
    assert_eq!(silent.len(), 1);
    assert_eq!(silent[0].kind, "source_silent");
    assert_eq!(silent[0].source_system, "unifi");
    assert_eq!(silent[0].source_instance, "u1");

    // Switch to silent = "hold" with hold_days = 7.
    db.write(|tx| {
        let rules = vec![PrecedenceRule {
            id: None,
            position: 0,
            ci_type: "device".into(),
            attribute: "model".into(),
            scope: String::new(),
            sources: vec!["unifi".into(), "snmp".into()],
            silent: "hold".into(),
            hold_days: 7,
        }];
        assert!(resolve::replace_precedence(tx, &rules, "admin", "hold", false, fresh_ms)?.is_ok());
        Ok(())
    })
    .unwrap();

    // At 2 days (< 7 days): holds stale unifi value.
    let held = db
        .read(|tx| resolve::resolve_ci(tx, &uid, fresh_ms))
        .unwrap()
        .unwrap();
    let ah = attr_of(&held, "model");
    assert_eq!(ah.value.as_deref(), Some("OldUnifiModel"));
    assert!(ah.stale);
    assert!(ah.held);
    assert!(ah.fallback.is_none());

    // At 8 days (> 7 days): falls back to fresh snmp value.
    let later_ms = (T0 + 8 * DAY) * 1_000;
    let mut r_snmp2 = obs("snmp", "s1", "dev-1", T0 + 8 * DAY, later_ms);
    r_snmp2.ci_category = Some(CiCategory::Device);
    r_snmp2.model = Some("FreshSnmpModel2".into());
    r_snmp2.macs = vec![mac(2)];
    ingest(&db, later_ms, vec![r_snmp2]);

    let after = db
        .read(|tx| resolve::resolve_ci(tx, &uid, later_ms))
        .unwrap()
        .unwrap();
    let aa = attr_of(&after, "model");
    assert_eq!(aa.value.as_deref(), Some("FreshSnmpModel2"));
    assert!(!aa.stale);
    assert!(aa.fallback.is_some());
}

/// REQ: DSC-904 (T31.3 AC 11) — when `silent = "next"` finds no fresh next source, the last
/// value is held marked stale instead of showing empty.
#[test]
fn dsc_904_silent_definitive_with_no_fresh_next_holds_stale() {
    let (_d, db) = db();
    let old_ms = T0 * 1_000;
    let later_ms = old_ms + 40 * MIN_MS;

    let mut r = obs("unifi", "u1", "dev-stale", T0, old_ms);
    r.ci_category = Some(CiCategory::Device);
    r.model = Some("LastKnownModel".into());
    r.macs = vec![mac(3)];
    ingest(&db, old_ms, vec![r]);
    let uid = uid_of(&db, "unifi", "u1", "dev-stale");

    let res = db
        .read(|tx| resolve::resolve_ci(tx, &uid, later_ms))
        .unwrap()
        .unwrap();
    let a = attr_of(&res, "model");
    assert_eq!(a.value.as_deref(), Some("LastKnownModel"));
    assert!(a.stale);
    assert!(a.held);
    assert!(a.fallback.is_none());
}

/// REQ: DSC-904 (T31.3 AC 3) — set attributes never conflict; normalised-equal values never
/// conflict; stale, gone, or `wren_app` sources never conflict.
#[test]
fn dsc_904_sets_never_conflict_and_stale_never_conflicts() {
    let (_d, db) = db();
    let now_ms = (T0 + 1_200) * 1_000;

    let mut r1 = obs("unifi", "u1", "c1", T0 + 1_200, now_ms);
    r1.ci_category = Some(CiCategory::Device);
    r1.name = Some("Core Switch".into());
    r1.port = Some("Gi1/0/5".into());
    r1.macs = vec![mac(4)];
    r1.addresses = vec![ip("192.0.2.10", 1)];
    r1.attrs.insert("member_of".into(), json!(["staff", "lan"]));

    // Same name (case/whitespace) and same port (normalised), different group & address (sets).
    let mut r2 = obs("snmp", "s1", "c1", T0 + 1_200, now_ms);
    r2.ci_category = Some(CiCategory::Device);
    r2.name = Some("  core   switch ".into());
    r2.port = Some("gi 1/0/5".into());
    r2.macs = vec![mac(4)];
    r2.addresses = vec![ip("192.0.2.11", 3)];
    r2.attrs.insert("member_of".into(), json!(["mgmt"]));

    // Stale record with a different model must not raise a conflict.
    let mut r_stale = obs("home_assistant", "h1", "c1", T0, (T0) * 1_000);
    r_stale.ci_category = Some(CiCategory::Device);
    r_stale.model = Some("StaleOtherModel".into());
    r_stale.macs = vec![mac(4)];

    ingest(&db, T0 * 1_000, vec![r_stale]);
    ingest(&db, now_ms, vec![r1, r2]);
    let uid = uid_of(&db, "unifi", "u1", "c1");

    let res = db
        .read(|tx| resolve::resolve_ci(tx, &uid, now_ms))
        .unwrap()
        .unwrap();
    assert_eq!(res.conflict_count, 0);
    assert!(attr_of(&res, "name").conflict.is_none());
    assert!(attr_of(&res, "port").conflict.is_none());
    assert!(attr_of(&res, "model").conflict.is_none());

    let member_of = attr_of(&res, "member_of");
    assert!(member_of.conflict.is_none());
    assert_eq!(member_of.values, vec!["lan", "mgmt", "staff"]);

    let addrs = attr_of(&res, "addresses");
    assert!(addrs.conflict.is_none());
    assert_eq!(addrs.values, vec!["192.0.2.10", "192.0.2.11"]);
}

/// REQ: DSC-904 (T31.3 AC 4) — Accept pins and clears conflict without wasting a mute slot,
/// brand-new differing value re-opens, Keep mutes until expiry, and Raise MACD persists request.
#[test]
fn dsc_904_accept_pins_and_keep_mutes_until_expiry() {
    let (_d, db) = db();
    let now_ms = (T0 + 60) * 1_000;

    let mut r1 = obs("unifi", "u1", "k1", T0, now_ms);
    r1.ci_category = Some(CiCategory::Device);
    r1.model = Some("ModelA".into());
    r1.macs = vec![mac(5)];

    let mut r2 = obs("snmp", "s1", "k1", T0, now_ms);
    r2.ci_category = Some(CiCategory::Device);
    r2.model = Some("ModelB".into());
    r2.macs = vec![mac(5)];

    ingest(&db, now_ms, vec![r1, r2]);
    let uid = uid_of(&db, "unifi", "u1", "k1");

    // Conflict starts open.
    let list = db
        .read(|tx| resolve::list_conflicts(tx, &ConflictFilter::default(), now_ms))
        .unwrap();
    assert_eq!(list["total_open"], 1);

    // Raise MACD request (deduplicated).
    let macd_id = db
        .write(|tx| {
            let a = resolve::raise_conflict_macd(
                tx,
                &uid,
                "model",
                Some("ModelB"),
                "snmp:s1",
                "fix it",
                "op",
                false,
                now_ms,
            )?
            .unwrap();
            let b = resolve::raise_conflict_macd(
                tx,
                &uid,
                "model",
                Some("ModelB"),
                "snmp:s1",
                "fix it again",
                "op",
                false,
                now_ms,
            )?
            .unwrap();
            assert_eq!(a["id"], b["id"]);
            assert_eq!(b["existing"], true);
            Ok(a["id"].as_i64().unwrap())
        })
        .unwrap();
    assert!(macd_id > 0);

    // Keep with 1-hour expiry hides it from open, shows in muted, then expires.
    let exp = now_ms + 3_600_000;
    db.write(|tx| {
        assert!(
            resolve::keep_conflict(
                tx,
                &uid,
                "model",
                Some(exp),
                "later",
                false,
                "op",
                false,
                now_ms
            )?
            .is_ok()
        );
        Ok(())
    })
    .unwrap();
    let muted = db
        .read(|tx| {
            resolve::list_conflicts(
                tx,
                &ConflictFilter {
                    state: Some("muted".into()),
                    ..Default::default()
                },
                now_ms,
            )
        })
        .unwrap();
    assert_eq!(muted["total_open"], 0);
    assert_eq!(muted["total_muted"], 1);

    // After expiry (re-ingest fresh records so they stay fresh at exp + 1s).
    let after_ms = exp + 1_000;
    let mut r1b = obs("unifi", "u1", "k1", T0 + 3_661, after_ms);
    r1b.ci_category = Some(CiCategory::Device);
    r1b.model = Some("ModelA".into());
    r1b.macs = vec![mac(5)];
    let mut r2b = obs("snmp", "s1", "k1", T0 + 3_661, after_ms);
    r2b.ci_category = Some(CiCategory::Device);
    r2b.model = Some("ModelB".into());
    r2b.macs = vec![mac(5)];
    ingest(&db, after_ms, vec![r1b, r2b]);

    let reopened = db
        .read(|tx| resolve::list_conflicts(tx, &ConflictFilter::default(), after_ms))
        .unwrap();
    assert_eq!(reopened["total_open"], 1);

    // Accept snmp:s1: pins it, clears conflict without adding a mute.
    db.write(|tx| {
        assert!(
            resolve::accept_conflict(
                tx,
                &uid,
                "model",
                "snmp:s1",
                false,
                "op",
                "trust snmp",
                false,
                after_ms
            )?
            .is_ok()
        );
        Ok(())
    })
    .unwrap();
    let after_accept = db
        .read(|tx| resolve::resolve_ci(tx, &uid, after_ms))
        .unwrap()
        .unwrap();
    assert_eq!(
        attr_of(&after_accept, "model").value.as_deref(),
        Some("ModelB")
    );
    assert_eq!(attr_of(&after_accept, "model").decided_by_step, Some(1));
    assert_eq!(after_accept.conflict_count, 0);

    // A brand-new third value from unifi re-opens the conflict.
    let third_ms = after_ms + 60_000;
    let mut r1c = obs("unifi", "u1", "k1", T0 + 3_721, third_ms);
    r1c.ci_category = Some(CiCategory::Device);
    r1c.model = Some("ModelC".into());
    r1c.macs = vec![mac(5)];
    ingest(&db, third_ms, vec![r1c]);
    let third = db
        .read(|tx| resolve::resolve_ci(tx, &uid, third_ms))
        .unwrap()
        .unwrap();
    assert_eq!(third.conflict_count, 1);
}

/// REQ: DSC-904 (T31.3 AC 5) — default orders for `device.name` and `interface.addresses`
/// match ADR-910 (and ADR-923 unclassed claims / UniFi class-5 history).
#[test]
fn dsc_904_default_order_matches_adr_910() {
    assert_eq!(
        DEVICE_NAME_ORDER,
        &[
            "manual",
            "client_name",
            "ha_user",
            "local_record",
            "dns_ptr",
            "router_alias",
            "ha_integration",
            "dhcp_hostname",
            "mdns",
            "snmp",
            "import",
            "history",
        ]
    );

    let (_d, db) = db();
    let now_ms = (T0 + 60) * 1_000;
    let cases = [
        ("import", NameKind::Import, "n-import"),
        ("snmp", NameKind::Snmp, "n-snmp"),
        ("mdns", NameKind::Mdns, "n-mdns"),
        ("dhcp", NameKind::Unknown("dhcp_hostname".into()), "n-dhcp"),
        ("home_assistant", NameKind::HaIntegration, "n-ha-int"),
        ("unifi", NameKind::RouterAlias, "n-router"),
        ("config", NameKind::DnsPtr, "n-ptr"),
        ("config", NameKind::LocalRecord, "n-local"),
        ("home_assistant", NameKind::HaUser, "n-ha-user"),
        ("wrendns_registry", NameKind::ClientName, "n-client"),
    ];
    let mut batch = Vec::new();
    for (idx, (sys, nk, name)) in cases.iter().enumerate() {
        let mut r = obs(sys, "i1", &format!("nm-{idx}"), T0, now_ms);
        r.ci_category = Some(CiCategory::Device);
        r.name = Some((*name).into());
        r.name_kind = Some(nk.clone());
        r.macs = vec![mac(10)];
        batch.push(r);
    }
    ingest(&db, now_ms, batch);
    let uid = uid_of(&db, "wrendns_registry", "i1", "nm-9");
    let res = db
        .read(|tx| resolve::resolve_ci(tx, &uid, now_ms))
        .unwrap()
        .unwrap();
    assert_eq!(attr_of(&res, "name").value.as_deref(), Some("n-client"));

    // Verify ADR-910 address classes + ADR-923 unclassed claims.
    assert_eq!(catalog::address_class_of("unifi", 1), 1);
    assert_eq!(catalog::address_class_of("unifi", 5), 5);
    assert_eq!(catalog::address_class_of("neighbor", 2), 2);
    assert_eq!(catalog::address_class_of("snmp", 3), 3);
    assert_eq!(catalog::address_class_of("import", 4), 4);
    assert_eq!(catalog::address_class_of("home_assistant", 1), 6);
    assert_eq!(catalog::address_class_of("mdns", 1), 6);

    let (_d2, db2) = self::db();
    let mut a_hist = obs("unifi", "u-hist", "if-1", T0, now_ms);
    a_hist.ci_category = Some(CiCategory::Interface);
    a_hist.macs = vec![mac(11)];
    a_hist.addresses = vec![ip("192.0.2.50", 5)];
    let mut a_ha = obs("home_assistant", "h1", "if-1", T0, now_ms);
    a_ha.ci_category = Some(CiCategory::Interface);
    a_ha.macs = vec![mac(11)];
    a_ha.addresses = vec![ip("192.0.2.60", 1)];
    let mut a_live = obs("unifi", "u-live", "if-1", T0, now_ms);
    a_live.ci_category = Some(CiCategory::Interface);
    a_live.macs = vec![mac(11)];
    a_live.addresses = vec![ip("192.0.2.10", 1)];
    let mut a_nb = obs("neighbor", "n1", "if-1", T0, now_ms);
    a_nb.ci_category = Some(CiCategory::Interface);
    a_nb.macs = vec![mac(11)];
    a_nb.addresses = vec![ip("192.0.2.20", 2)];
    let mut a_arp = obs("snmp", "s1", "if-1", T0, now_ms);
    a_arp.ci_category = Some(CiCategory::Interface);
    a_arp.macs = vec![mac(11)];
    a_arp.addresses = vec![ip("192.0.2.30", 3)];
    let mut a_imp = obs("import", "i1", "if-1", T0, now_ms);
    a_imp.ci_category = Some(CiCategory::Interface);
    a_imp.macs = vec![mac(11)];
    a_imp.addresses = vec![ip("192.0.2.40", 4)];
    ingest(&db2, now_ms, vec![a_ha, a_hist, a_imp, a_arp, a_nb, a_live]);
    let if_uid = uid_of(&db2, "unifi", "u-live", "if-1");
    let if_res = db2
        .read(|tx| resolve::resolve_ci(tx, &if_uid, now_ms))
        .unwrap()
        .unwrap();
    assert_eq!(
        attr_of(&if_res, "addresses").values,
        vec![
            "192.0.2.10",
            "192.0.2.20",
            "192.0.2.30",
            "192.0.2.40",
            "192.0.2.50",
            "192.0.2.60",
        ]
    );
}

/// REQ: DSC-904 (T31.3 AC 8) — Operator gets 403 setting `protected`, toggling attr protection,
/// editing a protected manual value, or writing precedence; Admin gets 200.
#[tokio::test]
async fn dsc_904_protected_is_admin_only() {
    let (_d, db_raw) = db();
    let db = Arc::new(db_raw);
    let now_ms = (T0 + 10) * 1_000;
    let mut r = obs("unifi", "u1", "p1", T0, now_ms);
    r.ci_category = Some(CiCategory::Device);
    r.name = Some("fw-1".into());
    r.macs = vec![mac(20)];
    ingest(&db, now_ms, vec![r]);
    let uid = uid_of(&db, "unifi", "u1", "p1");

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

    // Precedence is admin-only.
    let prec_body = json!({ "rules": [{ "ci_type": "device", "attribute": "name", "sources": ["manual", "unifi"], "silent": "next", "hold_days": 7 }] }).to_string();
    let (st, _, _) = raw(addr, "PUT", "/api/v1/precedence", &oh, &prec_body).await;
    assert_eq!(st, 403);
    let (st, _, _) = raw(addr, "PUT", "/api/v1/precedence", &ah, &prec_body).await;
    assert_eq!(st, 200);

    // Operator cannot set CI protected.
    let prot_path = format!("/api/v1/cis/{uid}/attributes/protected");
    let (st, _, _) = raw(addr, "PUT", &prot_path, &oh, r#"{"protected":true}"#).await;
    assert_eq!(st, 403);

    // Operator may set protected: false on an unprotected attribute without tripping admin guard.
    let owner_path = format!("/api/v1/cis/{uid}/attributes/owner");
    let (st, _, _) = raw(
        addr,
        "PUT",
        &owner_path,
        &oh,
        r#"{"manual_value":"ops-team","protected":false}"#,
    )
    .await;
    assert_eq!(st, 200);

    // Operator cannot mark an attribute protected.
    let (st, _, _) = raw(
        addr,
        "PUT",
        &owner_path,
        &oh,
        r#"{"manual_value":"ops-team","protected":true}"#,
    )
    .await;
    assert_eq!(st, 403);

    // Admin marks attribute protected and edits it; Operator is then refused 403.
    let (st, _, _) = raw(
        addr,
        "PUT",
        &owner_path,
        &ah,
        r#"{"manual_value":"sec-team","protected":true}"#,
    )
    .await;
    assert_eq!(st, 200);
    let (st, _, _) = raw(
        addr,
        "PUT",
        &owner_path,
        &oh,
        r#"{"manual_value":"hijack"}"#,
    )
    .await;
    assert_eq!(st, 403);

    // Admin protects whole CI; Operator cannot change override or unprotect.
    let (st, _, _) = raw(addr, "PUT", &prot_path, &ah, r#"{"protected":true}"#).await;
    assert_eq!(st, 200);
    let (st, _, _) = raw(
        addr,
        "PUT",
        &format!("/api/v1/cis/{uid}/override"),
        &oh,
        r#"{"sources":["snmp"]}"#,
    )
    .await;
    assert_eq!(st, 403);
    let (st, _, _) = raw(addr, "PUT", &prot_path, &oh, r#"{"protected":false}"#).await;
    assert_eq!(st, 403);
}

/// REQ: DSC-904 (T31.3 AC 9) — caps: 64 pins+overrides, 32 manual attrs, 256 precedence rules,
/// and 1,024 conflict mutes (409 default, oldest-first eviction when `evict_oldest = true`).
#[test]
fn dsc_904_caps_and_oldest_mute() {
    let (_d, db) = db();
    let now_ms = (T0 + 10) * 1_000;

    // 256 precedence rules cap.
    let too_many_rules: Vec<PrecedenceRule> = (0..=MAX_PRECEDENCE_RULES)
        .map(|i| PrecedenceRule {
            id: None,
            position: i64::try_from(i).unwrap(),
            ci_type: "device".into(),
            attribute: "name".into(),
            scope: format!("location:site-{i}"),
            sources: vec!["manual".into()],
            silent: "next".into(),
            hold_days: 7,
        })
        .collect();
    db.write(|tx| {
        let (st, msg) =
            resolve::replace_precedence(tx, &too_many_rules, "admin", "cap", false, now_ms)?
                .unwrap_err();
        assert_eq!(st, 409);
        assert!(msg.contains("256"));
        Ok(())
    })
    .unwrap();

    // 64 pins + overrides cap on one CI.
    let mut r = obs("unifi", "u1", "cap-1", T0, now_ms);
    r.ci_category = Some(CiCategory::Device);
    r.macs = vec![mac(30)];
    ingest(&db, now_ms, vec![r]);
    let uid = uid_of(&db, "unifi", "u1", "cap-1");
    let too_many_ov: Vec<String> = (0..=MAX_PINS_PER_CI)
        .map(|i| format!("external_s{i}"))
        .collect();
    db.write(|tx| {
        let (st, msg) =
            resolve::put_ci_override(tx, &uid, &too_many_ov, true, "admin", "cap", false, now_ms)?
                .unwrap_err();
        assert_eq!(st, 409);
        assert!(msg.contains("64"));
        Ok(())
    })
    .unwrap();

    // 32 manual attributes cap on one CI.
    db.write(|tx| {
        for i in 0..MAX_MANUAL_PER_CI {
            tx.c.execute(
                "INSERT INTO ci_manual_attr (uid, attribute, value, protected, updated_at, updated_by)
                 VALUES (?1, ?2, 'v', 0, ?3, 'admin')",
                rusqlite::params![uid, format!("custom_{i}"), now_ms],
            )?;
        }
        let inp = AttrEditInput {
            manual_value: Some(Some("extra".into())),
            ..Default::default()
        };
        let (st, msg) = resolve::put_ci_attribute(tx, &uid, "owner", &inp, true, "admin", now_ms)?.unwrap_err();
        assert_eq!(st, 409);
        assert!(msg.contains("32"));
        Ok(())
    })
    .unwrap();

    // 1,024 conflict mutes cap: 409 by default, oldest-first eviction with evict_oldest = true.
    db.write(|tx| {
        for i in 0..MAX_CONFLICT_MUTES {
            tx.c.execute(
                "INSERT INTO conflict_mute (uid, attribute, definitive_value, reason, created_at, created_by)
                 VALUES (?1, 'model', 'v', 'r', ?2, 'op')",
                rusqlite::params![format!("ci_seed_{i:04}"), now_ms - 10_000 + i64::try_from(i).unwrap()],
            )?;
        }
        let (st, msg) = resolve::keep_conflict(tx, &uid, "model", None, "overflow", false, "op", false, now_ms)?.unwrap_err();
        assert_eq!(st, 409);
        assert!(msg.contains("1024"));

        let ok = resolve::keep_conflict(tx, &uid, "model", None, "evict", true, "op", false, now_ms)?.unwrap();
        assert_eq!(ok["evicted"], 1);
        let oldest_gone: i64 = tx.c.query_row(
            "SELECT COUNT(*) FROM conflict_mute WHERE uid = 'ci_seed_0000'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(oldest_gone, 0);
        let total: i64 = tx.c.query_row("SELECT COUNT(*) FROM conflict_mute", [], |r| r.get(0))?;
        assert_eq!(total, i64::try_from(MAX_CONFLICT_MUTES).unwrap());
        Ok(())
    })
    .unwrap();
}

/// REQ: DSC-904 — authored T31.14 tables and `ci.protected` survive both `rebuild` and
/// encrypted `backup` / `restore`.
#[test]
fn dsc_904_backup_and_rebuild_preserve_precedence_pins_and_mutes() {
    let (_d1, src) = db();
    let (_d2, dst) = db();
    let now_ms = (T0 + 10) * 1_000;

    let mut r1 = obs("unifi", "u1", "bk-1", T0, now_ms);
    r1.ci_category = Some(CiCategory::Device);
    r1.model = Some("UModel".into());
    r1.macs = vec![mac(40)];
    ingest(&src, now_ms, vec![r1]);
    let uid = uid_of(&src, "unifi", "u1", "bk-1");

    src.write(|tx| {
        let rules = vec![PrecedenceRule {
            id: None,
            position: 0,
            ci_type: "device".into(),
            attribute: "model".into(),
            scope: String::new(),
            sources: vec!["snmp".into(), "unifi".into()],
            silent: "hold".into(),
            hold_days: 5,
        }];
        resolve::replace_precedence(tx, &rules, "admin", "bk", false, now_ms)?.unwrap();
        resolve::put_ci_attribute(
            tx,
            &uid,
            "owner",
            &AttrEditInput {
                manual_value: Some(Some("infra".into())),
                protected: Some(true),
                ..Default::default()
            },
            true,
            "admin",
            now_ms,
        )?
        .unwrap();
        resolve::put_ci_attribute(
            tx,
            &uid,
            "protected",
            &AttrEditInput {
                protected: Some(true),
                ..Default::default()
            },
            true,
            "admin",
            now_ms,
        )?
        .unwrap();
        resolve::put_ci_override(
            tx,
            &uid,
            &["snmp".into()],
            true,
            "admin",
            "bk",
            false,
            now_ms,
        )?
        .unwrap();
        resolve::keep_conflict(
            tx, &uid, "model", None, "muted", false, "admin", false, now_ms,
        )?
        .unwrap();
        resolve::raise_conflict_macd(
            tx,
            &uid,
            "model",
            Some("SModel"),
            "snmp",
            "fix",
            "admin",
            false,
            now_ms,
        )?
        .unwrap();
        Ok(())
    })
    .unwrap();

    // Rebuild keeps every authored table and replays ci.protected.
    rebuild::rebuild(&src, now_ms + 1_000).unwrap();
    let after_reb = src
        .read(|tx| resolve::resolve_ci(tx, &uid, now_ms + 1_000))
        .unwrap()
        .unwrap();
    assert!(after_reb.protected);
    assert_eq!(after_reb.override_sources, vec!["snmp"]);
    assert_eq!(attr_of(&after_reb, "owner").value.as_deref(), Some("infra"));
    assert!(attr_of(&after_reb, "owner").attr_protected);
    assert_eq!(src.read(resolve::load_precedence).unwrap().len(), 1);

    // Backup -> restore preserves all T31.14 authored tables.
    let (bytes, _) = backup::create(&src, PASS, true, now_ms + 2_000).unwrap();
    backup::restore(&dst, &bytes, PASS, false, now_ms + 3_000).unwrap();
    let restored = dst
        .read(|tx| resolve::resolve_ci(tx, &uid, now_ms + 3_000))
        .unwrap()
        .unwrap();
    assert!(restored.protected);
    assert_eq!(restored.override_sources, vec!["snmp"]);
    assert_eq!(attr_of(&restored, "owner").value.as_deref(), Some("infra"));
    assert_eq!(dst.read(resolve::load_precedence).unwrap().len(), 1);
    let mutes: i64 = dst
        .read(|tx| {
            Ok(tx
                .c
                .query_row("SELECT COUNT(*) FROM conflict_mute", [], |r| r.get(0))?)
        })
        .unwrap();
    let macds: i64 = dst
        .read(|tx| {
            Ok(tx
                .c
                .query_row("SELECT COUNT(*) FROM conflict_macd_request", [], |r| {
                    r.get(0)
                })?)
        })
        .unwrap();
    assert_eq!(mutes, 1);
    assert_eq!(macds, 1);
}

/// REQ: DSC-904 — `wren_app` is rejected with 422 in precedence, pins, and overrides, and never
/// enters merged attributes or conflict detection.
#[test]
fn dsc_904_wren_app_never_in_precedence_or_conflicts() {
    let (_d, db) = db();
    let now_ms = (T0 + 10) * 1_000;
    let mut r = obs("unifi", "u1", "wa-1", T0, now_ms);
    r.ci_category = Some(CiCategory::Device);
    r.name = Some("laptop".into());
    r.macs = vec![mac(50)];
    ingest(&db, now_ms, vec![r]);
    let uid = uid_of(&db, "unifi", "u1", "wa-1");

    // Validation refuses wren_app and wren_app:<inst>.
    db.write(|tx| {
        let bad_rule = vec![PrecedenceRule {
            id: None,
            position: 0,
            ci_type: "device".into(),
            attribute: "name".into(),
            scope: String::new(),
            sources: vec!["wren_app".into()],
            silent: "next".into(),
            hold_days: 7,
        }];
        assert_eq!(
            resolve::replace_precedence(tx, &bad_rule, "admin", "bad", false, now_ms)?
                .unwrap_err()
                .0,
            422
        );
        assert_eq!(
            resolve::put_ci_override(
                tx,
                &uid,
                &["wren_app:desktop".into()],
                true,
                "admin",
                "bad",
                false,
                now_ms
            )?
            .unwrap_err()
            .0,
            422
        );
        assert_eq!(
            resolve::put_ci_attribute(
                tx,
                &uid,
                "name",
                &AttrEditInput {
                    pin_source: Some(Some("wren_app".into())),
                    ..Default::default()
                },
                true,
                "admin",
                now_ms
            )?
            .unwrap_err()
            .0,
            422
        );
        assert_eq!(
            resolve::accept_conflict(
                tx, &uid, "name", "wren_app", true, "admin", "bad", false, now_ms
            )?
            .unwrap_err()
            .0,
            422
        );
        Ok(())
    })
    .unwrap();

    // Even if a wren_app row is linked in xwalk, extract_attr / resolver ignore it.
    let mut app_obs = obs("wren_app", "app-1", "report-1", T0, now_ms);
    app_obs.name = Some("SpoofedAppName".into());
    assert_eq!(
        catalog::extract_attr(&app_obs, None, "device", "name"),
        Vec::<catalog::ExtractedValue>::new()
    );
}
