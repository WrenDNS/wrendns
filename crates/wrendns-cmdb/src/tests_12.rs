// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-920, DSC-921 (T31.12; ADR-1118 point 6; Proposed ADR-1171) - tests for the matching
//! engine, ranked serials, stack identity, MAC strength table, location scoping, class
//! compatibility, quarantine, review queue, order independence, `wren_app` isolation, read models,
//! and REST API including node hint write-back.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::redundant_closure_for_method_calls
)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path as AxPath, State};
use axum::response::IntoResponse;
use axum::routing::{post, put};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde_json::{Value, json};
use wrendns_observation::{
    Address, CiCategory, Kind, Mac, Observation, Serial, SerialRank, SerialRole, SourceSystem,
};

use crate::client::HttpFeed;
use crate::identity;
use crate::ingest::{self, Batch, Channel};
use crate::matching::{
    self, Compat, MacBand, MatchingSettings, class_compat, evaluate_mac_strength,
};
use crate::queries;
use crate::review::{self, QUARANTINE_CAP, ResolveQuarantineInput, ResolveReviewInput};
use crate::signin::keys::{Bundle, Jwk, Jwks, Member, kid_of};
use crate::signin::{self, Signin};
use crate::store::{DAY, Db};
use crate::tests_11b::serve;
use crate::tests_11c::raw;

const T0: i64 = 1_800_000_000;
const HOUR: i64 = 3600;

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

fn ingest(db: &Db, now_ms: i64, list: Vec<Observation>) -> (ingest::Summary, Vec<ingest::Refused>) {
    let vals: Vec<Value> = list
        .into_iter()
        .map(|o| serde_json::to_value(o.finish().unwrap()).unwrap())
        .collect();
    db.write(|tx| {
        let mut b = Batch::start(tx, "node-a", now_ms, 0)?;
        ingest::ingest_values(tx, &mut b, vals, Channel::Feed)
    })
    .unwrap()
}

fn global_mac(i: usize) -> Mac {
    // OUI 00:53:00 (globally administered; bit 1 of first octet is 0).
    let s = format!("00:53:00:00:{:02x}:{:02x}", (i >> 8) & 0xff, i & 0xff);
    Mac::normalise(&s).unwrap()
}

fn local_mac(i: usize) -> Mac {
    // Locally administered (bit 1 of first octet is 1).
    let s = format!("02:53:00:00:{:02x}:{:02x}", (i >> 8) & 0xff, i & 0xff);
    Mac::normalise(&s).unwrap()
}

fn ip(s: &str) -> Address {
    Address {
        ip: s.parse::<IpAddr>().unwrap(),
        class: 1,
    }
}

fn serial(val: &str, rank: SerialRank, role: SerialRole) -> Serial {
    Serial {
        value: val.to_owned(),
        rank,
        role,
    }
}

fn count(db: &Db, sql: &str) -> i64 {
    db.read(|tx| Ok(tx.c.query_row(sql, [], |r| r.get(0))?))
        .unwrap()
}

fn uid_of(db: &Db, sys: &str, inst: &str, rec: &str) -> Option<String> {
    db.read(|tx| {
        let r = identity::lookup(tx, sys, inst, rec)?;
        match r {
            Some(l) if l.state != "unlinked" && l.state != "muted" => {
                Ok(Some(identity::resolve(tx, &l.uid)?))
            }
            _ => Ok(None),
        }
    })
    .unwrap()
}

fn xwalk_state(db: &Db, sys: &str, inst: &str, rec: &str) -> Option<(String, String)> {
    use rusqlite::{OptionalExtension, params};
    db.read(|tx| {
        Ok(tx
            .c
            .query_row(
                "SELECT uid, state FROM xwalk
                 WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3",
                params![sys, inst, rec],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    })
    .unwrap()
}

/// REQ: DSC-920 (AC 1; design section 5.1) - evaluates Steps 1, 2, 3, 4, 5, mint, and keyless in
/// precedence order, including non-authoritative Step 1 contradiction re-check.
#[test]
fn dsc_920_matching_steps_in_order() {
    let (_d, db) = db();
    let now = (T0 + 10) * 1000;

    // Seed CI A (serial SN-A, MAC 00:53:00:00:00:01, fqdn a.example.test, name host-a, loc site-a)
    // and CI B (serial SN-B, MAC 00:53:00:00:00:02, loc site-a).
    let mut a = obs("unifi", "u1", "a1", T0, now);
    a.location = Some("site-a".into());
    a.ci_category = Some(CiCategory::Device);
    a.ci_class = Some("network".into());
    a.name = Some("host-a".into());
    a.fqdn = Some("a.example.test".into());
    a.serials = vec![serial(
        "SER-ALPHA",
        SerialRank::Identity,
        SerialRole::Chassis,
    )];
    a.macs = vec![global_mac(1)];
    a.addresses = vec![ip("192.0.2.10")];

    let mut b = obs("unifi", "u1", "b1", T0, now);
    b.location = Some("site-a".into());
    b.ci_category = Some(CiCategory::Device);
    b.ci_class = Some("network".into());
    b.name = Some("host-b".into());
    b.serials = vec![serial(
        "SER-BRAVO",
        SerialRank::Identity,
        SerialRole::Chassis,
    )];
    b.macs = vec![global_mac(2)];

    ingest(&db, now, vec![a, b]);
    let ua = uid_of(&db, "unifi", "u1", "a1").unwrap();
    let ub = uid_of(&db, "unifi", "u1", "b1").unwrap();
    assert_ne!(ua, ub);

    // Step 2 (serial SER-ALPHA) beats Step 3 (MAC 00:53:00:00:00:02 of CI B).
    let mut s2 = obs("snmp", "s1", "r-s2", T0, now + 1000);
    s2.location = Some("site-a".into());
    s2.ci_category = Some(CiCategory::Device);
    s2.ci_class = Some("network".into());
    s2.serials = vec![serial(
        "SER-ALPHA",
        SerialRank::Identity,
        SerialRole::Chassis,
    )];
    s2.macs = vec![global_mac(2)];
    ingest(&db, now + 1000, vec![s2]);
    assert_eq!(uid_of(&db, "snmp", "s1", "r-s2"), Some(ua.clone()));

    // Step 1 non-authoritative crosswalk hit re-checked: use a dedicated CI C (global_mac(3)) since
    // s2 intentionally placed global_mac(2) on both ua and ub (marking global_mac(2) shared).
    let mut c = obs("unifi", "u1", "c1", T0, now + 1500);
    c.location = Some("site-a".into());
    c.ci_category = Some(CiCategory::Device);
    c.ci_class = Some("network".into());
    c.serials = vec![serial(
        "SER-CHARLIE",
        SerialRank::Identity,
        SerialRole::Chassis,
    )];
    c.macs = vec![global_mac(3)];
    ingest(&db, now + 1500, vec![c]);
    let uc = uid_of(&db, "unifi", "u1", "c1").unwrap();

    let mut na1 = obs("mdns", "m1", "na-rec", T0, now + 2000);
    na1.location = Some("site-a".into());
    na1.ci_category = Some(CiCategory::Device);
    na1.ci_class = Some("network".into());
    na1.macs = vec![global_mac(3)];
    ingest(&db, now + 2000, vec![na1]);
    assert_eq!(uid_of(&db, "mdns", "m1", "na-rec"), Some(uc));

    let mut na2 = obs("mdns", "m1", "na-rec", T0 + HOUR, now + HOUR * 1000);
    na2.location = Some("site-a".into());
    na2.ci_category = Some(CiCategory::Device);
    na2.ci_class = Some("network".into());
    na2.serials = vec![serial(
        "SER-ALPHA",
        SerialRank::Identity,
        SerialRole::Chassis,
    )];
    na2.macs = vec![global_mac(1)];
    ingest(&db, now + HOUR * 1000, vec![na2]);
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM review WHERE reason = 'non_auth_contradiction' AND state = 'open'"
        ),
        1
    );

    // Step 4 (FQDN) proposes only, does not link.
    let mut fq = obs("import", "i1", "r-fq", T0, now + 3000);
    fq.location = Some("site-a".into());
    fq.ci_category = Some(CiCategory::Device);
    fq.ci_class = Some("network".into());
    fq.fqdn = Some("a.example.test".into());
    fq.macs = vec![global_mac(99)];
    ingest(&db, now + 3000, vec![fq]);
    assert_ne!(uid_of(&db, "import", "i1", "r-fq"), Some(ua.clone()));
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM review WHERE reason = 'fqdn_match' AND state = 'open'"
        ),
        1
    );

    // Step 5 (name + addr + location) flags only, does not link.
    let mut st5 = obs("import", "i1", "r-s5", T0, now + 4000);
    st5.location = Some("site-a".into());
    st5.ci_category = Some(CiCategory::Device);
    st5.ci_class = Some("network".into());
    st5.name = Some("host-a".into());
    st5.addresses = vec![ip("192.0.2.10")];
    ingest(&db, now + 4000, vec![st5]);
    assert_eq!(uid_of(&db, "import", "i1", "r-s5"), None);
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM review WHERE reason = 'name_addr_flag' AND state = 'open'"
        ),
        1
    );
}

/// REQ: DSC-920 (AC 1; design section 5.4) - all seven worked examples from section 5.4 plus
/// custom threshold settings.
#[test]
fn dsc_920_mac_strength_table() {
    let cfg = MatchingSettings::default();
    // Pure formula table check.
    let table = [
        (1, 1, MacBand::Link),     // phone lease (1, 1.0)
        (0, 1, MacBand::None),     // rotated randomised MAC (0, 0.0)
        (50, 50, MacBand::Link),   // 48-port switch (50, 1.0)
        (1, 50, MacBand::None),    // switch + 1 client MAC (1, 0.02)
        (147, 196, MacBand::Link), // 4-member stack, 1 member replaced (147, 0.75)
        (48, 72, MacBand::Link),   // line card moved to B (48, 0.67)
        (24, 72, MacBand::Review), // line card left A (24, 0.33)
        (1, 1, MacBand::Link),     // laptop Wi-Fi+Eth seen on Eth only (1, 1.0)
        (1, 3, MacBand::Review),   // single MAC against 3-MAC obs (1, 0.33)
        (1, 2, MacBand::Review),   // single MAC against 2-MAC obs (n < min(2, 2))
    ];
    for (n, o_len, expected) in table {
        assert_eq!(
            evaluate_mac_strength(n, o_len, &cfg),
            expected,
            "n={n}, o_len={o_len}"
        );
    }

    // Custom thresholds: 0.75 drops to review when link_strength = 0.8.
    let strict = MatchingSettings {
        link_strength: 0.8,
        review_strength: 0.3,
        ..cfg.clone()
    };
    assert_eq!(evaluate_mac_strength(3, 4, &strict), MacBand::Review);
    assert_eq!(evaluate_mac_strength(1, 4, &strict), MacBand::None);

    // End-to-end ingestion verification for the 7 scenarios.
    let (_d, db) = db();
    let now = (T0 + 10) * 1000;

    // 1. Phone lease (1 MAC) -> link.
    let mut p1 = obs("unifi", "u1", "phone-1", T0, now);
    p1.location = Some("home".into());
    p1.ci_category = Some(CiCategory::Device);
    p1.ci_class = Some("phone".into());
    p1.macs = vec![global_mac(10)];
    let mut p2 = obs("home_assistant", "h1", "phone-ha", T0, now + 1000);
    p2.location = Some("home".into());
    p2.ci_category = Some(CiCategory::Device);
    p2.ci_class = Some("phone".into());
    p2.macs = vec![global_mac(10)];
    ingest(&db, now + 1000, vec![p1, p2]);
    assert_eq!(
        uid_of(&db, "unifi", "u1", "phone-1"),
        uid_of(&db, "home_assistant", "h1", "phone-ha")
    );

    // 2. Randomised MAC rotation -> new CI marked randomised.
    let mut r1 = obs("unifi", "u1", "rand-1", T0, now + 2000);
    r1.location = Some("home".into());
    r1.ci_category = Some(CiCategory::Device);
    r1.ci_class = Some("phone".into());
    r1.macs = vec![local_mac(20)];
    ingest(&db, now + 2000, vec![r1]);
    let ur = uid_of(&db, "unifi", "u1", "rand-1").unwrap();
    assert_eq!(
        db.read(|tx| Ok(tx.c.query_row(
            "SELECT randomised FROM ci WHERE uid = ?1",
            [&ur],
            |r| { r.get::<_, i64>(0) }
        )?))
        .unwrap(),
        1
    );

    // 3 & 4. 48-port switch (50 MACs) + client sharing 1 port MAC -> switch matches switch, never
    // links to client, and the shared MAC is recorded in `shared_mac`.
    let sw_macs: Vec<Mac> = (100..150).map(global_mac).collect();
    let mut client = obs("unifi", "u1", "cli-shared", T0, now + 3000);
    client.location = Some("home".into());
    client.ci_category = Some(CiCategory::Device);
    client.ci_class = Some("network".into());
    client.macs = vec![global_mac(100)];
    let mut sw1 = obs("snmp", "s1", "sw-1", T0, now + 3100);
    sw1.location = Some("home".into());
    sw1.ci_category = Some(CiCategory::Device);
    sw1.ci_class = Some("network".into());
    sw1.macs = sw_macs.clone();
    let mut sw2 = obs("unifi", "u1", "sw-u1", T0, now + 3200);
    sw2.location = Some("home".into());
    sw2.ci_category = Some(CiCategory::Device);
    sw2.ci_class = Some("network".into());
    sw2.macs = sw_macs;
    ingest(&db, now + 3200, vec![client, sw1, sw2]);
    let u_cli = uid_of(&db, "unifi", "u1", "cli-shared").unwrap();
    let u_sw1 = uid_of(&db, "snmp", "s1", "sw-1").unwrap();
    let u_sw2 = uid_of(&db, "unifi", "u1", "sw-u1").unwrap();
    assert_ne!(u_sw1, u_cli);
    assert_eq!(u_sw1, u_sw2);
    assert!(
        count(
            &db,
            &format!(
                "SELECT COUNT(*) FROM shared_mac WHERE mac = '{}'",
                global_mac(100)
            )
        ) >= 1
    );

    // 5. Four-member stack, one member replaced (147 of 196 retained -> s = 0.75 -> link;
    // member serial change 1 of 4 is an asset event, not a review).
    let mut stk1 = obs("snmp", "s1", "stk-1", T0, now + 4000);
    stk1.location = Some("home".into());
    stk1.ci_category = Some(CiCategory::Device);
    stk1.ci_class = Some("network".into());
    stk1.macs = (200..396).map(global_mac).collect();
    stk1.serials = (1..=4)
        .map(|i| serial(&format!("MEM-{i}"), SerialRank::Asset, SerialRole::Member))
        .collect();
    ingest(&db, now + 4000, vec![stk1]);
    let u_stk = uid_of(&db, "snmp", "s1", "stk-1").unwrap();

    let mut stk2 = obs("unifi", "u1", "stk-u", T0, now + 4100);
    stk2.location = Some("home".into());
    stk2.ci_category = Some(CiCategory::Device);
    stk2.ci_class = Some("network".into());
    stk2.macs = (249..445).map(global_mac).collect();
    stk2.serials = vec![
        serial("MEM-1", SerialRank::Asset, SerialRole::Member),
        serial("MEM-2", SerialRank::Asset, SerialRole::Member),
        serial("MEM-3", SerialRank::Asset, SerialRole::Member),
        serial("MEM-4-NEW", SerialRank::Asset, SerialRole::Member),
    ];
    ingest(&db, now + 4100, vec![stk2]);
    assert_eq!(uid_of(&db, "unifi", "u1", "stk-u"), Some(u_stk));
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM review WHERE reason = 'stack_churn' AND state = 'open'"
        ),
        0
    );

    // 6. 24-port line card moved from chassis A to chassis B: B has 48+24=72 (B: 48/72=0.67 link,
    // A: 24/72=0.33 review). B wins and asset serial move is recorded.
    let card_macs: Vec<Mac> = (600..624).map(global_mac).collect();
    let mut ch_a = obs("snmp", "s1", "ch-a", T0, now + 5000);
    ch_a.location = Some("home".into());
    ch_a.ci_category = Some(CiCategory::Device);
    ch_a.ci_class = Some("network".into());
    ch_a.macs = (500..548)
        .map(global_mac)
        .chain(card_macs.clone())
        .collect();
    ch_a.serials = vec![serial("LC-24", SerialRank::Asset, SerialRole::Module)];

    let mut ch_b = obs("snmp", "s1", "ch-b", T0, now + 5100);
    ch_b.location = Some("home".into());
    ch_b.ci_category = Some(CiCategory::Device);
    ch_b.ci_class = Some("network".into());
    ch_b.macs = (700..748).map(global_mac).collect();
    ingest(&db, now + 5100, vec![ch_a, ch_b]);
    let u_a = uid_of(&db, "snmp", "s1", "ch-a").unwrap();
    let u_b = uid_of(&db, "snmp", "s1", "ch-b").unwrap();

    let mut moved = obs("unifi", "u1", "ch-b-u", T0, now + 5200);
    moved.location = Some("home".into());
    moved.ci_category = Some(CiCategory::Device);
    moved.ci_class = Some("network".into());
    moved.macs = (700..748).map(global_mac).chain(card_macs).collect();
    moved.serials = vec![serial("LC-24", SerialRank::Asset, SerialRole::Module)];
    ingest(&db, now + 5200, vec![moved]);
    assert_eq!(uid_of(&db, "unifi", "u1", "ch-b-u"), Some(u_b.clone()));
    assert_ne!(u_a, u_b);
    assert!(
        count(
            &db,
            "SELECT COUNT(*) FROM decision WHERE kind = 'asset_move'"
        ) >= 1
    );

    // 7. Laptop with Wi-Fi and Ethernet seen on Ethernet only (1/1 -> 1.0 -> link).
    let mut lap1 = obs("unifi", "u1", "lap-1", T0, now + 6000);
    lap1.location = Some("home".into());
    lap1.ci_category = Some(CiCategory::Device);
    lap1.ci_class = Some("computer".into());
    lap1.macs = vec![global_mac(900), global_mac(901)];
    let mut lap2 = obs("home_assistant", "h1", "lap-eth", T0, now + 6100);
    lap2.location = Some("home".into());
    lap2.ci_category = Some(CiCategory::Device);
    lap2.ci_class = Some("computer".into());
    lap2.macs = vec![global_mac(900)];
    ingest(&db, now + 6100, vec![lap1, lap2]);
    assert_eq!(
        uid_of(&db, "unifi", "u1", "lap-1"),
        uid_of(&db, "home_assistant", "h1", "lap-eth")
    );
}

/// REQ: DSC-920 (design section 5.5) - locally administered MACs never match across locations;
/// globally administered MACs move in a later window, review in the same window; low location
/// confidence (< 50) downgrades MAC links to review.
#[test]
fn dsc_920_location_scope_and_move_rule() {
    let (_d, db) = db();
    let now = (T0 + 10) * 1000;

    // Locally administered MAC across two locations stays two CIs.
    let mut l1 = obs("unifi", "u1", "loc-1", T0, now);
    l1.location = Some("site-a".into());
    l1.macs = vec![local_mac(1)];
    let mut l2 = obs("unifi", "u2", "loc-2", T0 + HOUR, now + HOUR * 1000);
    l2.location = Some("site-b".into());
    l2.macs = vec![local_mac(1)];
    ingest(&db, now + HOUR * 1000, vec![l1, l2]);
    assert_ne!(
        uid_of(&db, "unifi", "u1", "loc-1"),
        uid_of(&db, "unifi", "u2", "loc-2")
    );

    // Globally administered MAC in two locations in the SAME window -> mac_multi_location review.
    let mut g1 = obs("unifi", "u1", "g-1", T0, now);
    g1.location = Some("site-a".into());
    g1.macs = vec![global_mac(50)];
    let mut g2 = obs("unifi", "u2", "g-2", T0, now + 1000);
    g2.location = Some("site-b".into());
    g2.macs = vec![global_mac(50)];
    ingest(&db, now + 1000, vec![g1, g2]);
    assert_ne!(
        uid_of(&db, "unifi", "u1", "g-1"),
        uid_of(&db, "unifi", "u2", "g-2")
    );
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM review WHERE reason = 'mac_multi_location' AND state = 'open'"
        ),
        1
    );

    // Globally administered MAC seen in site-b in a LATER window -> moves and keeps CI.
    let mut g3 = obs("unifi", "u3", "g-3", T0 + HOUR, now + HOUR * 1000);
    g3.location = Some("site-b".into());
    g3.macs = vec![global_mac(50)];
    ingest(&db, now + HOUR * 1000, vec![g3]);
    assert_eq!(
        uid_of(&db, "unifi", "u1", "g-1"),
        uid_of(&db, "unifi", "u3", "g-3")
    );

    // Low-confidence location (< 50) downgrades MAC link to review.
    db.write(|tx| {
        tx.c.execute(
            "INSERT INTO site_xwalk (location, source_system, source_instance, source_site_id,
                                     method, confidence, first_seen, last_seen)
             VALUES ('site-c', 'import', 'low', '', 'address', 40, ?1, ?1)",
            [now],
        )?;
        Ok(())
    })
    .unwrap();
    let mut lc1 = obs("unifi", "u1", "lc-1", T0, now);
    lc1.location = Some("site-c".into());
    lc1.macs = vec![global_mac(60)];
    let mut lc2 = obs("import", "low", "lc-2", T0, now + 2000);
    lc2.macs = vec![global_mac(60)];
    ingest(&db, now + 2000, vec![lc1, lc2]);
    assert_eq!(uid_of(&db, "import", "low", "lc-2"), None);
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM review WHERE reason = 'mac_review_band' AND state = 'open'"
        ),
        1
    );
}

/// REQ: DSC-920 (AC 2; design sections 5.2 and 5.3) - identity-bearing serial links globally
/// across sources, and `source_config.identity_serials` promotes non-member/non-module asset serials.
#[test]
fn dsc_920_identity_serial_links_across_sources() {
    let (_d, db) = db();
    let now = (T0 + 10) * 1000;

    let mut u = obs("unifi", "u1", "sw-u", T0, now);
    u.location = Some("site-a".into());
    u.ci_category = Some(CiCategory::Device);
    u.ci_class = Some("network".into());
    u.serials = vec![serial(
        "CHASSIS-900",
        SerialRank::Identity,
        SerialRole::Chassis,
    )];

    let mut s = obs("snmp", "s1", "sw-s", T0, now + 1000);
    s.location = Some("site-b".into());
    s.ci_category = Some(CiCategory::Device);
    s.ci_class = Some("network".into());
    s.serials = vec![serial(
        "CHASSIS-900",
        SerialRank::Identity,
        SerialRole::Chassis,
    )];

    ingest(&db, now + 1000, vec![u, s]);
    assert_eq!(
        uid_of(&db, "unifi", "u1", "sw-u"),
        uid_of(&db, "snmp", "s1", "sw-s")
    );

    // Promote Home Assistant asset serials via source_config.
    db.write(|tx| {
        tx.c.execute(
            "INSERT INTO source_config (source_system, source_instance, authoritative, identity_serials, updated_at, updated_by)
             VALUES ('home_assistant', 'ha-1', NULL, 1, ?1, 'admin')",
            [now],
        )?;
        Ok(())
    })
    .unwrap();
    let mut h1 = obs("home_assistant", "ha-1", "dev-1", T0, now + 2000);
    h1.ci_category = Some(CiCategory::Device);
    h1.ci_class = Some("iot".into());
    h1.serials = vec![serial("HA-SN-1", SerialRank::Asset, SerialRole::Unknown)];
    let mut h2 = obs("import", "imp", "imp-1", T0, now + 3000);
    h2.ci_category = Some(CiCategory::Device);
    h2.ci_class = Some("iot".into());
    h2.serials = vec![serial("HA-SN-1", SerialRank::Identity, SerialRole::Chassis)];
    ingest(&db, now + 3000, vec![h1, h2]);
    assert_eq!(
        uid_of(&db, "home_assistant", "ha-1", "dev-1"),
        uid_of(&db, "import", "imp", "imp-1")
    );
}

/// REQ: DSC-920 (AC 2) - an asset-bearing serial never links two records.
#[test]
fn dsc_920_asset_serial_never_links() {
    let (_d, db) = db();
    let now = (T0 + 10) * 1000;

    let mut a = obs("snmp", "s1", "a", T0, now);
    a.ci_category = Some(CiCategory::Device);
    a.ci_class = Some("network".into());
    a.serials = vec![serial("MOD-42", SerialRank::Asset, SerialRole::Module)];
    a.macs = vec![global_mac(1)];

    let mut b = obs("snmp", "s2", "b", T0, now + 1000);
    b.ci_category = Some(CiCategory::Device);
    b.ci_class = Some("network".into());
    b.serials = vec![serial("MOD-42", SerialRank::Asset, SerialRole::Module)];
    b.macs = vec![global_mac(2)];

    ingest(&db, now + 1000, vec![a, b]);
    assert_ne!(
        uid_of(&db, "snmp", "s1", "a"),
        uid_of(&db, "snmp", "s2", "b")
    );
}

/// REQ: DSC-920 (AC 2; design section 5.2) - a stack keeps its CI when its active member changes;
/// without a `stack_id`, member-serial intersection links small changes and sends >50% churn to
/// review.
#[test]
fn dsc_920_stack_keeps_ci_across_active_member_change_and_member_churn_reviews() {
    let (_d, db) = db();
    let now = (T0 + 10) * 1000;

    // With stack_id: active member switches from M1 to M2, CI stays identical.
    let mut s1 = obs("snmp", "s1", "stack-a", T0, now);
    s1.ci_category = Some(CiCategory::Device);
    s1.ci_class = Some("network".into());
    s1.stack_id = Some("STK-CORE-01".into());
    s1.serials = vec![
        serial("MEM-101", SerialRank::Asset, SerialRole::Member),
        serial("MEM-102", SerialRank::Asset, SerialRole::Member),
    ];
    ingest(&db, now, vec![s1]);
    let u_stack = uid_of(&db, "snmp", "s1", "stack-a").unwrap();

    let mut s2 = obs("unifi", "u1", "stack-b", T0, now + 1000);
    s2.ci_category = Some(CiCategory::Device);
    s2.ci_class = Some("network".into());
    s2.stack_id = Some("STK-CORE-01".into());
    s2.serials = vec![
        serial("MEM-102", SerialRank::Asset, SerialRole::Member),
        serial("MEM-103", SerialRank::Asset, SerialRole::Member),
    ];
    ingest(&db, now + 1000, vec![s2]);
    assert_eq!(uid_of(&db, "unifi", "u1", "stack-b"), Some(u_stack));

    // Without stack_id: member-serial intersection >50% churn raises `stack_churn` review.
    let mut m1 = obs("snmp", "s1", "nostk-1", T0, now + 2000);
    m1.ci_category = Some(CiCategory::Device);
    m1.ci_class = Some("network".into());
    m1.serials = (1..=4)
        .map(|i| {
            serial(
                &format!("SMEM-00{i}"),
                SerialRank::Asset,
                SerialRole::Member,
            )
        })
        .collect();
    ingest(&db, now + 2000, vec![m1]);

    let mut m2 = obs("unifi", "u1", "nostk-2", T0, now + 3000);
    m2.ci_category = Some(CiCategory::Device);
    m2.ci_class = Some("network".into());
    // Keep only 1 of 4 old members (75% churn) plus 1 new.
    m2.serials = vec![
        serial("SMEM-001", SerialRank::Asset, SerialRole::Member),
        serial("SMEM-009", SerialRank::Asset, SerialRole::Member),
    ];
    ingest(&db, now + 3000, vec![m2]);
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM review WHERE reason = 'stack_churn' AND state = 'open'"
        ),
        1
    );
}

/// REQ: DSC-921 (AC 3) - a keyless record goes to review and never makes a CI.
#[test]
fn dsc_921_keyless_record_goes_to_review() {
    let (_d, db) = db();
    let now = (T0 + 10) * 1000;

    let mut addr_only = obs("import", "i1", "k-addr", T0, now);
    addr_only.location = Some("site-a".into());
    addr_only.name = Some("mystery-1".into());
    addr_only.addresses = vec![ip("198.51.100.10")];

    let mut plain = obs("import", "i1", "k-plain", T0, now + 1000);
    plain.location = Some("site-a".into());
    plain.name = Some("mystery-2".into());

    ingest(&db, now + 1000, vec![addr_only, plain]);
    assert_eq!(count(&db, "SELECT COUNT(*) FROM ci"), 0);
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM review WHERE kind = 'address_group' AND state = 'open'"
        ),
        1
    );
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM review WHERE kind = 'single' AND reason = 'keyless' AND state = 'open'"
        ),
        1
    );
}

/// REQ: DSC-920 (AC 4) - an FQDN match only proposes, never auto-links.
#[test]
fn dsc_920_fqdn_only_proposes() {
    let (_d, db) = db();
    let now = (T0 + 10) * 1000;

    let mut a = obs("unifi", "u1", "f-a", T0, now);
    a.location = Some("site-a".into());
    a.fqdn = Some("printer.example.test".into());
    a.macs = vec![global_mac(1)];

    let mut b = obs("import", "i1", "f-b", T0, now + 1000);
    b.location = Some("site-a".into());
    b.fqdn = Some("printer.example.test".into());
    b.macs = vec![global_mac(2)];

    ingest(&db, now + 1000, vec![a, b]);
    assert_ne!(
        uid_of(&db, "unifi", "u1", "f-a"),
        uid_of(&db, "import", "i1", "f-b")
    );
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM review WHERE reason = 'fqdn_match' AND state = 'open'"
        ),
        1
    );
}

/// REQ: DSC-920 (AC 4) - name + address + location only opens ONE `name_addr_flag` item (not a
/// duplicate `address_group`) and never links.
#[test]
fn dsc_920_name_and_address_flag_only() {
    let (_d, db) = db();
    let now = (T0 + 10) * 1000;

    let mut a = obs("unifi", "u1", "na-a", T0, now);
    a.location = Some("site-a".into());
    a.name = Some("printer-01".into());
    a.macs = vec![global_mac(1)];
    a.addresses = vec![ip("203.0.113.20")];

    let mut b = obs("import", "i1", "na-b", T0, now + 1000);
    b.location = Some("site-a".into());
    b.name = Some("printer-01".into());
    b.addresses = vec![ip("203.0.113.20")];

    ingest(&db, now + 1000, vec![a, b]);
    assert_eq!(uid_of(&db, "import", "i1", "na-b"), None);
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM review WHERE reason = 'name_addr_flag' AND state = 'open'"
        ),
        1
    );
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM review WHERE kind = 'address_group' AND state = 'open'"
        ),
        0,
        "keyless record flagged by Step 5 must not also open a duplicate address_group"
    );
}

/// REQ: DSC-920 (AC 5; design section 5.9) - two records sharing only an IP never share a CI, and
/// `matching.rs` never names `obs_addr`.
#[test]
fn dsc_920_address_never_links() {
    assert!(
        !include_str!("matching.rs").contains("obs_addr"),
        "matching.rs must never reference obs_addr"
    );
    let (_d, db) = db();
    let now = (T0 + 10) * 1000;

    let mut a = obs("unifi", "u1", "ip-a", T0, now);
    a.location = Some("site-a".into());
    a.macs = vec![global_mac(1)];
    a.addresses = vec![ip("198.51.100.77")];

    let mut b = obs("import", "i1", "ip-b", T0, now + 1000);
    b.location = Some("site-a".into());
    b.macs = vec![global_mac(2)];
    b.addresses = vec![ip("198.51.100.77")];

    ingest(&db, now + 1000, vec![a, b]);
    assert_ne!(
        uid_of(&db, "unifi", "u1", "ip-a"),
        uid_of(&db, "import", "i1", "ip-b")
    );
    assert_eq!(count(&db, "SELECT COUNT(*) FROM ci"), 2);
}

/// REQ: DSC-920 (AC 6; design section 5.6) - hypervisor host and VM sharing one identity serial
/// stay two CIs in both arrival orders, and the compatibility matrix matches section 5.6.
#[test]
fn dsc_920_hypervisor_host_and_guest_with_same_serial_stay_two_cis() {
    assert_eq!(
        class_compat(
            Some("device"),
            Some("hypervisor_host"),
            Some("device"),
            Some("virtual_machine")
        ),
        Compat::No
    );
    assert_eq!(
        class_compat(
            Some("device"),
            Some("phone"),
            Some("device"),
            Some("tablet")
        ),
        Compat::Review
    );
    assert_eq!(
        class_compat(
            Some("device"),
            Some("network"),
            Some("device"),
            Some("switch")
        ),
        Compat::Yes
    );
    assert_eq!(
        class_compat(Some("device"), Some("server"), Some("node"), Some("node")),
        Compat::No
    );

    for host_first in [true, false] {
        let (_d, db) = db();
        let now = (T0 + 10) * 1000;
        let mut h = obs("import", "hv", "host-1", T0, now);
        h.ci_category = Some(CiCategory::Device);
        h.ci_class = Some("hypervisor_host".into());
        h.serials = vec![serial(
            "SHARED-BIOS-1",
            SerialRank::Identity,
            SerialRole::Chassis,
        )];
        h.macs = vec![global_mac(1)];

        let mut vm = obs("import", "vm", "guest-1", T0, now + 1000);
        vm.ci_category = Some(CiCategory::Device);
        vm.ci_class = Some("virtual_machine".into());
        vm.serials = vec![serial(
            "SHARED-BIOS-1",
            SerialRank::Identity,
            SerialRole::Chassis,
        )];
        vm.macs = vec![global_mac(2)];

        let batch = if host_first { vec![h, vm] } else { vec![vm, h] };
        ingest(&db, now + 1000, batch);
        let uh = uid_of(&db, "import", "hv", "host-1").unwrap();
        let uvm = uid_of(&db, "import", "vm", "guest-1").unwrap();
        assert_ne!(uh, uvm, "host_first={host_first}");
        assert_eq!(
            count(
                &db,
                "SELECT COUNT(*) FROM review WHERE reason = 'class_incompatible' AND state = 'open'"
            ),
            1
        );
    }
}

/// REQ: DSC-921 (AC 7; design section 5.7) - conflicting identity serial, manufacturer, and model
/// (on `network/server/hypervisor_host`) quarantine, all three resolutions work, and the 1,000-row
/// cap counts overflow.
#[test]
fn dsc_921_conflicting_serial_manufacturer_or_model_quarantines() {
    let (_d, db) = db();
    let now = (T0 + 10) * 1000;

    // 1. Conflicting identity serial on MAC match -> quarantine + accept_replacement.
    let mut a = obs("unifi", "u1", "q-s1", T0, now);
    a.ci_category = Some(CiCategory::Device);
    a.ci_class = Some("network".into());
    a.macs = vec![global_mac(1)];
    a.serials = vec![serial("SER-OLD", SerialRank::Identity, SerialRole::Chassis)];
    a.manufacturer = Some("Acme".into());
    a.model = Some("SW-24".into());

    let mut b = obs("snmp", "s1", "q-s2", T0, now + 1000);
    b.ci_category = Some(CiCategory::Device);
    b.ci_class = Some("network".into());
    b.macs = vec![global_mac(1)];
    b.serials = vec![serial("SER-NEW", SerialRank::Identity, SerialRole::Chassis)];
    ingest(&db, now + 1000, vec![a, b]);
    let ua = uid_of(&db, "unifi", "u1", "q-s1").unwrap();
    assert_eq!(
        xwalk_state(&db, "snmp", "s1", "q-s2"),
        Some((ua.clone(), "held".into()))
    );
    let qid: i64 = count(
        &db,
        "SELECT id FROM quarantine WHERE conflict_kind = 'serial' LIMIT 1",
    );
    db.write(|tx| {
        review::resolve_quarantine(
            tx,
            qid,
            &ResolveQuarantineInput {
                action: "accept_replacement".into(),
                reason: Some("RMA swap".into()),
                dry_run: false,
            },
            "admin",
            now + 2000,
        )
    })
    .unwrap()
    .unwrap();
    assert_eq!(
        xwalk_state(&db, "snmp", "s1", "q-s2"),
        Some((ua.clone(), "active".into()))
    );

    // 2. Conflicting manufacturer -> quarantine + split.
    let mut c = obs("import", "i1", "q-mfr", T0, now + 3000);
    c.ci_category = Some(CiCategory::Device);
    c.ci_class = Some("network".into());
    c.macs = vec![global_mac(1)];
    c.manufacturer = Some("OtherCorp".into());
    ingest(&db, now + 3000, vec![c]);
    let qmfr: i64 = count(
        &db,
        "SELECT id FROM quarantine WHERE conflict_kind = 'manufacturer' LIMIT 1",
    );
    db.write(|tx| {
        review::resolve_quarantine(
            tx,
            qmfr,
            &ResolveQuarantineInput {
                action: "split".into(),
                reason: Some("different box".into()),
                dry_run: false,
            },
            "admin",
            now + 4000,
        )
    })
    .unwrap()
    .unwrap();
    assert_ne!(uid_of(&db, "import", "i1", "q-mfr"), Some(ua.clone()));

    // 3. Conflicting model on network CI -> quarantine + reject (fresh CI so earlier split does
    // not leave global_mac(1) on two CIs).
    let mut dm = obs("unifi", "u1", "q-mod-base", T0, now + 4500);
    dm.ci_category = Some(CiCategory::Device);
    dm.ci_class = Some("network".into());
    dm.macs = vec![global_mac(2)];
    dm.model = Some("SW-24".into());
    let mut d = obs("import", "i1", "q-mod", T0, now + 5000);
    d.ci_category = Some(CiCategory::Device);
    d.ci_class = Some("network".into());
    d.macs = vec![global_mac(2)];
    d.model = Some("SW-48".into());
    ingest(&db, now + 5000, vec![dm, d]);
    let qmod: i64 = count(
        &db,
        "SELECT id FROM quarantine WHERE conflict_kind = 'model' LIMIT 1",
    );
    db.write(|tx| {
        review::resolve_quarantine(
            tx,
            qmod,
            &ResolveQuarantineInput {
                action: "reject".into(),
                reason: Some("bad import".into()),
                dry_run: false,
            },
            "admin",
            now + 6000,
        )
    })
    .unwrap()
    .unwrap();
    assert_eq!(uid_of(&db, "import", "i1", "q-mod"), None);

    // 4. Cap of 1,000 open quarantine rows counts overflow.
    db.write(|tx| {
        for i in 0..(QUARANTINE_CAP + 3) {
            let q = matching::QuarantineConflict {
                uid: ua.clone(),
                conflict_kind: "model",
                existing_value: "SW-24".into(),
                incoming_value: format!("SW-{i}"),
                detail: "overflow test".into(),
            };
            review::open_quarantine(tx, "import", "ov", &format!("r-{i}"), &q, now + 7000 + i)?;
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM quarantine WHERE state = 'open'"),
        QUARANTINE_CAP
    );
    assert_eq!(
        count(
            &db,
            "SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'quarantine_overflow'"
        ),
        3
    );
}

/// REQ: DSC-921 (AC 8; design section 5.8) - grouping, cap + overflow, 30-day expiry, dismiss
/// reopen-on-change, withdrawal when record gains a deciding key, and two-registry-device refusal.
#[test]
fn dsc_921_review_queue_grouping_cap_expiry_and_withdrawal() {
    let (_d, db) = db();
    let now = (T0 + 10) * 1000;

    // Grouping: two address-only records from same source+location share one address_group item.
    let mut g1 = obs("import", "i1", "ag-1", T0, now);
    g1.location = Some("site-a".into());
    g1.addresses = vec![ip("198.51.100.1")];
    let mut g2 = obs("import", "i1", "ag-2", T0, now + 1000);
    g2.location = Some("site-a".into());
    g2.addresses = vec![ip("198.51.100.2")];
    ingest(&db, now + 1000, vec![g1, g2]);
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM review WHERE kind = 'address_group' AND state = 'open'"
        ),
        1
    );
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM review_member WHERE state = 'open'"
        ),
        2
    );

    // Withdrawal: ag-1 later gains a MAC -> mints a CI and withdraws from review_member.
    let mut g1_key = obs("import", "i1", "ag-1", T0 + HOUR, now + HOUR * 1000);
    g1_key.location = Some("site-a".into());
    g1_key.macs = vec![global_mac(77)];
    ingest(&db, now + HOUR * 1000, vec![g1_key]);
    assert!(uid_of(&db, "import", "i1", "ag-1").is_some());
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM review_member WHERE source_record_id = 'ag-1' AND state = 'withdrawn'"
        ),
        1
    );

    // Dismiss stays dismissed on identical body, reopens on changed body.
    let mut kd1 = obs("import", "i1", "kd-1", T0, now);
    kd1.name = Some("box-1".into());
    ingest(&db, now, vec![kd1.clone()]);
    let rid: i64 = count(
        &db,
        "SELECT id FROM review WHERE source_record_id = 'kd-1' AND state = 'open'",
    );
    db.write(|tx| {
        review::resolve_review(
            tx,
            rid,
            &ResolveReviewInput {
                action: "dismiss".into(),
                target_uid: None,
                secondary_uid: None,
                members: Vec::new(),
                reason: Some("ignore".into()),
                dry_run: false,
            },
            "admin",
            now + 500,
        )
    })
    .unwrap()
    .unwrap();
    ingest(&db, now + 600, vec![kd1]);
    assert_eq!(
        count(
            &db,
            &format!("SELECT COUNT(*) FROM review WHERE id = {rid} AND state = 'dismissed'")
        ),
        1
    );
    let mut kd2 = obs("import", "i1", "kd-1", T0 + HOUR, now + HOUR * 1000);
    kd2.name = Some("box-1-changed".into());
    ingest(&db, now + HOUR * 1000, vec![kd2]);
    assert_eq!(
        count(
            &db,
            &format!("SELECT COUNT(*) FROM review WHERE id = {rid} AND state = 'open'")
        ),
        1
    );

    // Two registry devices sharing a MAC stay two CIs and raise `two_registry_devices`.
    let mut reg1 = obs("wrendns_registry", "node-a", "dev-1", T0, now);
    reg1.macs = vec![global_mac(88)];
    let mut reg2 = obs("wrendns_registry", "node-a", "dev-2", T0, now + 1000);
    reg2.macs = vec![global_mac(88)];
    ingest(&db, now + 1000, vec![reg1, reg2]);
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM review WHERE reason = 'two_registry_devices' AND state = 'open'"
        ),
        1
    );

    // 30-day expiry via expire() (store::DAY is seconds, timestamps are ms).
    let after_31d = now + 31 * DAY * 1000;
    db.write(|tx| {
        review::expire(tx, after_31d)?;
        Ok(())
    })
    .unwrap();
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM review WHERE state = 'open'"),
        0
    );
    assert!(count(&db, "SELECT COUNT(*) FROM review WHERE state = 'expired'") >= 1);

    // Cap enforcement + overflow counting (review_cap = 200).
    db.write(|tx| {
        let cfg = MatchingSettings {
            review_cap: 200,
            ..Default::default()
        };
        cfg.save(tx)?;
        for i in 0..205 {
            let rev = matching::PendingReview {
                reason: "keyless",
                candidates: Vec::new(),
                detail: "cap test".into(),
                location: None,
            };
            review::open_review_item(
                tx,
                "import",
                "cap",
                &format!("cap-{i}"),
                &format!("b-{i}"),
                &rev,
                after_31d + i,
                &cfg,
            )?;
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM review WHERE state = 'open'"),
        200
    );
    assert_eq!(
        count(
            &db,
            "SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'review_overflow'"
        ),
        5
    );
}

/// REQ: DSC-920 (AC 9; design section 6.5) - the same observations in any order give the exact
/// same equivalence-class partition of source records into CIs across 40 deterministic seeded
/// worlds x 3 shuffled permutations + duplicate delivery.
#[test]
fn dsc_920_any_order_gives_the_same_links() {
    fn next_rand(seed: &mut u64) -> u64 {
        *seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *seed
    }

    fn partition_of(obs_list: Vec<Observation>) -> BTreeSet<BTreeSet<String>> {
        let (_d, db) = db();
        let now = (T0 + 10) * 1000;
        ingest(&db, now, obs_list.clone());
        // Duplicate delivery changes nothing.
        ingest(&db, now + 500, obs_list);
        db.read(|tx| {
            let mut st = tx.c.prepare(
                "SELECT uid, source_system, source_instance, source_record_id
                 FROM xwalk WHERE state IN ('active', 'gone')",
            )?;
            let mut groups: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for row in st.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    format!(
                        "{}|{}|{}",
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?
                    ),
                ))
            })? {
                let (u, key) = row?;
                let root = identity::resolve(tx, &u)?;
                groups.entry(root).or_default().insert(key);
            }
            Ok(groups.into_values().collect())
        })
        .unwrap()
    }

    let now = (T0 + 10) * 1000;
    for world in 0..40u64 {
        let mut seed = world.wrapping_add(1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let base_mac = usize::try_from(world).unwrap() * 20;
        let mut recs = Vec::new();

        // Serial-linked switch pair across two sources.
        let mut sw1 = obs("unifi", "u1", &format!("sw-u-{world}"), T0, now);
        sw1.location = Some("site-a".into());
        sw1.ci_category = Some(CiCategory::Device);
        sw1.ci_class = Some("network".into());
        sw1.serials = vec![serial(
            &format!("SER-100{world}"),
            SerialRank::Identity,
            SerialRole::Chassis,
        )];
        let mut sw2 = obs("snmp", "s1", &format!("sw-s-{world}"), T0, now + 10);
        sw2.location = Some("site-b".into());
        sw2.ci_category = Some(CiCategory::Device);
        sw2.ci_class = Some("network".into());
        sw2.serials = vec![serial(
            &format!("SER-100{world}"),
            SerialRank::Identity,
            SerialRole::Chassis,
        )];
        recs.push(sw1);
        recs.push(sw2);

        // Single-MAC phone pair.
        let mut ph1 = obs("unifi", "u1", &format!("ph-u-{world}"), T0, now + 20);
        ph1.location = Some("site-a".into());
        ph1.ci_category = Some(CiCategory::Device);
        ph1.ci_class = Some("phone".into());
        ph1.macs = vec![global_mac(base_mac + 1)];
        let mut ph2 = obs(
            "home_assistant",
            "h1",
            &format!("ph-h-{world}"),
            T0,
            now + 30,
        );
        ph2.location = Some("site-a".into());
        ph2.ci_category = Some(CiCategory::Device);
        ph2.ci_class = Some("phone".into());
        ph2.macs = vec![global_mac(base_mac + 1)];
        recs.push(ph1);
        recs.push(ph2);

        // Stack pair with stack_id.
        let mut st1 = obs("snmp", "s1", &format!("stk-1-{world}"), T0, now + 40);
        st1.ci_category = Some(CiCategory::Device);
        st1.ci_class = Some("network".into());
        st1.stack_id = Some(format!("STK-{world}"));
        let mut st2 = obs("unifi", "u1", &format!("stk-2-{world}"), T0, now + 50);
        st2.ci_category = Some(CiCategory::Device);
        st2.ci_class = Some("network".into());
        st2.stack_id = Some(format!("STK-{world}"));
        recs.push(st1);
        recs.push(st2);

        // Hypervisor host + VM sharing one serial (must stay separate in every order).
        let mut hv = obs("import", "hv", &format!("hv-{world}"), T0, now + 60);
        hv.ci_category = Some(CiCategory::Device);
        hv.ci_class = Some("hypervisor_host".into());
        hv.serials = vec![serial(
            &format!("BIOS-{world}"),
            SerialRank::Identity,
            SerialRole::Chassis,
        )];
        hv.macs = vec![global_mac(base_mac + 2)];
        let mut vm = obs("import", "vm", &format!("vm-{world}"), T0, now + 70);
        vm.ci_category = Some(CiCategory::Device);
        vm.ci_class = Some("virtual_machine".into());
        vm.serials = vec![serial(
            &format!("BIOS-{world}"),
            SerialRank::Identity,
            SerialRole::Chassis,
        )];
        vm.macs = vec![global_mac(base_mac + 3)];
        recs.push(hv);
        recs.push(vm);

        // wren_app + matching wrendns_registry device.
        let mut reg = obs(
            "wrendns_registry",
            "node-a",
            &format!("dev-{world}"),
            T0,
            now + 80,
        );
        reg.macs = vec![global_mac(base_mac + 4)];
        let mut app = obs("wren_app", "app-1", &format!("dev-{world}"), T0, now + 90);
        app.macs = vec![global_mac(base_mac + 1)];
        recs.push(reg);
        recs.push(app);

        // Keyless record sharing an IP with phone (must never attach).
        let mut kl = obs("import", "i1", &format!("kl-{world}"), T0, now + 100);
        kl.location = Some("site-a".into());
        kl.addresses = vec![ip("198.51.100.55")];
        recs.push(kl);

        // Optional extra FQDN-colliding record.
        if next_rand(&mut seed).is_multiple_of(2) {
            let mut fq = obs("import", "i2", &format!("fq-{world}"), T0, now + 110);
            fq.location = Some("site-a".into());
            fq.fqdn = Some(format!("dev-{world}.example.test"));
            fq.macs = vec![global_mac(base_mac + 5)];
            recs.push(fq);
        }

        let baseline = partition_of(recs.clone());
        for perm in 0..3 {
            let mut shuffled = recs.clone();
            for i in (1..shuffled.len()).rev() {
                let bound = u64::try_from(i + 1).unwrap();
                let j = usize::try_from(next_rand(&mut seed) % bound).unwrap();
                shuffled.swap(i, j);
            }
            let got = partition_of(shuffled);
            assert_eq!(got, baseline, "world={world} perm={perm}");
        }
    }
}

/// REQ: DSC-920, DSC-921 (AC 11; design section 3.1) - `wren_app` claiming another CI's MACs or
/// serial links nothing, mints no CI, changes no later match, raises one `wren_app_claim` review
/// item, attaches only through its matching `wrendns_registry` ID, and is redacted for Viewers.
#[test]
fn dsc_920_wren_app_never_matches() {
    let (_d, db) = db();
    let now = (T0 + 10) * 1000;

    // Victim CI with MAC and serial.
    let mut victim = obs("unifi", "u1", "victim-1", T0, now);
    victim.ci_category = Some(CiCategory::Device);
    victim.ci_class = Some("computer".into());
    victim.macs = vec![global_mac(1)];
    victim.serials = vec![serial(
        "VICTIM-SN",
        SerialRank::Identity,
        SerialRole::Chassis,
    )];
    ingest(&db, now, vec![victim]);
    let u_victim = uid_of(&db, "unifi", "u1", "victim-1").unwrap();

    // wren_app claiming victim's MAC and serial (arriving before registry device).
    let mut app = obs("wren_app", "app-1", "reg-dev-1", T0, now + 1000);
    app.name = Some("secret-laptop".into());
    app.macs = vec![global_mac(1), global_mac(2)];
    app.serials = vec![serial("VICTIM-SN", SerialRank::Asset, SerialRole::Unknown)];
    ingest(&db, now + 1000, vec![app]);

    assert_eq!(uid_of(&db, "wren_app", "app-1", "reg-dev-1"), None);
    assert_eq!(count(&db, "SELECT COUNT(*) FROM ci"), 1);
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM review WHERE reason = 'wren_app_claim' AND state = 'open'"
        ),
        1
    );
    // wren_app MAC 00:53:00:00:00:02 must not have poisoned ci_ident or match a later record.
    let mut other = obs("unifi", "u1", "other-1", T0, now + 2000);
    other.macs = vec![global_mac(2)];
    ingest(&db, now + 2000, vec![other]);
    assert_ne!(uid_of(&db, "unifi", "u1", "other-1"), Some(u_victim));

    // When wrendns_registry device reg-dev-1 arrives, wren_app attaches ONLY to it.
    let mut reg = obs("wrendns_registry", "node-a", "reg-dev-1", T0, now + 3000);
    reg.macs = vec![global_mac(3)];
    ingest(&db, now + 3000, vec![reg]);
    let u_reg = uid_of(&db, "wrendns_registry", "node-a", "reg-dev-1").unwrap();
    assert_eq!(
        uid_of(&db, "wren_app", "app-1", "reg-dev-1"),
        Some(u_reg.clone())
    );

    // Viewer redaction checks on CI detail, raw endpoint, and review list.
    db.read(|tx| {
        let v_ci = queries::get_ci(tx, &u_reg, true)?.unwrap();
        let srcs = v_ci["sources"].as_array().unwrap();
        let app_v = srcs
            .iter()
            .find(|s| s["source_system"] == "wren_app")
            .unwrap();
        assert_eq!(app_v["redacted"], true);
        let v_keys: Vec<&str> = app_v["attrs"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(v_keys, vec!["reported_at"]);
        let rid = app_v["rid"].as_i64().unwrap();
        let raw_v = queries::get_source_raw(tx, &u_reg, rid, true)?;
        assert_eq!(raw_v.unwrap_err().0, 403);

        let a_ci = queries::get_ci(tx, &u_reg, false)?.unwrap();
        let app_a = a_ci["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["source_system"] == "wren_app")
            .unwrap();
        assert_eq!(app_a["redacted"], false);
        assert_eq!(app_a["attrs"]["name"], "secret-laptop");
        assert!(queries::get_source_raw(tx, &u_reg, rid, false)?.is_ok());

        let v_rev =
            queries::list_review(tx, Some("open"), Some("wren_app_claim"), None, 50, 0, true)?;
        let item = &v_rev["items"][0];
        assert_eq!(item["redacted"], true);
        assert!(item["detail"].as_str().unwrap().contains("Viewer"));
        Ok(())
    })
    .unwrap();
}

/// Helper mock node for agent introspection + `PUT /api/v1/clients/{id}/cmdb-hint`.
struct MockNodeState {
    hints: Vec<(String, Value)>,
}

fn token_shaped(tag: char) -> String {
    format!("tt_{}_{}", "A".repeat(16), tag.to_string().repeat(43))
}

/// REQ: DSC-919, DSC-920, DSC-921 - end-to-end REST API test: list/filter/sort/IP search, detail,
/// dry-run, Idempotency-Key replay & conflict, Viewer/Agent/Human role gates, `source_config`
/// refusing `wren_app`, location crosswalk CRUD, settings persistence, and node hint write-back.
#[tokio::test]
async fn dsc_920_api_cis_detail_link_unlink_merge_split_and_writeback() {
    let (_d_tmp, db_raw) = db();
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(db_raw);

    let now = (T0 + 10) * 1000;
    let mut r1 = obs("wrendns_registry", "node-a", "dev-abc", T0, now);
    r1.location = Some("site-a".into());
    r1.ci_category = Some(CiCategory::Device);
    r1.ci_class = Some("computer".into());
    r1.name = Some("alpha-host".into());
    r1.macs = vec![global_mac(1)];
    r1.addresses = vec![ip("192.0.2.50")];

    let mut r2 = obs("unifi", "u1", "alpha-u1", T0, now + 1000);
    r2.location = Some("site-a".into());
    r2.ci_category = Some(CiCategory::Device);
    r2.ci_class = Some("computer".into());
    r2.name = Some("alpha-unifi".into());
    r2.macs = vec![global_mac(1)];

    let mut r3 = obs("import", "i1", "beta-1", T0, now + 2000);
    r3.location = Some("site-b".into());
    r3.ci_category = Some(CiCategory::Device);
    r3.ci_class = Some("printer".into());
    r3.name = Some("beta-printer".into());
    r3.macs = vec![global_mac(2)];

    let mut kl = obs("import", "i1", "kl-1", T0, now + 3000);
    kl.location = Some("site-a".into());
    kl.addresses = vec![ip("192.0.2.50")];

    ingest(&db, now + 3000, vec![r1, r2, r3, kl]);
    let u_alpha = uid_of(&db, "wrendns_registry", "node-a", "dev-abc").unwrap();
    let u_beta = uid_of(&db, "import", "i1", "beta-1").unwrap();

    // Start mock WrenDNS node handling introspect + cmdb-hint write-back.
    let mock_state = Arc::new(Mutex::new(MockNodeState { hints: Vec::new() }));
    let viewer_tok = token_shaped('v');
    let agent_tok = token_shaped('a');
    let vt = viewer_tok.clone();
    let at = agent_tok.clone();
    let mock_router = Router::new()
        .route(
            "/api/v1/companions/self/introspect",
            post(move |body: String| {
                let vt = vt.clone();
                let at = at.clone();
                async move {
                    let v: Value = serde_json::from_str(&body).unwrap();
                    let tok = v["token"].as_str().unwrap_or("");
                    if tok == vt {
                        axum::Json(json!({"active": true, "sub": "token:1", "owner": "u:1", "name": "viewer-bot", "role": "viewer"})).into_response()
                    } else if tok == at {
                        axum::Json(json!({"active": true, "sub": "token:2", "owner": "u:2", "name": "agent-bot", "role": "operator"})).into_response()
                    } else {
                        axum::Json(json!({"active": false})).into_response()
                    }
                }
            }),
        )
        .route(
            "/api/v1/clients/{id}/cmdb-hint",
            put(
                |State(st): State<Arc<Mutex<MockNodeState>>>,
                 AxPath(id): AxPath<String>,
                 axum::Json(body): axum::Json<Value>| async move {
                    st.lock().unwrap().hints.push((id, body));
                    axum::Json(json!({"saved": true}))
                },
            ),
        )
        .with_state(mock_state.clone());
    let node_addr = serve(mock_router).await;

    // Pair Signin against mock node so introspected Viewer & Agent tokens work.
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let x = URL_SAFE_NO_PAD.encode(kp.public_key().as_ref());
    let jwk = Jwk {
        kty: "OKP".into(),
        crv: "Ed25519".into(),
        kid: kid_of(kp.public_key().as_ref()),
        x,
        alg: "EdDSA".into(),
        key_use: "sig".into(),
        node: "node-a".into(),
        status: "active".into(),
    };
    let b = Bundle {
        schema: "wrendns.companion.pairing/1".into(),
        contract: 1,
        companion_id: "cmdb".into(),
        label: "CMDB".into(),
        issuer: "wrendns:reg:testregistry01".into(),
        token: format!("tt_{}_{}", "B".repeat(16), "b".repeat(43)),
        upstream: "https://cmdb.example.test".into(),
        members: vec![Member {
            node: "node-a".into(),
            api: vec![format!("http://{node_addr}")],
            tls_pins: vec!["webpki".into()],
        }],
        jwks: Jwks { keys: vec![jwk] },
        frame_origins: vec!["https://node-a.example.test".into()],
        launch_origins: vec!["https://node-a.example.test".into()],
    };
    signin::pair(dir.path(), &serde_json::to_string(&b).unwrap()).unwrap();
    let signin = Signin::load(dir.path(), db.clone(), Vec::new())
        .unwrap()
        .unwrap();
    let feed = HttpFeed::new(&format!("http://{node_addr}"), "test-token", None).unwrap();
    let dev_tok = "dev-admin-token-0123456789";
    let app = crate::api::App {
        db: db.clone(),
        dev_token: Some(dev_tok.into()),
        dev_operator_token: None,
        max_disk_mib: 1024,
        signin: Some(signin),
        settings: Arc::new(crate::config::Settings {
            transport: crate::transport::Transport::Tls,
            ..Default::default()
        }),
        feed: Some(feed),
    };
    let addr = serve(crate::api::router(app)).await;
    let admin_hdr = format!("Authorization: Bearer {dev_tok}\r\n");
    let viewer_hdr = format!("Authorization: Bearer {viewer_tok}\r\n");
    let agent_hdr = format!("Authorization: Bearer {agent_tok}\r\n");

    // List + filter + IP search returns records separately, never as CI keys.
    let (st, _, body) = raw(
        addr,
        "GET",
        "/api/v1/cis?sort=name&dir=asc",
        &viewer_hdr,
        "",
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["total"], 2);
    let (st, _, body) = raw(addr, "GET", "/api/v1/cis?q=192.0.2.50", &viewer_hdr, "").await;
    assert_eq!(st, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["address_query"], "192.0.2.50");
    assert_eq!(v["items"].as_array().unwrap().len(), 0);
    assert_eq!(v["address_matches"].as_array().unwrap().len(), 2);

    // Detail shows side-by-side sources and diff_fields.
    let (st, _, body) = raw(
        addr,
        "GET",
        &format!("/api/v1/cis/{u_alpha}"),
        &viewer_hdr,
        "",
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let d: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(d["sources"].as_array().unwrap().len(), 2);
    assert!(
        d["diff_fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x == "name")
    );

    // Viewer gets 403 on write.
    let (st, _, _) = raw(
        addr,
        "POST",
        "/api/v1/cis/merge",
        &format!("{viewer_hdr}Content-Type: application/json\r\n"),
        &json!({"into": u_alpha, "from": u_beta}).to_string(),
    )
    .await;
    assert_eq!(st, 403);

    // Introspected agent can dry_run a review resolution, gets 403 when applying.
    let rev_id = count(&db, "SELECT id FROM review WHERE state = 'open' LIMIT 1");
    let (st, _, body) = raw(
        addr,
        "POST",
        &format!("/api/v1/review/{rev_id}/resolve"),
        &format!("{agent_hdr}Content-Type: application/json\r\n"),
        &json!({"action": "dismiss", "dry_run": true}).to_string(),
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let (st, _, _) = raw(
        addr,
        "POST",
        &format!("/api/v1/review/{rev_id}/resolve"),
        &format!("{agent_hdr}Content-Type: application/json\r\n"),
        &json!({"action": "dismiss", "dry_run": false}).to_string(),
    )
    .await;
    assert_eq!(st, 403);

    // Human merge with Idempotency-Key replay and body-mismatch refusal.
    let merge_body = json!({"into": u_alpha, "from": u_beta, "reason": "same box"}).to_string();
    let idem_hdr =
        format!("{admin_hdr}Content-Type: application/json\r\nIdempotency-Key: k-merge-1\r\n");
    let (st, _, b1) = raw(addr, "POST", "/api/v1/cis/merge", &idem_hdr, &merge_body).await;
    assert_eq!(st, 200, "{b1}");
    let (st, _, b2) = raw(addr, "POST", "/api/v1/cis/merge", &idem_hdr, &merge_body).await;
    assert_eq!(st, 200);
    assert_eq!(b1, b2);
    let (st, _, _) = raw(
        addr,
        "POST",
        "/api/v1/cis/merge",
        &idem_hdr,
        &json!({"into": u_beta, "from": u_alpha}).to_string(),
    )
    .await;
    assert_eq!(st, 409);

    // Reason was audited in the decision row.
    assert!(
        count(
            &db,
            "SELECT COUNT(*) FROM decision WHERE kind = 'merge' AND detail LIKE '%same box%'"
        ) >= 1
    );

    // Revert alias restores u_beta.
    let (st, _, body) = raw(
        addr,
        "POST",
        &format!("/api/v1/cis/{u_alpha}/aliases/{u_beta}/revert"),
        &format!("{admin_hdr}Content-Type: application/json\r\n"),
        &json!({"reason": "undo merge"}).to_string(),
    )
    .await;
    assert_eq!(st, 200, "{body}");

    // Split + unlink + link round-trip.
    let (st, _, body) = raw(
        addr,
        "POST",
        &format!("/api/v1/cis/{u_alpha}/split"),
        &format!("{admin_hdr}Content-Type: application/json\r\n"),
        &json!({"records": [{"source_system": "unifi", "source_instance": "u1", "source_record_id": "alpha-u1"}], "dry_run": false}).to_string(),
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let new_uid = serde_json::from_str::<Value>(&body).unwrap()["new_uid"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, _, _) = raw(
        addr,
        "POST",
        &format!("/api/v1/cis/{new_uid}/unlink"),
        &format!("{admin_hdr}Content-Type: application/json\r\n"),
        &json!({"source_system": "unifi", "source_instance": "u1", "source_record_id": "alpha-u1"})
            .to_string(),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _, _) = raw(
        addr,
        "POST",
        &format!("/api/v1/cis/{u_alpha}/link"),
        &format!("{admin_hdr}Content-Type: application/json\r\n"),
        &json!({"source_system": "unifi", "source_instance": "u1", "source_record_id": "alpha-u1"})
            .to_string(),
    )
    .await;
    assert_eq!(st, 200);

    // sources/config refuses wren_app; locations PUT/DELETE works; settings validates & persists.
    let (st, _, _) = raw(
        addr,
        "PUT",
        "/api/v1/sources/config",
        &format!("{admin_hdr}Content-Type: application/json\r\n"),
        &json!({"source_system": "wren_app", "source_instance": "a", "authoritative": true})
            .to_string(),
    )
    .await;
    assert_eq!(st, 422);

    let (st, _, _) = raw(
        addr,
        "PUT",
        "/api/v1/sources/locations",
        &format!("{admin_hdr}Content-Type: application/json\r\n"),
        &json!({"location": "lab", "source_system": "unifi", "source_instance": "u1", "source_site_id": "default"}).to_string(),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _, _) = raw(
        addr,
        "DELETE",
        "/api/v1/sources/locations",
        &format!("{admin_hdr}Content-Type: application/json\r\n"),
        &json!({"source_system": "unifi", "source_instance": "u1", "source_site_id": "default"})
            .to_string(),
    )
    .await;
    assert_eq!(st, 200);

    let (st, _, _) = raw(
        addr,
        "PUT",
        "/api/v1/settings",
        &format!("{admin_hdr}Content-Type: application/json\r\n"),
        &json!({"link_strength": 0.4, "review_strength": 0.5, "review_cap": 500, "window_minutes": 60}).to_string(),
    )
    .await;
    assert_eq!(st, 422);
    let (st, _, body) = raw(
        addr,
        "PUT",
        "/api/v1/settings",
        &format!("{admin_hdr}Content-Type: application/json\r\n"),
        &json!({"link_strength": 0.6, "review_strength": 0.25, "review_cap": 500, "window_minutes": 30}).to_string(),
    )
    .await;
    assert_eq!(st, 200, "{body}");

    // Confirm triggers PUT /api/v1/clients/dev-abc/cmdb-hint write-back.
    let (st, _, body) = raw(
        addr,
        "POST",
        &format!("/api/v1/cis/{u_alpha}/confirm"),
        &format!("{admin_hdr}Content-Type: application/json\r\n"),
        &json!({"name": "Alpha Workstation", "class": "computer", "writeback": true}).to_string(),
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let hints = mock_state.lock().unwrap().hints.clone();
    assert_eq!(hints.len(), 1);
    assert_eq!(hints[0].0, "dev-abc");
    assert_eq!(hints[0].1["name"], "Alpha Workstation");
    assert_eq!(hints[0].1["class"], "computer");

    // Health reports `review_queue_full` once open review items reach review_cap.
    db.write(|tx| {
        let cfg = MatchingSettings {
            review_cap: 200,
            ..Default::default()
        };
        cfg.save(tx)?;
        for i in 0..200 {
            let rev = matching::PendingReview {
                reason: "keyless",
                candidates: Vec::new(),
                detail: "health cap test".into(),
                location: None,
            };
            review::open_review_item(
                tx,
                "import",
                "health-cap",
                &format!("h-{i}"),
                &format!("hb-{i}"),
                &rev,
                now + 5000 + i,
                &cfg,
            )?;
        }
        Ok(())
    })
    .unwrap();
    let (st, _, body) = raw(
        addr,
        "GET",
        "/.well-known/wrendns-companion/v1/health",
        "",
        "",
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let h: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(h["status"], "degraded", "{h}");
    assert!(
        h["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == crate::api::REASON_REVIEW_FULL),
        "{h}"
    );
}
