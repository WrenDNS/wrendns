// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-003, OBS-902 (T26.7 stage B, ADR-1122 sections 1 and 2) — the query log's answer address
//! on a real node's backend: `recordAnswers` in `system/info`, what an upgraded node stores, the
//! privacy level and `record_answers` at write time, and the admin's one-time notice.

use std::sync::Arc;

use wrendns_api::Backend;
use wrendns_api::auth::{Auth, Settings};
use wrendns_store::qlog;
use wrendns_telemetry::event::{Answer, Name, Record};
use wrendns_telemetry::ring::Sink;
use wrendns_telemetry::{Proto, QueryEvent, Status};

use crate::api_backend::ApiBackend;

fn cfg_in(dir: &std::path::Path, toml: &str) -> wrendns_config::Config {
    let mut cfg = wrendns_config::Loader::new()
        .toml_str("t.toml", toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config;
    cfg.node.data_dir = wrendns_config::SafeString::new(dir.to_str().unwrap()).unwrap();
    cfg
}

/// A backend over `toml` with the query log started (`log_on`) and an account store.
fn backend(
    dir: &std::path::Path,
    toml: &str,
    log_on: bool,
) -> (ApiBackend, Option<Box<dyn Sink>>, wrendns_config::Config) {
    let cfg = cfg_in(dir, toml);
    let (sink, stats) = if log_on {
        crate::server::query_log(&cfg, None)
    } else {
        (None, None)
    };
    let mut src = crate::http::tests::sources_in(dir);
    src.qlog = stats;
    src.config.store(Arc::new(cfg.clone()));
    let db = Arc::new(wrendns_store::state::State::open(&dir.join("state.db")).unwrap());
    let _ = src.auth.set(Arc::new(Auth::new(db, Settings::default())));
    (ApiBackend { src: Arc::new(src) }, sink, cfg)
}

fn event(ts_us: u64) -> QueryEvent {
    QueryEvent {
        ts_us,
        client_ip: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 9],
        client_ref: 0,
        numbered: 0,
        group: 0,
        qtype: 1,
        qclass: 1,
        rcode: Some(0),
        status: Status::Forwarded,
        proto: Proto::Udp,
        flags: 0x8180,
        rule: None,
        upstream: 1,
        attempts: 1,
        t_total_us: 900,
        t_upstream_us: 800,
        resp_size: 60,
        answers: 1,
    }
}

/// Writes one lookup of `shop.example` answered with 203.0.113.9 and returns the rows read back.
fn write_one(sink: Option<Box<dyn Sink>>, dir: &std::path::Path) -> Vec<qlog::Row> {
    let mut sink = sink.expect("the query log started");
    let name = wrendns_proto::NameBuf::from_presentation("shop.example").unwrap();
    let ts = crate::annotations::now_ms() * 1_000;
    let rec = Record::Query(
        event(ts),
        Name::from_wire(name.as_wire()),
        Answer::from_bytes(&[203, 0, 113, 9]),
    );
    sink.record(&rec);
    drop(sink); // seals the block and writes the footer
    qlog::search(&dir.join("qlog"), &qlog::Filter::default(), 10, None)
        .unwrap()
        .rows
}

// REQ: OBS-902 (ADR-1122 section 1) — `recordAnswers` in `system/info` is true when the log is on,
// `record_answers` is on and the privacy level is 0; false with the log off, with `record_answers` off
// and at privacy level 1 and above.
#[test]
fn api_003_system_info_record_answers() {
    let t = |toml: &str, log_on: bool| {
        let dir = tempfile::tempdir().unwrap();
        let (b, sink, _) = backend(dir.path(), toml, log_on);
        drop(sink);
        b.system_info().record_answers
    };
    assert!(t("", true), "the default: on");
    assert!(!t("", false), "the log is off on this node");
    assert!(!t("[telemetry.qlog]\nrecord_answers = false\n", true));
    for level in [1, 2, 3] {
        assert!(
            !t(
                &format!("[telemetry.qlog]\nprivacy_level = {level}\n"),
                true
            ),
            "level {level}"
        );
    }
    assert!(t(
        "[telemetry.qlog]\nprivacy_level = 0\nrecord_answers = true\n",
        true
    ));
}

// REQ: OBS-003, OBS-902 (ADR-1122 section 2; owner decision, 2026-11-29) — a node started on a
// version 1 configuration (no `record_answers`) stores answer addresses like a new install; privacy
// level 1 stores none; `record_answers = false` stops storing; and the notice shows once to an admin
// (each admin has their own), until dismissed, and only while answers are being stored.
#[test]
fn obs_003_upgrade_stores_answers_and_shows_notice() {
    // A configuration from before the field.
    let old = "[telemetry.qlog]\nretention_days = 7\nprivacy_level = 0\n";
    let dir = tempfile::tempdir().unwrap();
    let (b, sink, cfg) = backend(dir.path(), old, true);
    assert!(cfg.telemetry.qlog.record_answers, "on after an upgrade");
    let rows = write_one(sink, dir.path());
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].answer.map(wrendns_telemetry::agg::client_text),
        Some("203.0.113.9".to_owned())
    );
    // The notice: shown to each admin until they dismiss it.
    assert!(b.answers_notice_pending("alice"));
    assert!(b.answers_notice_pending("otto"));
    b.dismiss_notice("query_log_answers", "alice").unwrap();
    assert!(!b.answers_notice_pending("alice"), "once dismissed");
    assert!(b.answers_notice_pending("otto"), "another admin's own");
    let e = b.dismiss_notice("no_such_notice", "alice").unwrap_err();
    assert_eq!(e.code, wrendns_api::problem::Code::NotFound);
    // Privacy level 1 stores none, and no notice: nothing is being stored.
    let dir = tempfile::tempdir().unwrap();
    let (b, sink, _) = backend(dir.path(), "[telemetry.qlog]\nprivacy_level = 1\n", true);
    let rows = write_one(sink, dir.path());
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].answer, None, "level 1");
    assert!(!b.answers_notice_pending("alice"));
    // `record_answers = false` stops storing.
    let dir = tempfile::tempdir().unwrap();
    let (b, sink, _) = backend(
        dir.path(),
        "[telemetry.qlog]\nrecord_answers = false\n",
        true,
    );
    let rows = write_one(sink, dir.path());
    assert_eq!(rows[0].answer, None, "record_answers off");
    assert!(!b.answers_notice_pending("alice"));
}

// REQ: OBS-902, CLU-010 (T26.7, ADR-1122 section 2) - the first `record_answers = false` waits for every
// member's build: a member that does not announce `qlog_answers` would refuse a stored entry that names the
// field, so the write is 409 `upgrade_required` naming it (and its feature), a dry run too, and nothing is
// stored; saving the settings with it on, or any other field, is never held, and the stored entry then does
// not name the field (on is the default). Once every member announces it, the write goes through.
#[tokio::test(flavor = "multi_thread")]
async fn clu_010_record_answers_off_waits_for_every_members_build() {
    use crate::credential_tests::{
        harness_in, older_primary_and_replica, older_primary_and_replica_features,
    };
    use serde_json::json;
    const URL: &str = "/api/v1/qlog-settings/default";
    // The refusals a gate records are process-wide: take the turn the other gate tests take.
    let _turn = crate::secrets_api_tests::GATE.lock().await;
    let (replica, old) = older_primary_and_replica_features("1.1.0", None, Some(Vec::new())).await;
    let member = replica.identity.meta.node_id.clone();
    crate::guarded::set_this_node("pi-a");
    let h = harness_in("", Some(Arc::clone(&old.primary)));
    for target in [format!("{URL}?dryRun=true"), URL.to_owned()] {
        let (s, _, v) = h
            .call("PUT", &target, Some(&json!({ "record_answers": false })))
            .await;
        assert_eq!(s, axum::http::StatusCode::CONFLICT, "{v}");
        assert_eq!(v["code"], "upgrade_required", "{v}");
        let detail = v["detail"].as_str().unwrap();
        assert!(
            detail.contains("answer addresses") && detail.contains(&member),
            "{v}"
        );
    }
    assert!(
        crate::managed::entries(h.auth.state())
            .telemetry_qlog
            .is_none()
    );
    // On, with another field changed: not held, and the entry does not carry the field.
    let (s, _, v) = h
        .call(
            "PUT",
            URL,
            Some(&json!({ "retention_days": 14, "record_answers": true })),
        )
        .await;
    assert_eq!(s, axum::http::StatusCode::OK, "{v}");
    let stored = crate::managed::entries(h.auth.state())
        .telemetry_qlog
        .expect("the entry is stored");
    assert_eq!(stored["retention_days"], 14, "{stored}");
    assert!(stored.get("record_answers").is_none(), "{stored}");
    let _ = old.stop.send(true);
    crate::upgrade_gate::forget_held();

    // Every member announces it: the write goes through and the entry says off.
    let (_replica, new) = older_primary_and_replica("1.1.0").await;
    crate::guarded::set_this_node("pi-a");
    let h = harness_in("", Some(Arc::clone(&new.primary)));
    let (s, _, v) = h
        .call("PUT", URL, Some(&json!({ "record_answers": false })))
        .await;
    assert_eq!(s, axum::http::StatusCode::OK, "{v}");
    let stored = crate::managed::entries(h.auth.state())
        .telemetry_qlog
        .expect("the entry is stored");
    assert_eq!(stored["record_answers"], false, "{stored}");
    let merged = crate::managed::merge(
        &h.src.file_config.load_full(),
        &crate::managed::entries(h.auth.state()),
    )
    .unwrap();
    assert!(!merged.telemetry.qlog.record_answers);
    let _ = new.stop.send(true);
    crate::upgrade_gate::forget_held();
}

// REQ: OBS-902, CLU-010 (T26.7, ADR-1122 section 2) - a file that sets `record_answers` (the documented
// sample sets it true) does not make a save of another field fail with `set_by_file`: the entry keeps the
// file's value. The same file with `false` names the key in every entry, so the write is gated even when
// the request leaves it out.
#[tokio::test(flavor = "multi_thread")]
async fn obs_902_file_set_record_answers_does_not_block_saves() {
    use crate::credential_tests::{harness_in, older_primary_and_replica_features};
    use serde_json::json;
    const URL: &str = "/api/v1/qlog-settings/default";
    let _turn = crate::secrets_api_tests::GATE.lock().await;
    let h = harness_in("[telemetry.qlog]\nrecord_answers = true\n", None);
    let (s, _, v) = h
        .call("PUT", URL, Some(&json!({ "retention_days": 14 })))
        .await;
    assert_eq!(s, axum::http::StatusCode::OK, "{v}");
    let stored = crate::managed::entries(h.auth.state())
        .telemetry_qlog
        .expect("the entry is stored");
    assert_eq!(stored["retention_days"], 14, "{stored}");
    // Changing the key the file owns is still refused.
    let (s, _, v) = h
        .call("PUT", URL, Some(&json!({ "record_answers": false })))
        .await;
    assert_eq!(s, axum::http::StatusCode::CONFLICT, "{v}");
    assert_eq!(v["code"], "set_by_file", "{v}");
    // The file says false and a member does not announce the feature: a save that leaves the field
    // out would store an entry naming it, so it waits.
    let (_replica, old) = older_primary_and_replica_features("1.1.0", None, Some(Vec::new())).await;
    crate::guarded::set_this_node("pi-a");
    let h = harness_in(
        "[telemetry.qlog]\nrecord_answers = false\n",
        Some(Arc::clone(&old.primary)),
    );
    let (s, _, v) = h
        .call("PUT", URL, Some(&json!({ "retention_days": 14 })))
        .await;
    assert_eq!(s, axum::http::StatusCode::CONFLICT, "{v}");
    assert_eq!(v["code"], "upgrade_required", "{v}");
    let _ = old.stop.send(true);
    crate::upgrade_gate::forget_held();
}

// REQ: OBS-003, OBS-902 (ADR-1122 sections 1 and 6) - the text form of `answer` is the one of `client`
// (the same function): IPv4 as dotted decimal, IPv6 without zone or brackets, an IPv4-mapped IPv6 answer
// shown as IPv4; and the filter, through a real backend's query log, finds the rows by any of those forms
// and by a list (a bad value is refused naming `answer`).
#[test]
fn obs_003_answer_text_form_matches_client() {
    let dir = tempfile::tempdir().unwrap();
    let (b, sink, _) = backend(dir.path(), "", true);
    let mut sink = sink.expect("the query log started");
    let ts = crate::annotations::now_ms() * 1_000 - 60_000_000;
    let v6: [u8; 16] = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets();
    let mapped: [u8; 16] = std::net::Ipv4Addr::new(192, 0, 2, 9)
        .to_ipv6_mapped()
        .octets();
    let answers: [(&str, Answer); 4] = [
        ("a.example", Answer::from_bytes(&[192, 0, 2, 7])),
        ("b.example", Answer::from_bytes(&v6)),
        ("c.example", Answer::from_bytes(&mapped)),
        ("d.example", Answer::NONE),
    ];
    for (i, (name, a)) in answers.iter().enumerate() {
        let n = wrendns_proto::NameBuf::from_presentation(name).unwrap();
        let rec = Record::Query(event(ts + i as u64), Name::from_wire(n.as_wire()), *a);
        sink.record(&rec);
    }
    drop(sink);
    let q = |answer: Option<&str>| {
        let p = wrendns_api::model::QueryParams {
            answer: answer.map(str::to_owned),
            ..Default::default()
        };
        b.queries(&p, 0, 0, 100)
    };
    let all = q(None).unwrap();
    let by_name = |n: &str| all.items.iter().find(|r| r.name == n).unwrap();
    assert_eq!(by_name("a.example").answer.as_deref(), Some("192.0.2.7"));
    assert_eq!(by_name("b.example").answer.as_deref(), Some("2001:db8::1"));
    assert_eq!(
        by_name("c.example").answer.as_deref(),
        Some("192.0.2.9"),
        "an IPv4-mapped IPv6 answer is shown as IPv4"
    );
    assert_eq!(by_name("d.example").answer, None);
    // The same function as `client`: a client at the same address is rendered the same way.
    for (name, bytes) in [("b.example", v6), ("c.example", mapped)] {
        assert_eq!(
            by_name(name).answer.as_deref(),
            Some(wrendns_telemetry::agg::client_text(bytes).as_str())
        );
    }
    for (value, want) in [
        ("192.0.2.7", vec!["a.example"]),
        ("2001:db8::1", vec!["b.example"]),
        ("192.0.2.9", vec!["c.example"]),
        ("::ffff:192.0.2.9", vec!["c.example"]),
        ("192.0.2.7,2001:db8::1", vec!["a.example", "b.example"]),
        (" 192.0.2.7 , , 192.0.2.9,", vec!["a.example", "c.example"]),
        ("198.51.100.1", vec![]),
    ] {
        let mut got: Vec<String> = q(Some(value))
            .unwrap()
            .items
            .into_iter()
            .map(|r| r.name)
            .collect();
        got.sort();
        assert_eq!(got, want, "answer={value}");
    }
    for bad in [
        "nope",
        "192.0.2.7,example.com",
        "[2001:db8::1]",
        "fe80::1%eth0",
    ] {
        let e = q(Some(bad)).unwrap_err();
        assert!(e.detail.contains("`answer`"), "{bad}: {e:?}");
    }
}

// REQ: UPS-009, CLU-010 (T26.8, ADR-1127) - the first `own_fetches_bypass_lists = false` in the filter
// settings waits for every member's build (`FilterConfig` refuses unknown fields, so an older member would
// refuse the shared entry), a dry run too; on, or another field, is never held; a file that sets the key
// makes every save of the entry wait, as `record_answers` does.
#[tokio::test(flavor = "multi_thread")]
async fn ups_009_own_fetch_switch_off_waits_for_every_members_build() {
    use crate::credential_tests::{
        harness_in, older_primary_and_replica, older_primary_and_replica_features,
    };
    use serde_json::json;
    const URL: &str = "/api/v1/filter-settings/default";
    let _turn = crate::secrets_api_tests::GATE.lock().await;
    let (_replica, old) = older_primary_and_replica_features("1.1.0", None, Some(Vec::new())).await;
    crate::guarded::set_this_node("pi-a");
    let h = harness_in("", Some(Arc::clone(&old.primary)));
    for target in [format!("{URL}?dryRun=true"), URL.to_owned()] {
        let (s, _, v) = h
            .call(
                "PUT",
                &target,
                Some(&json!({ "own_fetches_bypass_lists": false })),
            )
            .await;
        assert_eq!(s, axum::http::StatusCode::CONFLICT, "{v}");
        assert_eq!(v["code"], "upgrade_required", "{v}");
    }
    assert!(
        crate::managed::entries(h.auth.state()).filter.is_none(),
        "nothing is stored"
    );
    // On, with another field: not held.
    let (s, _, v) = h
        .call(
            "PUT",
            URL,
            Some(&json!({ "stale_after_days": 9, "own_fetches_bypass_lists": true })),
        )
        .await;
    assert_eq!(s, axum::http::StatusCode::OK, "{v}");
    let _ = old.stop.send(true);
    crate::upgrade_gate::forget_held();

    // A file that sets the key (false) names it in every stored entry: a save without it waits.
    let (_replica, old) = older_primary_and_replica_features("1.1.0", None, Some(Vec::new())).await;
    crate::guarded::set_this_node("pi-a");
    let h = harness_in(
        "[filter]\nown_fetches_bypass_lists = false\n",
        Some(Arc::clone(&old.primary)),
    );
    let (s, _, v) = h
        .call("PUT", URL, Some(&json!({ "stale_after_days": 9 })))
        .await;
    assert_eq!(s, axum::http::StatusCode::CONFLICT, "{v}");
    assert_eq!(v["code"], "upgrade_required", "{v}");
    let _ = old.stop.send(true);
    crate::upgrade_gate::forget_held();

    // Every member announces it: the write goes through.
    let (_replica, new) = older_primary_and_replica("1.1.0").await;
    crate::guarded::set_this_node("pi-a");
    let h = harness_in("", Some(Arc::clone(&new.primary)));
    let (s, _, v) = h
        .call(
            "PUT",
            URL,
            Some(&json!({ "own_fetches_bypass_lists": false })),
        )
        .await;
    assert_eq!(s, axum::http::StatusCode::OK, "{v}");
    let _ = new.stop.send(true);
    crate::upgrade_gate::forget_held();
}

// REQ: OBS-902, CLU-010 (T26.10, ADR-1122 section 4) - the first `[map.geoip] databases` that is not the default (the city or the
// network owner on, or the country off) waits for every member's build (`[map.geoip]` refuses unknown fields, so an older member would
// refuse the shared entry), a dry run too; the default value, sent back as it was read, is never held.
#[tokio::test(flavor = "multi_thread")]
async fn obs_902_geoip_databases_wait_for_every_members_build() {
    use crate::credential_tests::{
        harness_in, older_primary_and_replica, older_primary_and_replica_features,
    };
    use serde_json::json;
    const URL: &str = "/api/v1/map-settings/default";
    let _turn = crate::secrets_api_tests::GATE.lock().await;
    let (_replica, old) = older_primary_and_replica_features("1.1.0", None, Some(Vec::new())).await;
    crate::guarded::set_this_node("pi-a");
    let h = harness_in("", Some(Arc::clone(&old.primary)));
    let city = json!({ "geoip": { "enabled": true, "databases": { "country": true, "city": true, "network_owner": false } } });
    for target in [format!("{URL}?dryRun=true"), URL.to_owned()] {
        let (s, _, v) = h.call("PUT", &target, Some(&city)).await;
        assert_eq!(s, axum::http::StatusCode::CONFLICT, "{v}");
        assert_eq!(v["code"], "upgrade_required", "{v}");
    }
    assert!(
        crate::managed::entries(h.auth.state()).map.is_none(),
        "nothing is stored"
    );
    // The default value, as the UI sends back what it read: not held.
    let same = json!({ "geoip": { "enabled": true, "databases": { "country": true, "city": false, "network_owner": false } } });
    let (s, _, v) = h.call("PUT", URL, Some(&same)).await;
    assert_eq!(s, axum::http::StatusCode::OK, "{v}");
    let _ = old.stop.send(true);
    crate::upgrade_gate::forget_held();

    // Every member announces it: the write goes through.
    let (_replica, new) = older_primary_and_replica("1.1.0").await;
    crate::guarded::set_this_node("pi-a");
    let h = harness_in("", Some(Arc::clone(&new.primary)));
    let (s, _, v) = h.call("PUT", URL, Some(&city)).await;
    assert_eq!(s, axum::http::StatusCode::OK, "{v}");
    let _ = new.stop.send(true);
    crate::upgrade_gate::forget_held();
}
