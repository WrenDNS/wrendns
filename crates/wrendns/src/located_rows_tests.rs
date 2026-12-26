// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-902, OBS-003 (T26.12, ADR-1122 sections 2 and 6) - located query-log rows on a real
//! node's backend: a row is placed when it is read (a newer database places an old row again), the
//! request's budget and the node's permits, and the privacy level.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use wrendns_api::Backend;
use wrendns_api::auth::{Auth, Settings};
use wrendns_api::locate::locate_page;
use wrendns_api::model::{QueryPage, QueryParams};
use wrendns_store::qlog;
use wrendns_telemetry::event::{Answer, Name, Record};
use wrendns_telemetry::ring::Sink;
use wrendns_telemetry::{Proto, QueryEvent, Status};

use crate::api_backend::ApiBackend;
use crate::geoip::editions::EditionId;
use crate::geoip::mmdb::build::{self as mmb, V, map as vmap, s as vs};
use crate::geoip::{GeoIp, Options};

/// 2026-10-01 and 2026-11-05, as Unix seconds.
const OCT: u64 = 1_790_812_800;
const NOV: u64 = 1_793_750_400;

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

/// The settings that switch the city and network owner databases on (the country file off).
const GEOIP_ON: &str = "[map.geoip]\nenabled = true\n[map.geoip.databases]\ncountry = false\ncity = true\nnetwork_owner = true\n";

/// A city file of the test: 203.0.113.0/24 is `city` in `cc`, 198.51.100.0/24 is in Berlin.
fn city_file(epoch: u64, city: &str, cc: &str) -> Vec<u8> {
    let rec = |cc: &str, city: &str, lat: f64, lon: f64| {
        vmap(vec![
            ("country", vmap(vec![("iso_code", vs(cc))])),
            ("city", vmap(vec![("names", vmap(vec![("en", vs(city))]))])),
            (
                "location",
                vmap(vec![
                    ("latitude", V::F64(lat)),
                    ("longitude", V::F64(lon)),
                    ("accuracy_radius", V::U16(50)),
                ]),
            ),
        ])
    };
    let mut sp = mmb::Spec::new(28, 6)
        .net("203.0.113.0", 24, rec(cc, city, 52.37, 4.89))
        .net("198.51.100.0", 24, rec("DE", "Berlin", 52.52, 13.4));
    sp.database_type = "DBIP-City-Lite".to_owned();
    sp.build_epoch = epoch;
    mmb::build(&sp).unwrap()
}

fn owner_file(epoch: u64) -> Vec<u8> {
    let mut sp = mmb::Spec::new(24, 6).net(
        "203.0.113.0",
        24,
        vmap(vec![
            ("autonomous_system_number", V::U32(64_500)),
            ("autonomous_system_organization", vs("Example Hosting")),
        ]),
    );
    sp.database_type = "DBIP-ASN-Lite (compat=GeoLite2-ASN)".to_owned();
    sp.build_epoch = epoch;
    mmb::build(&sp).unwrap()
}

fn geo_with(change: impl FnOnce(&mut Options)) -> Arc<GeoIp> {
    let mut o = Options::default();
    change(&mut o);
    Arc::new(GeoIp::new(o, 0))
}

/// A backend over `toml`, the query log started, and `geo` as its GeoIP service.
fn backend(
    dir: &std::path::Path,
    toml: &str,
    geo: &Arc<GeoIp>,
) -> (ApiBackend, Option<Box<dyn Sink>>) {
    let cfg = cfg_in(dir, toml);
    let (sink, stats) = crate::server::query_log(&cfg, None);
    let mut src = crate::http::tests::sources_in(dir);
    src.qlog = stats;
    src.geoip = Arc::clone(geo);
    src.config.store(Arc::new(cfg));
    let db = Arc::new(wrendns_store::state::State::open(&dir.join("state.db")).unwrap());
    let _ = src.auth.set(Arc::new(Auth::new(db, Settings::default())));
    (ApiBackend { src: Arc::new(src) }, sink)
}

fn event(ts_us: u64) -> QueryEvent {
    QueryEvent {
        ts_us,
        client_ip: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 198, 51, 100, 9],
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

/// Writes one lookup per answer address (IPv4, as text) and seals the log.
fn write_rows(sink: Option<Box<dyn Sink>>, answers: &[&str]) {
    let mut sink = sink.expect("the query log started");
    let base = crate::annotations::now_ms() * 1_000;
    for (i, a) in answers.iter().enumerate() {
        let ip: std::net::Ipv4Addr = a.parse().unwrap();
        let name = wrendns_proto::NameBuf::from_presentation(&format!("h{i}.example")).unwrap();
        sink.record(&Record::Query(
            event(base + i as u64),
            Name::from_wire(name.as_wire()),
            Answer::from_bytes(&ip.octets()),
        ));
    }
    drop(sink);
}

fn read(b: &ApiBackend) -> QueryPage {
    b.queries(&QueryParams::default(), 0, 4_000_000_000_000_000, 100)
        .unwrap()
}

fn ips(list: &[&str]) -> Vec<IpAddr> {
    list.iter().map(|a| a.parse().unwrap()).collect()
}

/// REQ: OBS-902, OBS-003 (T26.12 AC 1) - the log stores the address, not where it is: a row is placed
/// when it is read, so a newer database places an old row again and `location.db` changes. A page
/// read without `locate` carries no location; the row's stored fields do not change.
#[test]
fn obs_902_query_rows_located_at_read_time() {
    let dir = tempfile::tempdir().unwrap();
    let geo = geo_with(|_| {});
    let (b, sink) = backend(dir.path(), GEOIP_ON, &geo);
    write_rows(sink, &["203.0.113.9", "198.51.100.4", "192.0.2.77"]);
    geo.load_for_test(EditionId::City, city_file(OCT, "Amsterdam", "NL"));
    geo.load_for_test(EditionId::NetworkOwner, owner_file(OCT));

    let mut page = read(&b);
    assert_eq!(page.items.len(), 3);
    assert!(
        page.items
            .iter()
            .all(|r| r.location.is_none() && r.answer.is_some()),
        "no `locate`: the stored row only"
    );
    assert_eq!(page.location_unavailable, None);
    locate_page(&b, &mut page);
    let by_answer = |p: &QueryPage, a: &str| {
        p.items
            .iter()
            .find(|r| r.answer.as_deref() == Some(a))
            .unwrap()
            .clone()
    };
    let amsterdam = by_answer(&page, "203.0.113.9").location.unwrap();
    assert_eq!(amsterdam.country.as_deref(), Some("NL"));
    assert_eq!(amsterdam.city.as_deref(), Some("Amsterdam"));
    assert_eq!(
        (amsterdam.lat, amsterdam.lon, amsterdam.accuracy_km),
        (Some(52.37), Some(4.89), Some(50))
    );
    assert_eq!(
        (amsterdam.asn, amsterdam.network_owner.as_deref()),
        (Some(64_500), Some("Example Hosting"))
    );
    assert_eq!(amsterdam.db, "dbip-city-lite 2026-10");
    let berlin = by_answer(&page, "198.51.100.4").location.unwrap();
    assert_eq!(berlin.city.as_deref(), Some("Berlin"));
    assert_eq!(berlin.asn, None, "the owner file has no entry for it");
    assert!(
        by_answer(&page, "192.0.2.77").location.is_none(),
        "no entry"
    );
    assert_eq!(page.location_unavailable, None);

    // A newer database: the same old row is placed again, somewhere else, and says which database.
    geo.load_for_test(EditionId::City, city_file(NOV, "Rotterdam", "NL"));
    let mut again = read(&b);
    locate_page(&b, &mut again);
    let moved = by_answer(&again, "203.0.113.9").location.unwrap();
    assert_eq!(moved.city.as_deref(), Some("Rotterdam"));
    assert_eq!(moved.db, "dbip-city-lite 2026-11");
    assert_ne!(moved.db, amsterdam.db);
    // The stored row is what it was.
    let plain = read(&b);
    assert!(plain.items.iter().all(|r| r.location.is_none()));
    assert_eq!(
        by_answer(&plain, "203.0.113.9").ts_unix_micros,
        by_answer(&page, "203.0.113.9").ts_unix_micros
    );
}

/// REQ: OBS-902 (T26.12 AC 1) - with only the country file on, a row's place is the country and the
/// database that gave it; with the switch off, the page says `geoip_off`; with no file yet, `geoip_missing`.
#[test]
fn obs_902_locate_says_why_nothing_is_placed() {
    let dir = tempfile::tempdir().unwrap();
    let geo = geo_with(|_| {});
    let (b, sink) = backend(dir.path(), GEOIP_ON, &geo);
    write_rows(sink, &["203.0.113.9"]);
    // On, and no file on this node yet.
    let mut page = read(&b);
    locate_page(&b, &mut page);
    assert_eq!(page.location_unavailable.as_deref(), Some("geoip_missing"));
    assert!(page.items[0].location.is_none());
    assert_eq!(page.items.len(), 1, "the page still answers");

    // Off.
    let dir = tempfile::tempdir().unwrap();
    let geo = geo_with(|_| {});
    let (b, sink) = backend(dir.path(), "", &geo);
    write_rows(sink, &["203.0.113.9"]);
    geo.load_for_test(EditionId::City, city_file(OCT, "Amsterdam", "NL"));
    let mut page = read(&b);
    locate_page(&b, &mut page);
    assert_eq!(page.location_unavailable.as_deref(), Some("geoip_off"));
    assert!(page.items[0].location.is_none());
}

/// REQ: OBS-902 (T26.12 AC 2) - the request's budget ran out: the page still answers, every row is
/// there, `locationUnavailable` is `budget`, and no row is placed that was not looked up. The same
/// when the node's one permit is held by other locate work for longer than the wait.
#[test]
fn obs_902_locate_budget() {
    let dir = tempfile::tempdir().unwrap();
    let geo = geo_with(|o| o.locate_budget = Duration::ZERO);
    let (b, sink) = backend(dir.path(), GEOIP_ON, &geo);
    write_rows(sink, &["203.0.113.9", "198.51.100.4", "203.0.113.10"]);
    geo.load_for_test(EditionId::City, city_file(OCT, "Amsterdam", "NL"));
    let mut page = read(&b);
    locate_page(&b, &mut page);
    assert_eq!(page.items.len(), 3, "the page still answers");
    assert_eq!(page.location_unavailable.as_deref(), Some("budget"));
    assert!(page.items.iter().all(|r| r.location.is_none()), "{page:?}");

    // Time to read, but no turn: one permit, held; the wait is short.
    let dir = tempfile::tempdir().unwrap();
    let geo = geo_with(|o| {
        o.locate_permits = Some(1);
        o.permit_wait = Duration::from_millis(30);
    });
    let (b, sink) = backend(dir.path(), GEOIP_ON, &geo);
    write_rows(sink, &["203.0.113.9", "198.51.100.4"]);
    geo.load_for_test(EditionId::City, city_file(OCT, "Amsterdam", "NL"));
    let held = geo.hold_permit_for_test().expect("a free permit");
    let started = std::time::Instant::now();
    let mut page = read(&b);
    locate_page(&b, &mut page);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "a request never waits long for its turn"
    );
    assert_eq!(page.items.len(), 2);
    assert_eq!(page.location_unavailable.as_deref(), Some("budget"));
    assert!(page.items.iter().all(|r| r.location.is_none()));
    // The turn comes back and the same page is placed.
    drop(held);
    let mut page = read(&b);
    locate_page(&b, &mut page);
    assert_eq!(page.location_unavailable, None);
    assert!(page.items.iter().all(|r| r.location.is_some()));
    assert_eq!(geo.free_permits_for_test(), 1, "every permit is given back");
}

/// REQ: OBS-902 (T26.12 AC 2) - all locate work of a node is behind one set of permits: with two,
/// a third request waits; a node of two cores or fewer has one.
#[test]
fn obs_902_locate_permits_are_shared_by_every_request() {
    let geo = geo_with(|o| {
        o.locate_permits = Some(2);
        o.permit_wait = Duration::from_millis(20);
    });
    let a = geo.hold_permit_for_test().unwrap();
    let b = geo.hold_permit_for_test().unwrap();
    assert!(geo.hold_permit_for_test().is_none(), "two permits only");
    drop(a);
    assert!(geo.hold_permit_for_test().is_some());
    drop(b);
    assert_eq!(geo.free_permits_for_test(), 2);
    // a lookup of nothing takes no permit
    let _held = (
        geo.hold_permit_for_test().unwrap(),
        geo.hold_permit_for_test().unwrap(),
    );
    let dir = tempfile::tempdir().unwrap();
    let (b, _sink) = backend(dir.path(), GEOIP_ON, &geo);
    geo.load_for_test(EditionId::City, city_file(OCT, "Amsterdam", "NL"));
    let ans = b.geoip_place(&[]);
    assert_eq!(ans.state, wrendns_api::locate::PlaceState::Ready);
    assert!(!ans.budget);
    let ans = b.geoip_place(&ips(&["203.0.113.9"]));
    assert!(ans.budget && ans.places == vec![None], "{ans:?}");
}

/// REQ: OBS-902, OBS-003 (T26.12 AC 3) - privacy levels: no address is placed above level 0 (rows
/// written at level 1 or 2 hold none, and the page says `privacy`, also for rows written before the
/// rise); level 3 keeps no log at all; `record_answers = false` leaves nothing to place.
#[test]
fn obs_902_locate_respects_privacy() {
    // Written at level 0, read at level 1: the address is still in the old row, the place is not given.
    let dir = tempfile::tempdir().unwrap();
    let geo = geo_with(|_| {});
    let (b0, sink) = backend(dir.path(), GEOIP_ON, &geo);
    write_rows(sink, &["203.0.113.9"]);
    geo.load_for_test(EditionId::City, city_file(OCT, "Amsterdam", "NL"));
    let mut page = read(&b0);
    locate_page(&b0, &mut page);
    assert!(page.items[0].location.is_some(), "level 0 places it");
    let set_level = |level: u8| {
        let cfg = cfg_in(
            dir.path(),
            &format!("{GEOIP_ON}[telemetry.qlog]\nprivacy_level = {level}\n"),
        );
        b0.src.config.store(Arc::new(cfg));
    };
    set_level(1);
    let mut page = read(&b0);
    locate_page(&b0, &mut page);
    assert_eq!(page.location_unavailable.as_deref(), Some("privacy"));
    assert!(page.items.iter().all(|r| r.location.is_none()), "{page:?}");
    for level in [2, 3] {
        set_level(level);
        assert_eq!(
            b0.geoip_place(&ips(&["203.0.113.9"])).state,
            wrendns_api::locate::PlaceState::Privacy,
            "level {level}"
        );
    }
    // Rows written at level 1 hold no address, so there is nothing to place.
    let dir = tempfile::tempdir().unwrap();
    let (b, sink) = backend(
        dir.path(),
        &format!("{GEOIP_ON}[telemetry.qlog]\nprivacy_level = 1\n"),
        &geo,
    );
    write_rows(sink, &["203.0.113.9"]);
    let rows = qlog::search(&dir.path().join("qlog"), &qlog::Filter::default(), 10, None)
        .unwrap()
        .rows;
    assert_eq!(rows[0].answer, None);
    let mut page = read(&b);
    locate_page(&b, &mut page);
    assert!(page.items.iter().all(|r| r.location.is_none()));
    // `record_answers` off: no address stored, none placed, and no notice of "privacy".
    let dir = tempfile::tempdir().unwrap();
    let (b, sink) = backend(
        dir.path(),
        &format!("{GEOIP_ON}[telemetry.qlog]\nrecord_answers = false\n"),
        &geo,
    );
    write_rows(sink, &["203.0.113.9"]);
    let mut page = read(&b);
    locate_page(&b, &mut page);
    assert!(page.items[0].answer.is_none() && page.items[0].location.is_none());
    assert_eq!(page.location_unavailable, None);
}

/// REQ: OBS-902, OBS-003 (T26.12 AC 3) - the live tail carries the answer address only at privacy
/// level 0 (and only when `record_answers` is on), because a located stream places what the row holds.
#[test]
fn obs_902_locate_stream_rows_follow_the_privacy_level() {
    let wire = wrendns_proto::NameBuf::from_presentation("shop.example").unwrap();
    let record = Record::Query(
        event(1),
        Name::from_wire(wire.as_wire()),
        Answer::from_bytes(&[203, 0, 113, 9]),
    );
    for (level, expect) in [(0u8, true), (1, false), (2, false)] {
        let tail = crate::tail::Tail::new(level).unwrap();
        let (mut rx, _slot) = tail.subscribe().unwrap();
        let mut sink = tail.sink(wrendns_telemetry::Hub::new(4096));
        sink.record(&record);
        let got = rx.try_recv().unwrap();
        assert_eq!(got.answer.is_some(), expect, "level {level}");
    }
}
