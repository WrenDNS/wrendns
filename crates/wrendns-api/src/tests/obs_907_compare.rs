// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-907 (T58.4, ADR-1148 point 2) — comparing what devices had blocked over HTTP: one row
//! for each name with a count for each device, the names every device blocked first and marked, the
//! list or rule, the same role as the query log, a window of at most 7 days, and a read that says
//! when a bound ended it. The several-device `client` filter of `GET /queries` is checked here too.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;

use super::*;
use crate::queries_compare::{Bounds, CompareDevicesParams, MAX_ROWS_PER_DEVICE};

const A: &str = "192.0.2.10";
const B: &str = "192.0.2.11";
const C4: &str = "192.0.2.12";
const C6: &str = "2001:db8::c";

fn row(client: &str, name: &str, ts: u64, list: &str) -> QueryRow {
    QueryRow {
        id: None,
        time: "2026-10-04T12:00:00.000Z".into(),
        ts_unix_micros: ts,
        client: client.into(),
        client_name: None,
        group: None,
        name: name.into(),
        qtype: "A".into(),
        status: "blocked".into(),
        rcode: Some("NXDOMAIN".into()),
        proto: "udp".into(),
        list: Some(list.into()),
        rule: Some("domain".into()),
        total_ms: 1.0,
        upstream_ms: 0.0,
        response_bytes: 0,
        answers: 0,
        answer: None,
        location: None,
        location_unavailable: None,
        node: None,
    }
}

/// A log of fixed rows, newest first, paged by a numeric cursor; it answers `client` as the node does
/// (an address, or several comma-separated).
struct Log {
    fake: Fake,
    rows: Vec<QueryRow>,
    missing: Vec<String>,
    /// A device whose every page takes this long to read.
    slow: Option<(String, Duration)>,
    /// A device whose first page is empty but has a cursor (a workload filter can answer so).
    empty_first: Option<String>,
    /// REQ: OBS-907 (#352) — optional resolved addresses for router names / workloads.
    resolved: std::collections::BTreeMap<String, Vec<IpAddr>>,
}

impl Backend for Log {
    fn now_unix_seconds(&self) -> u64 {
        NOW
    }
    fn system_info(&self) -> SystemInfo {
        self.fake.system_info()
    }
    fn timeseries(&self, s: Step, f: u64, t: u64) -> Vec<TimeBucket> {
        self.fake.timeseries(s, f, t)
    }
    fn top(&self, k: TopKind, h: Hour, l: usize, c: Option<IpAddr>) -> Vec<TopItem> {
        self.fake.top(k, h, l, c)
    }
    fn latency(&self, b: LatencyBy, h: Hour) -> Vec<LatencyRow> {
        self.fake.latency(b, h)
    }
    fn missing_nodes(&self) -> Vec<String> {
        self.missing.clone()
    }
    fn queries(&self, p: &QueryParams, f: u64, t: u64, l: usize) -> Result<QueryPage, Problem> {
        let want: Vec<&str> = p
            .client
            .as_deref()
            .map(|c| c.split(',').map(str::trim).collect())
            .unwrap_or_default();
        if let Some((who, d)) = &self.slow
            && want.contains(&who.as_str())
        {
            std::thread::sleep(*d);
        }
        if let Some(who) = &self.empty_first
            && want.contains(&who.as_str())
            && p.cursor.is_none()
        {
            return Ok(QueryPage {
                items: Vec::new(),
                next_cursor: Some("0".into()),
                has_more: None,
                scanned: ScanStats::default(),
                missing_nodes: Vec::new(),
                client_truncated: false,
                location_unavailable: None,
            });
        }
        let start: usize = p
            .cursor
            .as_deref()
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let hits: Vec<&QueryRow> = self
            .rows
            .iter()
            .filter(|r| want.is_empty() || want.contains(&r.client.as_str()))
            .filter(|r| p.status.as_deref().is_none_or(|s| s == r.status))
            .filter(|r| {
                p.group
                    .as_deref()
                    .is_none_or(|g| r.group.as_deref() == Some(g))
            })
            .filter(|r| r.ts_unix_micros >= f && (t == 0 || r.ts_unix_micros < t))
            .collect();
        let items: Vec<QueryRow> = hits
            .iter()
            .skip(start)
            .take(l)
            .map(|r| (*r).clone())
            .collect();
        let next = (start + l < hits.len()).then(|| (start + l).to_string());
        Ok(QueryPage {
            items,
            next_cursor: next,
            has_more: None,
            scanned: ScanStats {
                segments: 1,
                blocks_read: 2,
                blocks_total: 3,
                rows_scanned: hits.len(),
            },
            missing_nodes: Vec::new(),
            client_truncated: false,
            location_unavailable: None,
        })
    }
    fn resolve_client_addresses(
        &self,
        client: &str,
        _from_us: u64,
        _to_us: u64,
    ) -> Result<Vec<IpAddr>, Problem> {
        let mut out = Vec::new();
        for t in client.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            let key = t.to_ascii_lowercase();
            let ips = if let Some(mapped) = self.resolved.get(&key) {
                mapped.clone()
            } else if let Ok(ip) = t.parse::<IpAddr>() {
                vec![ip]
            } else {
                Vec::new()
            };
            for ip in ips {
                let ip = match ip {
                    IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
                    IpAddr::V4(v4) => IpAddr::V4(v4),
                };
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
        Ok(out)
    }
    fn explain(&self, p: &ExplainParams) -> Result<Explanation, Problem> {
        self.fake.explain(p)
    }
    fn lists(&self) -> Vec<ListInfo> {
        Vec::new()
    }
    fn groups(&self) -> Vec<GroupInfo> {
        Vec::new()
    }
    fn clients(&self) -> Vec<ClientInfo> {
        Vec::new()
    }
    fn upstreams(&self) -> Vec<UpstreamInfo> {
        Vec::new()
    }
}

/// The app over `log`, with the admin's bearer token.
fn with_log(log: Log) -> (TestApp, Shared) {
    let state = Arc::new(wrendns_store::state::State::in_memory().unwrap());
    let auth = Arc::new(auth::Auth::new(state, auth::Settings::default()));
    let admin = auth
        .create_user(
            "root",
            "correct horse battery",
            auth::Role::Admin,
            false,
            NOW,
        )
        .unwrap();
    let (id, secret) = (auth::crypto::random_id(), auth::crypto::random_secret());
    auth.state()
        .create_token(
            &id,
            admin.id,
            "tests",
            &auth::crypto::secret_hash(&secret),
            "admin",
            None,
            NOW,
        )
        .unwrap();
    let sess = auth
        .start_session(&admin, "127.0.0.1".parse().unwrap(), auth_now())
        .unwrap();
    let backend: Shared = Arc::new(log);
    let router = router(Arc::clone(&backend), Arc::clone(&auth));
    (
        TestApp {
            router,
            bearer: format!("tt_{id}_{secret}"),
            cookie: format!("{}={}", auth::routes::COOKIE, sess.cookie),
            csrf: sess.csrf,
            auth,
        },
        backend,
    )
}

fn at(secs_ago: u64) -> u64 {
    (NOW - secs_ago) * 1_000_000
}

/// Both devices hit `shared.example`; each hits one name of its own.
fn fixture() -> Vec<QueryRow> {
    vec![
        row(A, "shared.example", at(60), "ads"),
        row(B, "shared.example", at(120), "ads"),
        row(A, "a-only.example", at(180), "trackers"),
        row(B, "b-only.example", at(240), "malware"),
        row(B, "b-only.example", at(300), "malware"),
        row(A, "shared.example", at(360), "ads"),
        // Outside the default hour.
        row(A, "old.example", at(7_200), "ads"),
        row(B, "old.example", at(7_300), "ads"),
    ]
}

fn log(rows: Vec<QueryRow>) -> Log {
    Log {
        fake: Fake::default(),
        rows,
        missing: Vec::new(),
        slow: None,
        empty_first: None,
        resolved: std::collections::BTreeMap::new(),
    }
}

#[tokio::test]
async fn obs_907_compare_lists_the_shared_name_first_and_each_devices_own() {
    let (app, _) = with_log(log(fixture()));
    let (st, _, v) = get(
        &app,
        &format!("/api/v1/queries/compare?client={A}&client={B}"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let names = v["names"].as_array().unwrap();
    let got: Vec<(&str, Vec<u64>, bool)> = names
        .iter()
        .map(|n| {
            (
                n["name"].as_str().unwrap(),
                n["counts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| c.as_u64().unwrap())
                    .collect(),
                n["all"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            ("shared.example", vec![2, 1], true),
            ("b-only.example", vec![0, 2], false),
            ("a-only.example", vec![1, 0], false),
        ],
        "the shared name first and marked; the last hour only"
    );
    assert_eq!(v["shared"], 1);
    assert_eq!(v["devices"][0]["client"], A);
    assert_eq!(v["devices"][1]["rowsRead"], 3);
    assert_eq!(names[0]["blocks"][0]["list"], "ads");
    assert_eq!(names[0]["blocks"][0]["rule"], "domain");
    assert_eq!(names[0]["blocks"][0]["count"], 3);
    assert!(
        v.get("stoppedEarly").is_none(),
        "the whole window was read: {v}"
    );
    assert_eq!(v["rowsRead"], 6);
}

#[tokio::test]
async fn obs_907_compare_a_device_with_several_addresses_is_one_device() {
    let mut rows = fixture();
    rows.push(row(C4, "shared.example", at(30), "ads"));
    rows.push(row(C6, "shared.example", at(40), "ads"));
    rows.push(row(C6, "c-only.example", at(50), "ads"));
    let (app, _) = with_log(log(rows));
    let c = format!("{C4},{C6}");
    let (st, _, v) = get(
        &app,
        &format!("/api/v1/queries/compare?client={A}&client={c}&from=-1h"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["devices"].as_array().unwrap().len(), 2);
    assert_eq!(v["names"][0]["name"], "shared.example");
    assert_eq!(v["names"][0]["counts"], serde_json::json!([2, 2]));
}

#[tokio::test]
async fn obs_907_compare_asks_for_two_to_eight_devices_and_at_most_seven_days() {
    let (app, _) = with_log(log(fixture()));
    for (q, why) in [
        ("", "no device"),
        (&format!("client={A}") as &str, "one device"),
        (&format!("client={A}&client={A}"), "a device twice"),
        (&format!("client={A}&client={B}&from=-8d"), "eight days"),
        (
            &format!("client={A}&client={B}&from=-1h&to=-2h"),
            "from after to",
        ),
        (
            &format!("client={A}&client={B}&nope=1"),
            "an unknown parameter",
        ),
        (&format!("client={A}&client="), "an empty device"),
        (
            &(0..9)
                .map(|i| format!("client=192.0.2.{i}"))
                .collect::<Vec<_>>()
                .join("&"),
            "nine devices",
        ),
    ] {
        let (st, _, v) = get(&app, &format!("/api/v1/queries/compare?{q}")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{why}: {v}");
    }
    // Seven days exactly is allowed.
    let (st, _, v) = get(
        &app,
        &format!("/api/v1/queries/compare?client={A}&client={B}&from=-7d"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        v["names"].as_array().unwrap().len(),
        4,
        "old.example is inside 7 days"
    );
}

#[tokio::test]
async fn obs_907_compare_says_when_a_row_bound_stopped_the_read() {
    // A hits one name 30,000 times: the read stops at its row bound and says so.
    let mut rows: Vec<QueryRow> = (0..30_000)
        .map(|i| row(A, "noisy.example", at(10) - i, "ads"))
        .collect();
    // Newer than the oldest row read for A: inside the span both devices cover.
    rows.push(row(B, "noisy.example", at(10) + 5, "ads"));
    let (app, _) = with_log(log(rows));
    let (st, _, v) = get(
        &app,
        &format!("/api/v1/queries/compare?client={A}&client={B}"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["stoppedEarly"], "rows");
    assert_eq!(v["devices"][0]["stopped"], "rows");
    assert_eq!(v["devices"][0]["rowsRead"], MAX_ROWS_PER_DEVICE);
    assert!(v["devices"][1].get("stopped").is_none());
    assert_eq!(v["names"][0]["all"], true);
}

#[tokio::test]
async fn obs_907_compare_says_when_the_time_bound_stopped_the_read() {
    // 2,500 blocked queries each: the first page of each is always read, the rest is stopped by the time.
    let mut rows: Vec<QueryRow> = (0..2_500)
        .map(|i| row(A, "a.example", at(10) - i, "ads"))
        .collect();
    rows.extend((0..2_500).map(|i| row(B, "b.example", at(10) - i, "ads")));
    rows.sort_by_key(|r| std::cmp::Reverse(r.ts_unix_micros));
    let (_app, backend) = with_log(log(rows));
    let p = CompareDevicesParams {
        client: Some(vec![A.into(), B.into()]),
        ..CompareDevicesParams::default()
    };
    let bounds = Bounds {
        rows_per_device: 25_000,
        read: Duration::ZERO,
    };
    let out = crate::queries_compare::run(backend, p, bounds, None)
        .await
        .unwrap();
    assert_eq!(out.stopped_early.as_deref(), Some("time"));
    assert_eq!(out.devices[0].rows_read, 1_000);
    assert_eq!(out.devices[1].rows_read, 1_000);
    assert!(
        out.unread_devices.is_empty(),
        "each device had its first page"
    );
}

#[tokio::test]
async fn obs_907_compare_names_the_nodes_it_could_not_read() {
    let mut l = log(fixture());
    l.missing = vec!["pi2".into()];
    let (app, _) = with_log(l);
    let (st, _, v) = get(
        &app,
        &format!("/api/v1/queries/compare?client={A}&client={B}"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["missingNodes"], serde_json::json!(["pi2"]));
}

#[tokio::test]
async fn obs_907_compare_needs_a_signed_in_caller_and_is_a_group_aware_route() {
    use axum::http::Method;
    let (app, _) = with_log(log(fixture()));
    let req = Request::get(format!("/api/v1/queries/compare?client={A}&client={B}"))
        .body(Body::empty())
        .unwrap();
    let (st, _, _) = send(&app, req).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "signed in only");
    assert!(auth::agent::group_aware(
        &Method::GET,
        "/api/v1/queries/compare"
    ));
    assert!(!auth::agent::group_aware(
        &Method::POST,
        "/api/v1/queries/compare"
    ));
}

/// Only the API's pass-through of `client` to the backend: the split of the comma list into devices is the
/// backend's, and is tested against the real store in `wrendns` (`api_backend.rs`, the OBS-003 / ADR-1013 client
/// filter test, which also covers router names and the address cap). No real-store test is added here.
#[tokio::test]
async fn obs_907_the_query_search_takes_several_devices() {
    let (app, _) = with_log(log(fixture()));
    let (st, _, v) = get(&app, &format!("/api/v1/queries?client={A},{B}&limit=100")).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["items"].as_array().unwrap().len(), 8);
    let (_, _, one) = get(&app, &format!("/api/v1/queries?client={B}&limit=100")).await;
    let clients: Vec<&str> = one["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["client"].as_str().unwrap())
        .collect();
    assert_eq!(clients.len(), 4);
    assert!(clients.iter().all(|c| *c == B));
}

fn kids_row(client: &str, name: &str, ts: u64, group: &str) -> QueryRow {
    QueryRow {
        group: Some(group.into()),
        ..row(client, name, ts, "ads")
    }
}

#[tokio::test]
async fn obs_907_compare_gives_a_slow_device_no_more_time_than_the_others() {
    // A's every page takes 40 ms and it has 10 pages; the whole read may take 50 ms. B must still be read.
    let mut rows: Vec<QueryRow> = (0..10_000)
        .map(|i| row(A, "noisy.example", at(10) - i, "ads"))
        .collect();
    rows.push(row(B, "b.example", at(20), "ads"));
    let mut l = log(rows);
    l.slow = Some((A.into(), Duration::from_millis(40)));
    let (_app, backend) = with_log(l);
    let p = CompareDevicesParams {
        client: Some(vec![A.into(), B.into()]),
        ..CompareDevicesParams::default()
    };
    let bounds = Bounds {
        rows_per_device: 25_000,
        read: Duration::from_millis(50),
    };
    let out = crate::queries_compare::run(backend, p, bounds, None)
        .await
        .unwrap();
    assert_eq!(
        out.devices[1].rows_read, 1,
        "B read through, though A used the time"
    );
    assert!(out.devices[1].stopped.is_none());
    assert_eq!(out.devices[0].stopped.as_deref(), Some("time"));
    assert!(
        out.devices[0].rows_read >= 1000,
        "A's first page is always read"
    );
    assert_eq!(out.stopped_early.as_deref(), Some("time"));
    assert_eq!(out.unread_devices.len(), 0);
}

#[tokio::test]
async fn obs_907_compare_counts_every_device_over_the_span_all_of_them_covered() {
    // A is noisy: its 25,000-row bound is reached in the newest 20 minutes. B is quiet and read through.
    // `old.example` was blocked for both 3 hours ago, before A's covered span: it must not be counted for
    // B alone (that would show it as blocked for B and not for A).
    let step = 1_200_000_000 / 26_000; // 26,000 rows in 20 minutes
    let mut rows: Vec<QueryRow> = (0..26_000)
        .map(|i| row(A, "noisy.example", at(0) - i * step, "ads"))
        .collect();
    rows.push(row(A, "old.example", at(3 * 3600), "ads"));
    rows.push(row(B, "old.example", at(3 * 3600 + 5), "ads"));
    rows.push(row(B, "noisy.example", at(30), "ads"));
    rows.sort_by_key(|r| std::cmp::Reverse(r.ts_unix_micros));
    let (app, _) = with_log(log(rows));
    let (st, _, v) = get(
        &app,
        &format!("/api/v1/queries/compare?client={A}&client={B}&from=-24h"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["stoppedEarly"], "rows");
    let a_oldest = v["devices"][0]["coveredFromUs"].as_u64().unwrap();
    assert_eq!(v["covered_from_us"], serde_json::Value::Null);
    assert_eq!(
        v["coveredFromUs"].as_u64().unwrap(),
        a_oldest,
        "the span is the newest of the floors"
    );
    assert_eq!(
        v["devices"][1]["coveredFromUs"].as_u64().unwrap(),
        (NOW - 86_400) * 1_000_000,
        "B was read through"
    );
    let names: Vec<&str> = v["names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec!["noisy.example"],
        "old.example is older than the span A covered"
    );
    assert_eq!(v["names"][0]["counts"][1], 1);
    assert_eq!(v["names"][0]["all"], true);
}

#[tokio::test]
async fn obs_907_compare_refuses_two_devices_that_share_an_address() {
    let (app, _) = with_log(log(fixture()));
    for q in [
        format!("client={A},{C4}&client={B},{A}"),
        format!("client={A}&client={A}"),
        // The same IPv4 address written as IPv4-mapped IPv6.
        format!("client={A}&client=::ffff:{A}"),
    ] {
        let (st, _, v) = get(&app, &format!("/api/v1/queries/compare?{q}")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{q}: {v}");
        assert!(v["detail"].as_str().unwrap().contains(A), "{v}");
    }
}

#[test]
fn obs_907_compare_names_time_before_rows_when_devices_stopped_for_different_reasons() {
    let d = |s: Option<&str>| crate::queries_compare::CompareDevice {
        client: "x".into(),
        rows_read: 0,
        stopped: s.map(str::to_owned),
        covered_from_us: 0,
    };
    let reason = |v: Vec<Option<&str>>| {
        let devs: Vec<_> = v.into_iter().map(d).collect();
        crate::queries_compare::reason_for_test(&devs)
    };
    assert_eq!(
        reason(vec![Some("rows"), Some("time")]).as_deref(),
        Some("time")
    );
    assert_eq!(
        reason(vec![Some("time"), Some("rows")]).as_deref(),
        Some("time")
    );
    assert_eq!(reason(vec![Some("rows"), None]).as_deref(), Some("rows"));
    assert_eq!(reason(vec![None, None]), None);
}

#[test]
fn obs_907_compare_gives_a_person_one_comparison_at_a_time_and_a_node_four() {
    use crate::queries_compare::{MAX_CONCURRENT, permit};
    let first = permit(9_001, 1).unwrap();
    assert!(permit(9_001, 1).is_err(), "a second of the same person's");
    let mut others = Vec::new();
    for who in 0..i64::try_from(MAX_CONCURRENT - 1).unwrap() {
        others.push(permit(9_100 + who, 1).unwrap());
    }
    assert!(permit(9_200, 1).is_err(), "the node's own limit");
    drop(first);
    let again = permit(9_001, 1).unwrap();
    drop(again);
    drop(others);
}

#[tokio::test]
async fn obs_907_compare_narrows_a_group_token_to_its_group_and_refuses_one_without_the_log_scope()
{
    let rows = vec![
        kids_row(A, "kids-a.example", at(60), "kids"),
        kids_row(B, "kids-a.example", at(70), "kids"),
        kids_row(C4, "other.example", at(80), "default"),
        kids_row(B, "other.example", at(90), "kids"),
    ];
    let (app, _) = with_log(log(rows));
    let mint = |scopes: serde_json::Value| {
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "t", "kind": "agent", "group": "kids", "scopes": scopes}),
        )
    };
    let (s, _, v) = send(&app, mint(serde_json::json!(["querylog:read"]))).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let kids = v["token"].as_str().unwrap().to_owned();
    let call = |uri: String, bearer: String| {
        Request::get(uri)
            .header("authorization", format!("Bearer {bearer}"))
            .header("x-wrendns-reason", "test")
            .body(Body::empty())
            .unwrap()
    };
    // Asking for another group's device, and for the other group by name, still reads the kids' queries only.
    let uri = format!("/api/v1/queries/compare?client={A}&client={C4}&group=default");
    let (s, _, v) = send(&app, call(uri.clone(), kids.clone())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["devices"][0]["rowsRead"], 1);
    assert_eq!(
        v["devices"][1]["rowsRead"], 0,
        "{v}: the default group's device is not seen"
    );
    let names: Vec<&str> = v["names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["kids-a.example"]);
    // The admin's own token, asking the same, sees it.
    let (s, _, v) = get(&app, &uri).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        v["devices"][1]["rowsRead"], 1,
        "an unrestricted token reads the device"
    );
    // A token with no query-log scope is refused, one with it is let in.
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            serde_json::json!({"name": "an", "kind": "agent", "scopes": ["analytics:read"]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let an = v["token"].as_str().unwrap().to_owned();
    let (s, _, _) = send(
        &app,
        call(format!("/api/v1/queries/compare?client={A}&client={B}"), an),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "analytics:read is not the query log"
    );
    let (s, _, _) = send(
        &app,
        call(
            format!("/api/v1/queries/compare?client={A}&client={B}"),
            kids,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn obs_907_compare_survives_a_device_that_read_nothing_and_stopped_on_time() {
    // A's first page is empty but has a cursor, and the time bound ends the rest: A has no oldest row. The
    // answer must stay sane: B's names counted, no span at the end of time, and A named as unread.
    let mut l = log(fixture());
    l.empty_first = Some(A.into());
    let (_app, backend) = with_log(l);
    let p = CompareDevicesParams {
        client: Some(vec![A.into(), B.into()]),
        ..CompareDevicesParams::default()
    };
    let bounds = Bounds {
        rows_per_device: 25_000,
        read: Duration::ZERO,
    };
    let out = crate::queries_compare::run(backend, p, bounds, None)
        .await
        .unwrap();
    assert_eq!(out.devices[0].rows_read, 0);
    assert_eq!(out.devices[0].stopped.as_deref(), Some("time"));
    assert_eq!(out.unread_devices, vec![A.to_owned()]);
    assert_eq!(
        out.covered_from_us,
        out.from * 1_000_000,
        "the unread device does not move the span"
    );
    assert!(
        out.devices[0].covered_from_us <= out.to * 1_000_000,
        "{:?}",
        out.devices[0]
    );
    assert!(
        out.names.iter().any(|n| n.name == "b-only.example"),
        "B's names are still counted"
    );
}

#[tokio::test]
async fn obs_907_compare_takes_the_newest_of_several_floors_as_the_shared_span() {
    // A and C both stop on rows, A after 20 minutes of rows and C after 60: the span is A's floor, the newer.
    let a_step = 1_200_000_000 / 26_000;
    let c_step = 3_600_000_000 / 26_000;
    let mut rows: Vec<QueryRow> = (0..26_000)
        .map(|i| row(A, "noisy.example", at(0) - i * a_step, "ads"))
        .collect();
    rows.extend((0..26_000).map(|i| row(C4, "noisy.example", at(0) - i * c_step, "ads")));
    // B blocked a name 40 minutes ago: between the two floors, older than A's, so it is not counted.
    rows.push(row(B, "between.example", at(40 * 60), "ads"));
    rows.push(row(B, "noisy.example", at(30), "ads"));
    rows.sort_by_key(|r| std::cmp::Reverse(r.ts_unix_micros));
    let (app, _) = with_log(log(rows));
    let (st, _, v) = get(
        &app,
        &format!("/api/v1/queries/compare?client={A}&client={B}&client={C4}&from=-24h"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let (fa, fc) = (
        v["devices"][0]["coveredFromUs"].as_u64().unwrap(),
        v["devices"][2]["coveredFromUs"].as_u64().unwrap(),
    );
    assert!(fa > fc, "A's floor is newer than C's: {fa} {fc}");
    assert_eq!(v["coveredFromUs"].as_u64().unwrap(), fa);
    let names: Vec<&str> = v["names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec!["noisy.example"],
        "between.example is older than the shared span"
    );
}

#[tokio::test]
async fn obs_907_compare_refuses_a_bad_token_before_reading_and_a_busy_one_with_retry_after() {
    let (app, _) = with_log(log(fixture()));
    let (st, _, v) = get(
        &app,
        &format!("/api/v1/queries/compare?client={A}&client=not-an-address"),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        v["detail"].as_str().unwrap().contains("not-an-address"),
        "{v}"
    );
    // The busy answer: its own problem type, and when to ask again.
    let held = crate::queries_compare::permit(1, 7).unwrap();
    let busy = crate::queries_compare::permit(1, 7).err().unwrap();
    assert_eq!(busy.code, crate::problem::Code::CompareBusy);
    assert_eq!(busy.retry_after, Some(8));
    drop(held);
}

#[tokio::test]
async fn obs_907_compare_rejects_resolved_overlap_and_allows_distinct_devices() {
    let mut l = log(fixture());
    l.resolved
        .insert("hostname:laptop".into(), vec![A.parse().unwrap()]);
    l.resolved
        .insert("hostname:phone".into(), vec![B.parse().unwrap()]);
    l.resolved.insert(
        "media/deploy/app".into(),
        vec!["10.42.0.5".parse().unwrap()],
    );
    let (app, _) = with_log(l);
    // Router name + matching literal IPv4.
    let (st, _, v) = get(
        &app,
        &format!("/api/v1/queries/compare?client=hostname:laptop&client={A}"),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
    let d = v["detail"].as_str().unwrap();
    assert!(
        d.contains("hostname:laptop") && d.contains(A),
        "detail should name both tokens and the shared IP: {v}"
    );
    // Router name + matching IPv4-mapped IPv6.
    let (st, _, v) = get(
        &app,
        &format!("/api/v1/queries/compare?client=hostname:laptop&client=::ffff:{A}"),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
    let d = v["detail"].as_str().unwrap();
    assert!(
        d.contains("hostname:laptop") && d.contains(&format!("::ffff:{A}")) && d.contains(A),
        "detail should name both tokens and the canonical IP: {v}"
    );
    // Workload + one of its pod addresses.
    let (st, _, v) = get(
        &app,
        "/api/v1/queries/compare?client=media/deploy/app&client=10.42.0.5",
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
    let d = v["detail"].as_str().unwrap();
    assert!(
        d.contains("media/deploy/app") && d.contains("10.42.0.5"),
        "detail should name both tokens: {v}"
    );
    // Distinct resolved devices are accepted.
    let (st, _, v) = get(
        &app,
        "/api/v1/queries/compare?client=hostname:laptop&client=hostname:phone",
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
}
