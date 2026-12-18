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
    rows.push(row(B, "noisy.example", at(20), "ads"));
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
    let (_app, backend) = with_log(log(fixture()));
    let p = CompareDevicesParams {
        client: Some(vec![A.into(), B.into()]),
        ..CompareDevicesParams::default()
    };
    let bounds = Bounds {
        rows_per_device: 10,
        read: Duration::ZERO,
    };
    let out = crate::queries_compare::run(backend, p, bounds)
        .await
        .unwrap();
    assert_eq!(out.stopped_early.as_deref(), Some("time"));
    assert_eq!(out.rows_read, 0);
    assert_eq!(out.names.len(), 0);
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
async fn obs_907_compare_needs_the_query_log_role_and_narrows_a_group_token() {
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
