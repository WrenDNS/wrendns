// REQ: moved out of `http.rs` so the test code is a file of its own (CodeQL ignores test paths).
use std::time::Duration;

use wrendns_cache::CachePolicy;
use wrendns_telemetry::{Proto, Status};

use super::*;

pub(crate) fn sources() -> Sources {
    let dir = std::env::temp_dir().join(format!(
        "wrendns-http-{}-{}",
        std::process::id(),
        crate::maintenance::now_ms()
    ));
    let mut s = sources_in(&dir);
    // Most tests don't care where state goes; keep the default configuration they expect.
    s.config = ArcSwap::from_pointee(wrendns_config::Config::default());
    s
}

/// REQ: CLU-014 — sources whose data directory (and configuration's) is `dir`: a second call
/// with the same directory is the node after a restart.
#[allow(clippy::too_many_lines)] // every field once
pub(crate) fn sources_in(dir: &std::path::Path) -> Sources {
    let metrics = Arc::new(Metrics::new(2));
    metrics.record(
        Proto::Udp,
        Status::Cached,
        Some(0),
        1,
        Duration::from_micros(80),
    );
    let cache = Arc::new(Cache::new(CachePolicy::default()));
    let readiness = Arc::new(crate::readiness::Readiness::ready_now());
    let _ = std::fs::create_dir_all(dir);
    let mut cfg = wrendns_config::Config::default();
    if let Some(d) = dir
        .to_str()
        .and_then(|d| wrendns_config::SafeString::new(d).ok())
    {
        cfg.node.data_dir = d;
    }
    Sources {
        identify: Arc::new(crate::identify::Identifier::open(dir)),
        rollout: Arc::default(),
        maintenance: Arc::new(crate::maintenance::Maintenance::open(
            dir,
            Arc::clone(&readiness),
            None,
            0,
        )),
        drills: Arc::default(),
        readiness,
        metrics,
        cache: Arc::clone(&cache),
        pipeline: crate::pipeline::Pipeline::new(
            crate::pipeline::Settings::default(),
            cache,
            Arc::new(Router::default()),
            crate::pipeline::Policy::default(),
        ),
        udp: ArcSwap::from_pointee(Vec::new()),
        tcp: ArcSwap::from_pointee(Vec::new()),
        doh: ArcSwap::from_pointee(Vec::new()),
        doq: ArcSwap::from_pointee(Vec::new()),
        started: Instant::now(),
        lists: ArcSwapOption::empty(),
        qlog: None,
        file_config: ArcSwap::from_pointee(wrendns_config::Config::default()),
        unheld: ArcSwapOption::empty(),
        config_files: Vec::new(),
        update: Arc::new(std::sync::Mutex::new(crate::updates::initial(false))),
        #[cfg(unix)]
        update_limits: crate::update_node::order::Limits::default(),
        rollups: None,
        tail: None,
        anomalies: None,
        host: Arc::default(),
        cache_history: Arc::default(),
        auth: std::sync::OnceLock::new(),
        identities_applied: std::sync::Mutex::default(),
        alerts: std::sync::Mutex::default(),
        companion_alerts: Arc::default(),
        masking: crate::masking::Detector::default(),
        cluster: None,
        ship: Arc::default(),
        git_poke: Arc::default(),
        routers: Arc::default(),
        routers_changed: Arc::default(),
        oidc_changed: Arc::default(),
        telemetry_changed: Arc::default(),
        otlp_changed: Arc::default(),
        sinks: crate::sinks::Manager::new().0,
        oidc_fetch: crate::auth_setup::FetchSlot::default(),
        reload: tokio::sync::mpsc::channel(1).0,
        listeners: crate::server::ListenerHandle::detached(),
        name_grants: crate::name_grants::desk::Desk::default(),
        name_door: crate::name_grants::cluster::Door::default(),
        discovery_askers: crate::name_grants::beacon::Askers::default(),
        config_writes: tokio::sync::Mutex::new(()),
        allowed: ArcSwap::from_pointee(Vec::new()),
        dnstap_started: ArcSwapOption::empty(),
        probes: Arc::default(),
        network_dns: Arc::default(),
        device_last_seen: Arc::default(),
        link_seen: Arc::default(),
        shadow: Arc::new(crate::shadow::Shadow::new(0, 0)),
        traces: Arc::default(),
        discovery: Arc::default(),
        cmdb: Arc::default(),
        guarded: crate::guarded::Slot::new(),
        geoip: Arc::default(),
        cloud: Arc::default(),
        platform: Arc::default(),
        companions: Arc::default(),
        assistant_books: std::sync::OnceLock::new(),
        assistant_engine: std::sync::OnceLock::new(),
        secrets: Arc::new(crate::secrets::SecretStore::with_env(
            &cfg,
            Arc::new(|_: &str| None),
            true,
            false,
        )),
        config: ArcSwap::from_pointee(cfg),
    }
}

/// REQ: OPS-006 — the health endpoints through the router: `/healthz` and `/livez` answer as
/// long as the process does; `/readyz` is 503 `starting` until every listener is bound and,
/// for a resolver pod, the cluster's configuration is applied, then 200.
#[tokio::test]
async fn ops_006_health_endpoints() {
    use tower::ServiceExt as _;
    let mut src = sources();
    src.readiness = Arc::new(crate::readiness::Readiness::new(true));
    // The listener answers only `allowed_networks`; the test asks from loopback.
    src.allowed =
        arc_swap::ArcSwap::from_pointee(vec![wrendns_config::Cidr::parse("127.0.0.0/8").unwrap()]);
    let src = Arc::new(src);
    let get = |path: &'static str| {
        let app = router(Arc::clone(&src));
        async move {
            let req = axum::http::Request::builder()
                .uri(path)
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    40000,
                ))))
                .body(axum::body::Body::empty())
                .unwrap();
            let r = app.oneshot(req).await.unwrap();
            let status = r.status().as_u16();
            let body = axum::body::to_bytes(r.into_body(), usize::MAX)
                .await
                .unwrap();
            (status, String::from_utf8(body.to_vec()).unwrap())
        }
    };
    assert_eq!(get("/healthz").await, (200, "ok\n".into()));
    assert_eq!(get("/livez").await, (200, "ok\n".into()));
    let (status, body) = get("/readyz").await;
    assert_eq!(status, 503, "nothing bound yet: {body}");
    assert!(body.contains("\"ready\":false"), "{body}");
    src.readiness.set_bound();
    assert_eq!(
        get("/readyz").await.0,
        503,
        "bound, still waiting for the configuration"
    );
    src.readiness.set_synced();
    assert_eq!(get("/readyz").await, (200, "{\"ready\":true}\n".into()));
    assert_eq!(get("/healthz").await.0, 200);
}

/// REQ: OPS-010, OPS-006 — `/readyz` is 503 with the reason during maintenance (and the
/// startup view isn't), 200 again after; the maintenance gauges follow.
#[tokio::test]
async fn ops_010_readyz_reasons_and_metrics() {
    let src = Arc::new(sources());
    let ask = |src: &Arc<Sources>, startup: Option<&str>| {
        let src = Arc::clone(src);
        let q = ReadyQuery {
            startup: startup.map(ToOwned::to_owned),
        };
        async move {
            let r = readyz(State(src), axum::extract::Query(q)).await;
            let status = r.status().as_u16();
            let body = axum::body::to_bytes(r.into_body(), usize::MAX)
                .await
                .unwrap();
            (status, String::from_utf8(body.to_vec()).unwrap())
        }
    };
    assert_eq!(ask(&src, None).await, (200, "{\"ready\":true}\n".into()));
    let now = crate::maintenance::now_ms();
    src.maintenance
        .start(crate::maintenance::Window {
            until_ms: now + 60_000,
            since_ms: now,
            reason: "SD card swap".into(),
            by: "alice".into(),
            handover: false,
            drill: None,
            update: None,
        })
        .unwrap();
    assert_eq!(
        ask(&src, None).await,
        (503, "{\"ready\":false,\"reason\":\"maintenance\"}\n".into())
    );
    assert_eq!(
        ask(&src, Some("1")).await.0,
        200,
        "the startup probe passes"
    );
    let text = render(&src);
    assert!(text.contains("wrendns_node_maintenance 1"), "{text}");
    assert!(text.contains("wrendns_node_maintenance_total 1"));
    src.maintenance.end().unwrap();
    assert_eq!(ask(&src, None).await.0, 200);
    assert!(render(&src).contains("wrendns_node_maintenance 0"));
    src.readiness.set_stopping();
    assert_eq!(
        ask(&src, Some("1")).await,
        (
            503,
            "{\"ready\":false,\"reason\":\"shutting_down\"}\n".into()
        )
    );
}

/// REQ: OBS-017 (T11.6) — `/metrics` answers OpenMetrics (ending in `# EOF`) to a scraper
/// that asks for it, the Prometheus text format otherwise or with `exemplars = false`.
#[tokio::test]
async fn obs_017_metrics_negotiates_openmetrics() {
    let src = Arc::new(sources());
    let ask = |src: &Arc<Sources>, accept: Option<&'static str>| {
        let src = Arc::clone(src);
        async move {
            let mut h = header::HeaderMap::new();
            if let Some(a) = accept {
                h.insert(header::ACCEPT, header::HeaderValue::from_static(a));
            }
            let r = metrics(State(src), h).await;
            let ct = r.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .to_owned();
            let body = axum::body::to_bytes(r.into_body(), usize::MAX)
                .await
                .unwrap();
            (ct, String::from_utf8(body.to_vec()).unwrap())
        }
    };
    let om = "application/openmetrics-text;version=1.0.0,text/plain;version=0.0.4;q=0.5";
    let (ct, body) = ask(&src, Some(om)).await;
    assert!(ct.starts_with("application/openmetrics-text"), "{ct}");
    assert!(body.ends_with("# EOF\n"));
    assert!(body.contains("# TYPE wrendns_queries counter\n"));
    let (ct, body) = ask(&src, None).await;
    assert_eq!(ct, CONTENT_TYPE);
    assert!(!body.contains("# EOF"));
    let mut cfg = wrendns_config::Config::default();
    cfg.telemetry.metrics.exemplars = false;
    src.config.store(Arc::new(cfg));
    assert_eq!(ask(&src, Some(om)).await.0, CONTENT_TYPE);
}

#[test]
fn obs_005_render_includes_core_families() {
    let src = sources();
    let text = render(&src);
    for family in [
        "wrendns_build_info",
        "wrendns_queries_total",
        "wrendns_query_duration_seconds",
        "wrendns_cache_hits_total",
        "wrendns_upstream_requests_total",
        "wrendns_upstream_failures_total",
        "wrendns_udp_received_total",
        "wrendns_tcp_connections_total",
        "wrendns_tcp_stalled_closed_total",
    ] {
        assert!(
            text.contains(&format!("# TYPE {family} ")),
            "missing {family}"
        );
    }
    assert!(text.contains("wrendns_queries_total{proto=\"udp\",status=\"cached\"} 1"));
    assert!(text.contains("wrendns_local_records 0"));
}

/// REQ: FLT-003, OBS-011 (review 02-09) — the active filter's lookup mode is a gauge: none
/// without a filter, `walk` for a matcher without the index (as before the index is built, or
/// when the snapshot has too many list combinations for it).
/// REQ: DNS-014 — the overflow counters are exported: zero without a limiter, and after a full
/// shard the draws and refusals of the limiter's own count.
#[test]
fn dns_014_overflow_counters_are_exported() {
    let mut w = PromWriter::new();
    rate_limit_overflow_metrics(&mut w, None);
    let text = w.finish();
    assert!(text.contains("# TYPE wrendns_ratelimit_overflow_total counter"));
    assert!(text.contains("wrendns_ratelimit_overflow_total 0\n"));
    assert!(text.contains("wrendns_ratelimit_overflow_refused_total 0\n"));

    let cfg = wrendns_config::RateLimitConfig {
        queries: 2,
        window_secs: 3600,
        ..wrendns_config::RateLimitConfig::default()
    };
    let rl = wrendns_policy::RateLimiter::new(&cfg).unwrap();
    let t = std::time::Instant::now();
    // Far past the cap of every shard, all in use: the rest go to the overflow buckets.
    for n in 0..40_000u32 {
        let ip = std::net::IpAddr::from((0x0A00_0000 + n).to_be_bytes());
        rl.check(ip, t);
    }
    let (draws, refused) = rl.overflow_counts();
    assert!(
        draws > 0 && refused > 0 && refused <= draws,
        "{draws} {refused}"
    );
    let mut w = PromWriter::new();
    rate_limit_overflow_metrics(&mut w, Some(&rl));
    let text = w.finish();
    assert!(text.contains(&format!("wrendns_ratelimit_overflow_total {draws}\n")));
    assert!(text.contains(&format!(
        "wrendns_ratelimit_overflow_refused_total {refused}\n"
    )));
}

#[test]
fn obs_011_lookup_mode_is_exported() {
    let src = sources();
    assert!(!render(&src).contains("wrendns_filter_lookup_mode"));
    let matcher = wrendns_filter::matcher::Matcher::new(None).unwrap();
    src.pipeline.set_filter(Some(Arc::new(matcher)));
    let text = render(&src);
    assert!(
        text.contains("wrendns_filter_lookup_mode{mode=\"walk\"} 1"),
        "{text}"
    );
    assert!(text.contains("wrendns_filter_lookup_mode{mode=\"indexed\"} 0"));
}

#[test]
fn ops_003_masked_client_ips_reach_metrics_and_api() {
    use wrendns_telemetry::event::{Name, Record};
    let src = sources();
    assert!(render(&src).contains("wrendns_client_ips_masked 0"));
    let now_us = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_micros())
        .try_into()
        .unwrap_or(0);
    let event = |last: u8| wrendns_telemetry::QueryEvent {
        ts_us: now_us,
        client_ip: std::net::Ipv4Addr::new(127, 0, 0, last)
            .to_ipv6_mapped()
            .octets(),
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
        t_total_us: 100,
        t_upstream_us: 90,
        resp_size: 60,
        answers: 1,
    };
    {
        let mut agg = src.pipeline.telemetry.aggregates();
        for _ in 0..140 {
            agg.record(&Record::Query(
                event(1),
                Name::default(),
                wrendns_telemetry::event::Answer::NONE,
            ));
        }
        agg.record(&Record::Query(
            event(2),
            Name::default(),
            wrendns_telemetry::event::Answer::NONE,
        ));
    }
    assert!(render(&src).contains("wrendns_client_ips_masked 1"));
    let m = src.masked_clients().unwrap();
    assert_eq!((m.share_percent, m.queries), (100, 141));
    assert_eq!(m.sources, ["127.0.0.1", "127.0.0.2"]);
}

/// REQ: OBS-002, OBS-005 — rings of threads that share a name (Tokio's workers) are one
/// series each, summed: a label set never repeats within a scrape (Prometheus would keep
/// only the first sample).
#[test]
fn obs_005_ring_series_are_unique_per_thread_name() {
    let hub = wrendns_telemetry::Hub::new(1 << 16);
    let ev = wrendns_telemetry::QueryEvent {
        ts_us: 1,
        client_ip: [0; 16],
        client_ref: 0,
        numbered: 0,
        group: 0,
        qtype: 1,
        qclass: 1,
        rcode: Some(0),
        status: Status::Cached,
        proto: Proto::Udp,
        flags: 0x8180,
        rule: None,
        upstream: 0,
        attempts: 0,
        t_total_us: 10,
        t_upstream_us: 0,
        resp_size: 60,
        answers: 1,
    };
    let workers: Vec<_> = (0..3)
        .map(|_| {
            let hub = Arc::clone(&hub);
            std::thread::Builder::new()
                .name("twin".into())
                .spawn(move || hub.emit_query(&ev, b"\x01a\x00"))
                .unwrap()
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
    let mut w = PromWriter::new();
    render_telemetry(&mut w, &hub);
    let text = w.finish();
    assert!(
        text.contains("wrendns_telemetry_events_total{ring=\"twin\"} 3"),
        "{text}"
    );
    assert!(
        text.contains("wrendns_telemetry_dropped_total{ring=\"twin\"} 0"),
        "{text}"
    );
    assert_eq!(text.matches("ring=\"twin\"").count(), 2, "{text}");
}

// REQ: DNS-904, OBS-005 — the recursor's metrics: queries by outcome, case mismatches, unwanted
// replies and cached cuts, with no label naming a server or an upstream (low cardinality).
#[test]
fn dns_904_recursor_metrics_are_low_cardinality() {
    let s = wrendns_upstream::RecursorStats {
        answer: 5,
        referral: 7,
        timeout: 2,
        case_mismatch: 1,
        unwanted: 3,
        zone_cuts: 9,
        ..Default::default()
    };
    let mut w = PromWriter::new();
    render_recursor_stats(&mut w, &s);
    let text = w.finish();
    for line in [
        "wrendns_recursor_queries_total{outcome=\"answer\"} 5",
        "wrendns_recursor_queries_total{outcome=\"referral\"} 7",
        "wrendns_recursor_queries_total{outcome=\"timeout\"} 2",
        "wrendns_recursor_case_mismatch_total 1",
        "wrendns_recursor_unwanted_replies_total 3",
        "wrendns_recursor_zone_cuts_cached 9",
    ] {
        assert!(text.contains(line), "{line}\n{text}");
    }
    let series = text
        .lines()
        .filter(|l| l.starts_with("wrendns_recursor_") && !l.starts_with('#'))
        .count();
    assert_eq!(
        series,
        7 + 3,
        "seven outcomes and three more, no per-server series"
    );
    for label in ["server=", "address=", "upstream=", "zone="] {
        assert!(!text.contains(label), "{label}: {text}");
    }
}

/// The node's `/metrics` text for a router built from `toml`'s upstreams.
fn recursor_metrics_for(toml: &str) -> String {
    let src = sources();
    let cfg = wrendns_config::Loader::new()
        .toml_str("t.toml", toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config;
    let (local, _) = wrendns_policy::LocalData::from_config(&cfg);
    let router = wrendns_upstream::Router::from_config(&cfg).unwrap();
    src.pipeline.reload(
        Arc::new(router),
        crate::pipeline::Policy::from_config(&cfg, local),
    );
    render(&src)
}

// REQ: DNS-904, OBS-005 — `/metrics` sums the recursor series over every `recursive://`
// upstream (each series once, not once per upstream), and the forwarder adds none.
#[test]
fn dns_904_metrics_sum_over_the_recursive_upstreams() {
    let text = recursor_metrics_for(
        r#"[[upstream]]
name = "fwd"
url = "udp://127.0.0.1:9"
[[upstream]]
name = "r1"
url = "recursive://"
[[upstream]]
name = "r2"
url = "recursive://"
[[upstream_group]]
name = "default"
members = ["fwd", "r1", "r2"]
"#,
    );
    let series = |name: &str| {
        text.lines()
            .filter(|l| l.starts_with(name) && !l.starts_with('#'))
            .count()
    };
    assert_eq!(series("wrendns_recursor_queries_total"), 7, "{text}");
    assert_eq!(series("wrendns_recursor_case_mismatch_total"), 1, "{text}");
    assert_eq!(
        series("wrendns_recursor_unwanted_replies_total"),
        1,
        "{text}"
    );
    assert_eq!(series("wrendns_recursor_zone_cuts_cached"), 1, "{text}");
}

// REQ: DNS-904 — a node with no `recursive://` upstream exports no recursor series.
#[test]
fn dns_904_no_recursive_upstream_no_recursor_metrics() {
    let text = recursor_metrics_for(
        r#"[[upstream]]
name = "fwd"
url = "udp://127.0.0.1:9"
[[upstream_group]]
name = "default"
members = ["fwd"]
"#,
    );
    assert!(!text.contains("wrendns_recursor_"), "{text}");
}

// REQ: FLT-004 — an inline list is never fetched, so it reports no last-success time (it would
// trip the "> 48 h" list alert two days after every config edit); its other gauges remain.
#[test]
fn flt_004_inline_lists_report_no_last_success() {
    let meta = |source: &str| ListMeta {
        source: source.into(),
        content_hash: Some("h".into()),
        bytes: 10,
        last_success: Some(1_000),
        last_changed: Some(900),
        ..ListMeta::default()
    };
    let status = vec![
        ("remote".to_owned(), meta("https://example.com/l.txt")),
        ("allowed".to_owned(), meta("inline:0123456789abcdef")),
    ];
    let mut w = PromWriter::new();
    render_list_status(&mut w, &status);
    let text = w.finish();
    assert!(
        text.contains("wrendns_list_last_success_timestamp_seconds{list=\"remote\"} 1000"),
        "{text}"
    );
    assert!(
        !text.contains("wrendns_list_last_success_timestamp_seconds{list=\"allowed\"}"),
        "{text}"
    );
    for family in [
        "wrendns_list_source_bytes",
        "wrendns_list_last_change_timestamp_seconds",
        "wrendns_list_fetch_consecutive_failures",
    ] {
        assert!(
            text.contains(&format!("{family}{{list=\"allowed\"}}")),
            "{text}"
        );
    }
}

// REQ: CLU-002 (ADR-125) — a node without the router (a resolver pod) names a device by
// what the other nodes' routers know; this node's own sources still come first.
#[test]
fn clu_002_device_names_fall_back_to_the_peers() {
    use crate::devices::{Lease, Names};
    let src = sources();
    let ip = std::net::Ipv4Addr::new(10, 50, 5, 2);
    let lease = |name: &str| Lease {
        mac: String::new(),
        ip,
        hostname: Some(name.into()),
        expires: 0,
        router: None,
        offline: false,
        ipv6: Vec::new(),
    };
    let name = || crate::api_backend::device_name(&src, ip.to_ipv6_mapped().octets());
    assert_eq!(name(), None);
    src.pipeline.peer_names.store(Arc::new(Names {
        routers: [(ip, lease("k8s"))].into(),
        dhcp: std::collections::HashMap::new(),
        mdns: std::collections::HashMap::new(),
    }));
    assert_eq!(name().as_deref(), Some("k8s"));
    src.pipeline
        .mdns_names
        .store(Arc::new([(ip, lease("k8s-local"))].into()));
    assert_eq!(name().as_deref(), Some("k8s-local"), "own sources first");
}

/// REQ: OPS-901 (T24.35, ADR-1014) — `/readyz` answers 200 only while the node's own UDP
/// listener answers a query; when it doesn't, 503 `dns_unanswered`, and the body says nothing
/// about the configuration. The check names the probe, which the query log never keeps (OBS-020).
#[tokio::test]
async fn ops_901_readyz_asks_the_listener() {
    let fake = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = fake.local_addr().unwrap();
    let asked = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let seen = Arc::clone(&asked);
    let t = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        // One question, answered as a resolver would (QR set, NXDOMAIN).
        if let Ok((n, from)) = fake.recv_from(&mut buf) {
            *seen.lock().unwrap() = buf[..n].to_vec();
            let mut reply = buf[..n].to_vec();
            reply[2] |= 0x80;
            reply[3] = (reply[3] & 0xf0) | 3;
            let _ = fake.send_to(&reply, from);
        }
    });
    let mut src = sources();
    let listener: wrendns_config::Listener =
        serde_json::from_value(serde_json::json!({"proto": "udp", "addr": addr.to_string()}))
            .unwrap();
    let cfg = wrendns_config::Config {
        listen: vec![listener],
        ..wrendns_config::Config::default()
    };
    src.config = ArcSwap::from_pointee(cfg);
    let src = Arc::new(src);
    let ask = |src: &Arc<Sources>| {
        let src = Arc::clone(src);
        async move {
            let r = readyz(
                State(src),
                axum::extract::Query(ReadyQuery { startup: None }),
            )
            .await;
            let status = r.status().as_u16();
            let body = axum::body::to_bytes(r.into_body(), usize::MAX)
                .await
                .unwrap();
            (status, String::from_utf8(body.to_vec()).unwrap())
        }
    };
    // Off until the real listeners are up: no question is asked.
    assert_eq!(ask(&src).await, (200, "{\"ready\":true}\n".into()));
    assert!(asked.lock().unwrap().is_empty(), "nothing was asked yet");
    src.readiness.enable_dns_check();
    assert_eq!(ask(&src).await, (200, "{\"ready\":true}\n".into()));
    t.join().unwrap();
    let q = asked.lock().unwrap().clone();
    assert!(
        q.windows(wrendns_telemetry::event::PROBE_NAME.len())
            .any(|w| w == wrendns_telemetry::event::PROBE_NAME),
        "the question names the probe, which the log never keeps"
    );
    // The answer is reused for a second: no second question, still 200.
    assert_eq!(ask(&src).await.0, 200);
    // Then the listener is gone: nothing answers, so not ready, and the body says only why.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (status, body) = ask(&src).await;
    assert_eq!(status, 503);
    assert_eq!(body, "{\"ready\":false,\"reason\":\"dns_unanswered\"}\n");
}

// rebrand:keep-start
/// REQ: OBS-005 (ADR-1028) — `/metrics` answers each family under both the new `wrendns_*` and
/// the pre-rename `telltale_*` name for one release.
#[tokio::test]
async fn obs_005_metrics_endpoint_exports_both_names() {
    use tower::ServiceExt as _;
    let mut src = sources();
    src.allowed =
        arc_swap::ArcSwap::from_pointee(vec![wrendns_config::Cidr::parse("127.0.0.0/8").unwrap()]);
    let app = router(Arc::new(src));
    let req = axum::http::Request::builder()
        .uri("/metrics")
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            40000,
        ))))
        .body(axum::body::Body::empty())
        .unwrap();
    let r = app.oneshot(req).await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let body = axum::body::to_bytes(r.into_body(), usize::MAX)
        .await
        .unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(
        text.contains("\n# TYPE wrendns_queries_total counter\n"),
        "{text}"
    );
    assert!(text.contains("\n# TYPE telltale_queries_total counter\n"));
    assert!(text.contains("\nwrendns_node_maintenance 0\n"));
    assert!(text.contains("\ntelltale_node_maintenance 0\n"));
}
// rebrand:keep-end

/// REQ: DNS-909, OBS-005 — the root zone copy's two series, without labels.
#[test]
fn dns_909_root_copy_metrics() {
    let mut w = PromWriter::new();
    super::render_root_copy(
        &mut w,
        &wrendns_upstream::rootzone::Status {
            state: "active",
            serial: Some(1),
            confirmed: None,
            expires: None,
            error: None,
            bytes: 0,
            answers: 12,
        },
    );
    let text = w.finish();
    for line in [
        "wrendns_root_copy_usable 1\n",
        "wrendns_root_copy_answers_total 12\n",
    ] {
        assert!(text.contains(line), "{line}{text}");
    }
}
