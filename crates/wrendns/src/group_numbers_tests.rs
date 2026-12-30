// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-004, OBS-005, OBS-008 (ADR-1206) — what was counted for a group stays that group's when a
//! reload moves the groups. Real queries through the pipeline, read back as the API and the metrics
//! page read them.

use std::sync::Arc;
use std::time::Instant;

use wrendns_api::Backend as _;
use wrendns_api::model::{Hour, Step, TopKind};
use wrendns_config::Config;

use crate::api_backend::ApiBackend;
use crate::pipeline::tests_support::{answer, pipeline_from};

const KIDS: &str = "[[group]]\nname = \"kids\"\nnetworks = [\"10.0.1.0/24\"]\n";
const LAB: &str = "[[group]]\nname = \"lab\"\nnetworks = [\"10.0.2.0/24\"]\n";
const TEENS: &str = "[[group]]\nname = \"teens\"\nnetworks = [\"10.0.1.0/24\"]\n";

fn parse(toml: &str) -> Config {
    toml::from_str(toml).unwrap()
}

/// The time of the nodes here, in seconds: the middle of the last full hour. The hour of the
/// statistics is the one of the latest query, so none can end while a test runs (#544).
fn half_past() -> u64 {
    let now = crate::pipeline::unix_now();
    now - now % 3_600 - 1_800
}

/// A node that runs `toml` and whose queries are stamped from [`half_past`] on.
fn node(toml: &str) -> ApiBackend {
    node_at(toml, half_past())
}

fn node_at(toml: &str, now_s: u64) -> ApiBackend {
    let cfg = parse(toml);
    let mut src = crate::http::tests::sources();
    src.pipeline = pipeline_from(&cfg);
    src.pipeline
        .telemetry
        .resync_to(now_s * 1_000_000, Instant::now());
    src.config.store(Arc::new(cfg));
    ApiBackend { src: Arc::new(src) }
}

fn reload(b: &ApiBackend, toml: &str) {
    let cfg = parse(toml);
    let (router, policy) = crate::server::build_dynamic(&cfg, None).unwrap();
    b.src.pipeline.reload(router, policy);
    b.src.config.store(Arc::new(cfg));
}

/// `n` queries of the device `ip`.
fn ask(b: &ApiBackend, ip: &str, n: usize) {
    for _ in 0..n {
        assert!(answer(&b.src.pipeline, "localhost", ip), "answered here");
    }
}

/// What each way to read the statistics says of `group`: the group list, the time series, the flow,
/// the devices of the hour, the top clients, the metrics.
fn told(b: &ApiBackend, group: &str) -> [u64; 6] {
    let now = b.src.pipeline.telemetry.ts_us(Instant::now()) / 1_000_000;
    let info = b.groups().into_iter().find(|g| g.name == group);
    let series = b.timeseries(Step::Minute, now - 600, now + 60);
    let by_group = series.iter().filter_map(|t| t.by_group.get(group));
    let flow = series.iter().flat_map(|t| &t.flow);
    let own = format!("gs:{group}/");
    let top = b.top_in_group(TopKind::Clients, Hour::Current, 10, group);
    let sample = format!("wrendns_group_queries_total{{group=\"{group}\"");
    let metrics = crate::http::render(&b.src);
    let total = |l: &str| l.rsplit(' ').next().unwrap().parse::<u64>().unwrap();
    [
        info.as_ref().map_or(0, |g| g.queries_24h),
        by_group.map(|n| u64::from(*n)).sum(),
        flow.filter(|(k, _)| k.starts_with(&own))
            .map(|(_, n)| u64::from(*n))
            .sum(),
        info.map_or(0, |g| g.devices_this_hour),
        top.map_or(0, |t| t.iter().map(|i| i.count).sum()),
        metrics
            .lines()
            .filter(|l| l.starts_with(&sample))
            .map(total)
            .sum(),
    ]
}

/// `n` queries of one device, everywhere.
const fn all(n: u64) -> [u64; 6] {
    [n, n, n, if n > 0 { 1 } else { 0 }, n, n]
}

/// REQ: OBS-004, OBS-005 (ADR-1206) — a reload swaps two groups while one query of each is still in
/// the ring, in both orders: what was counted before, what is on its way and what comes after are
/// each group's own.
#[test]
fn obs_004_groups_that_swap_places_keep_their_counts() {
    let orders = [
        (format!("{KIDS}{LAB}"), format!("{LAB}{KIDS}")),
        (format!("{LAB}{KIDS}"), format!("{KIDS}{LAB}")),
    ];
    for (old, new) in &orders {
        let b = node(old);
        let hub = Arc::clone(&b.src.pipeline.telemetry);
        let mut drainer = hub.drainer();
        ask(&b, "10.0.1.9", 5);
        ask(&b, "10.0.2.9", 2);
        hub.drain_once(&mut drainer);
        assert_eq!((told(&b, "kids"), told(&b, "lab")), (all(5), all(2)));
        ask(&b, "10.0.1.9", 1);
        ask(&b, "10.0.2.9", 1);
        reload(&b, new);
        assert_eq!((told(&b, "kids"), told(&b, "lab")), (all(5), all(2)));
        hub.drain_once(&mut drainer);
        assert_eq!((told(&b, "kids"), told(&b, "lab")), (all(6), all(3)));
        ask(&b, "10.0.1.9", 10);
        hub.drain_once(&mut drainer);
        assert_eq!((told(&b, "kids"), told(&b, "lab")), (all(16), all(3)));
    }
}

/// REQ: OBS-004 (ADR-1206) — a group that is gone keeps its past in the time series and leaves
/// nothing to the one in its place; a renamed group is a new one; one that comes back goes on.
#[test]
fn obs_004_a_renamed_group_starts_at_zero() {
    let b = node(&format!("{KIDS}{LAB}"));
    let hub = Arc::clone(&b.src.pipeline.telemetry);
    let mut drainer = hub.drainer();
    ask(&b, "10.0.1.9", 5);
    hub.drain_once(&mut drainer);
    reload(&b, &format!("{TEENS}{LAB}"));
    assert_eq!(told(&b, "teens"), all(0));
    ask(&b, "10.0.1.9", 2);
    hub.drain_once(&mut drainer);
    assert_eq!(told(&b, "teens"), all(2));
    let kids = told(&b, "kids");
    assert_eq!((kids[1], kids[2], kids[5]), (5, 5, 5), "the past stays");
    reload(&b, LAB);
    assert_eq!(told(&b, "lab"), all(0));
    reload(&b, &format!("{LAB}{KIDS}"));
    assert_eq!(told(&b, "kids"), all(5));
}

/// REQ: OBS-008 (ADR-1206) — a live view that stays open over a reload names and filters each query by
/// the groups of the configuration that answered it.
#[tokio::test]
async fn obs_008_an_open_live_view_outlives_a_reload() {
    use wrendns_api::model::{TailItem, TailParams};
    let cfg = parse(&format!("{KIDS}{LAB}"));
    let mut src = crate::http::tests::sources();
    src.pipeline = pipeline_from(&cfg);
    let tail = crate::tail::Tail::new(0).unwrap();
    src.tail = Some(Arc::clone(&tail));
    let b = ApiBackend { src: Arc::new(src) };
    let hub = Arc::clone(&b.src.pipeline.telemetry);
    let of = |group: Option<&str>| TailParams {
        group: group.map(str::to_owned),
        ..TailParams::default()
    };
    let mut every = b.tail(&of(None)).unwrap();
    let mut kids = b.tail(&of(Some("kids"))).unwrap();
    ask(&b, "10.0.1.9", 1);
    reload(&b, &format!("{LAB}{KIDS}"));
    ask(&b, "10.0.1.9", 1);
    ask(&b, "10.0.2.9", 1);
    let sink = crate::tail::combine(None, Some((&tail, &hub)), None);
    let period = std::time::Duration::from_millis(1);
    drop(hub.spawn_aggregator(period, sink).unwrap()); // drains what is there
    let groups = async |rx: &mut tokio::sync::mpsc::Receiver<TailItem>, n: usize| {
        let mut got = Vec::new();
        while got.len() < n {
            let next = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv());
            if let Some(TailItem::Query(q)) = next.await.expect("a query") {
                got.push(q.group.unwrap_or_default());
            }
        }
        got
    };
    assert_eq!(groups(&mut every, 3).await, ["kids", "kids", "lab"]);
    assert_eq!(groups(&mut kids, 2).await, ["kids", "kids"]);
}
