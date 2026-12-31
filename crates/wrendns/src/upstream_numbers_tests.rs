// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-005, OBS-019, OBS-030, OBS-032, OBS-901 (ADR-1208) — what was counted for an upstream
//! stays that upstream's when a reload moves the upstreams. Real queries through the pipeline to
//! upstreams on loopback, read back as the API and the metrics page read them.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use wrendns_api::Backend as _;
use wrendns_api::model::{Hour, LatencyBy, Step};
use wrendns_config::Config;
use wrendns_net::{QueryHandler as _, RequestMeta, Response, Transport};
use wrendns_proto::{EdnsOut, ResponseBuilder, parse_query, rcode, rtype};

use crate::api_backend::ApiBackend;
use crate::pipeline::Handler;
use crate::pipeline::tests_support::pipeline_from;

const ONE: &str = "10.0.1.9";
const TWO: &str = "10.0.2.9";

/// An upstream that answers every question with an address and the EDE code 17, those for `slow.`
/// names only when `go` is told.
async fn upstream(go: Arc<tokio::sync::Notify>) -> SocketAddr {
    let s = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut b = [0u8; 1500];
        while let Ok((n, from)) = s.recv_from(&mut b).await {
            let (req, s, go) = (b[..n].to_vec(), Arc::clone(&s), Arc::clone(&go));
            tokio::spawn(async move {
                let q = parse_query(&req).unwrap();
                if q.qname.display().to_string().starts_with("slow") {
                    go.notified().await;
                }
                let mut out = [0u8; 512];
                let mut r = ResponseBuilder::new(&q, &mut out, rcode::NOERROR).unwrap();
                r.answer_a(60, std::net::Ipv4Addr::new(192, 0, 2, 7))
                    .unwrap();
                let edns = EdnsOut {
                    udp_payload: 1232,
                    dnssec_ok: false,
                    ede: Some((17, "filtered")),
                };
                let len = r.finish(Some(edns)).unwrap();
                let _ = s.send_to(&out[..len], from).await;
            });
        }
    });
    addr
}

/// Two upstreams, each with a device group of its own.
struct Net {
    one: String,
    two: String,
    go: Arc<tokio::sync::Notify>,
}

impl Net {
    async fn new() -> Self {
        let go = Arc::new(tokio::sync::Notify::new());
        let entry = |n: &str, a: SocketAddr| {
            format!("[[upstream]]\nname = \"{n}\"\nurl = \"udp://{a}\"\ntimeout_ms = 5000\n")
        };
        Self {
            one: entry("one", upstream(Arc::clone(&go)).await),
            two: entry("two", upstream(Arc::clone(&go)).await),
            go,
        }
    }

    /// The configuration with the upstreams `ups` in this order. `names` are those of the
    /// upstreams that the devices 10.0.1.x and 10.0.2.x use.
    fn cfg(ups: &[&str], names: [&str; 2]) -> Config {
        let toml = format!(
            "{}[[upstream_group]]\nname = \"default\"\nmembers = [\"{b}\"]\n\
             [[upstream_group]]\nname = \"a\"\nmembers = [\"{a}\"]\n\
             [[upstream_group]]\nname = \"b\"\nmembers = [\"{b}\"]\n\
             [[group]]\nname = \"kids\"\nnetworks = [\"10.0.1.0/24\"]\nupstreams = \"a\"\n\
             [[group]]\nname = \"lab\"\nnetworks = [\"10.0.2.0/24\"]\nupstreams = \"b\"\n",
            ups.concat(),
            a = names[0],
            b = names[1],
        );
        toml::from_str(&toml).unwrap()
    }
}

fn node(cfg: Config) -> ApiBackend {
    let mut src = crate::http::tests::sources();
    src.pipeline = pipeline_from(&cfg);
    let map = wrendns_telemetry::map::Settings::default();
    src.pipeline.telemetry.set_map(Some(map));
    src.config.store(Arc::new(cfg));
    ApiBackend { src: Arc::new(src) }
}

fn reload(b: &ApiBackend, cfg: Config) {
    let (router, policy) = crate::server::build_dynamic(&cfg, None).unwrap();
    b.src.pipeline.reload(router, policy);
    b.src.config.store(Arc::new(cfg));
}

/// Asks for `name` as the device `ip` and waits for the answer.
async fn ask(b: &ApiBackend, ip: &str, name: &str) {
    let n = wrendns_proto::NameBuf::from_presentation(name).unwrap();
    let mut q = [0u8; 512];
    let len = wrendns_proto::build_query(&mut q, 7, &n, rtype::A, 1, true, None).unwrap();
    let meta = RequestMeta {
        peer: format!("{ip}:1000").parse().unwrap(),
        local: None,
        transport: Transport::Udp,
        client_id: None,
        gated: false,
    };
    let mut out = [0u8; 4096];
    let handler = Handler(Arc::clone(&b.src.pipeline));
    let Response::Deferred(answer) = handler.handle(&q[..len], &meta, &mut out) else {
        panic!("a new name goes upstream");
    };
    assert!(answer.await.is_some_and(|a| a.len() > 12));
}

/// `n` queries of the device `ip`, each for a new name.
async fn asks(b: &ApiBackend, ip: &str, n: usize) {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    for _ in 0..n {
        let i = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        ask(b, ip, &format!("n{i}.example.net")).await;
    }
}

/// What each way to read the statistics says of the upstream `name`: the metrics (exchanges, then
/// EDE codes), the hour's latency, the flow, the minutes as they are stored (flow, then latency),
/// the answer quality, the live map.
fn told(b: &ApiBackend, name: &str) -> [u64; 8] {
    let now = crate::pipeline::unix_now();
    let metrics = crate::http::render(&b.src);
    let sample = |start: String| {
        let line = metrics.lines().find(|l| l.starts_with(&start));
        line.map_or(0, |l| l.rsplit(' ').next().unwrap().parse::<u64>().unwrap())
    };
    let hour = b.latency(LatencyBy::Upstream, Hour::Current);
    let series = b.timeseries(Step::Minute, now - 600, now + 60);
    let own = format!("su:forwarded/{name}");
    let hub = &b.src.pipeline.telemetry;
    let (mut flow, mut lat) = (0, 0);
    {
        let agg = hub.aggregates();
        let names = agg.upstreams().names();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let minutes = wrendns_telemetry::agg::Resolution::Minute;
        for (_, mut c) in agg.series(minutes, now - 600, now + 60) {
            c.name_upstreams(&names);
            c.name_flow(&[], &names);
            let of = |k: &str| k == name;
            flow += (c.flow.iter().flat_map(|f| &f.named))
                .filter(|(k, _)| **k == *own)
                .map(|(_, n)| u64::from(*n))
                .sum::<u64>();
            lat += (c.lat.iter().flat_map(|l| &l.named_upstream))
                .filter(|(k, _)| of(k))
                .flat_map(|(_, row)| row)
                .map(|n| u64::from(*n))
                .sum::<u64>();
        }
    }
    let quality = &b.upstream_checks()[0].upstreams;
    let quality = quality.iter().find(|u| u.upstream == name);
    let id = (b.src.pipeline.current().router.upstreams().iter())
        .find(|u| u.name == name)
        .map(|u| u.id);
    let map = hub.map_window(now).unwrap();
    [
        sample(format!(
            "wrendns_upstream_duration_seconds_count{{upstream=\"{name}\""
        )),
        sample(format!("wrendns_upstream_ede_total{{upstream=\"{name}\"")),
        hour.iter().find(|r| r.key == name).map_or(0, |r| r.count),
        (series.iter().flat_map(|t| &t.flow))
            .filter(|(k, _)| **k == own)
            .map(|(_, n)| u64::from(*n))
            .sum(),
        flow,
        lat,
        quality.map_or(0, |u| u.ede.iter().map(|e| e.count).sum()),
        (map.entries.iter())
            .filter(|e| Some(e.upstream) == id)
            .map(|e| u64::from(e.c.sampled))
            .sum(),
    ]
}

/// REQ: OBS-005, OBS-019, OBS-032, OBS-901 (ADR-1208) — a reload swaps two upstreams while one query
/// of each is still in the ring, in both orders: what was counted before, what is on its way and
/// what comes after are each upstream's own.
#[tokio::test]
async fn obs_005_upstreams_that_swap_places_keep_their_counts() {
    let net = Net::new().await;
    let orders = [[&*net.one, &*net.two], [&*net.two, &*net.one]];
    for (old, new) in [(orders[0], orders[1]), (orders[1], orders[0])] {
        let b = node(Net::cfg(&old, ["one", "two"]));
        let hub = Arc::clone(&b.src.pipeline.telemetry);
        let mut drainer = hub.drainer();
        asks(&b, ONE, 5).await;
        asks(&b, TWO, 2).await;
        hub.drain_once(&mut drainer);
        assert_eq!((told(&b, "one"), told(&b, "two")), ([5; 8], [2; 8]));
        asks(&b, ONE, 1).await;
        asks(&b, TWO, 1).await;
        reload(&b, Net::cfg(&new, ["one", "two"]));
        hub.drain_once(&mut drainer);
        assert_eq!((told(&b, "one"), told(&b, "two")), ([6; 8], [3; 8]));
        asks(&b, ONE, 10).await;
        hub.drain_once(&mut drainer);
        assert_eq!((told(&b, "one"), told(&b, "two")), ([16; 8], [3; 8]));
    }
}

/// REQ: OBS-005, OBS-019 (ADR-1208) — a renamed upstream is a new one and leaves nothing to the one in
/// its place; one that comes back goes on.
#[tokio::test]
async fn obs_005_a_renamed_upstream_starts_at_zero() {
    let net = Net::new().await;
    let b = node(Net::cfg(&[&net.one, &net.two], ["one", "two"]));
    let hub = Arc::clone(&b.src.pipeline.telemetry);
    let mut drainer = hub.drainer();
    asks(&b, ONE, 5).await;
    hub.drain_once(&mut drainer);
    let other = net.one.replace("\"one\"", "\"other\"");
    reload(&b, Net::cfg(&[&other, &net.two], ["other", "two"]));
    assert_eq!(told(&b, "other"), [0; 8]);
    asks(&b, ONE, 2).await;
    hub.drain_once(&mut drainer);
    assert_eq!(told(&b, "other"), [2; 8]);
    let one = told(&b, "one");
    assert_eq!((one[3], one[4], one[5]), (5, 5, 5), "the past stays");
    reload(&b, Net::cfg(&[&net.two], ["two", "two"]));
    assert_eq!(told(&b, "two"), [0; 8]);
    reload(&b, Net::cfg(&[&net.two, &net.one], ["one", "two"]));
    assert_eq!(told(&b, "one"), [5; 8]);
}

/// REQ: OBS-001, OBS-005 (ADR-1208) — a query that waits for its upstream over a reload, and one that
/// joins it from the new configuration: each names the upstream by its place in its own.
#[tokio::test]
async fn obs_005_an_answer_that_outlives_a_reload_is_its_upstreams() {
    let net = Net::new().await;
    let b = node(Net::cfg(&[&net.one, &net.two], ["one", "two"]));
    let hub = Arc::clone(&b.src.pipeline.telemetry);
    let mut drainer = hub.drainer();
    let first = ask(&b, ONE, "slow.example.net");
    let second = async {
        tokio::time::sleep(Duration::from_millis(100)).await; // the first one is asked
        reload(&b, Net::cfg(&[&net.two, &net.one], ["one", "two"]));
        let joins = ask(&b, ONE, "slow.example.net");
        let answers = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            net.go.notify_waiters();
        };
        tokio::join!(joins, answers);
    };
    tokio::join!(first, second);
    let mut seen = Vec::new();
    drainer.drain(|r| {
        if let wrendns_telemetry::event::Record::Query(e, ..) = r {
            seen.push((e.numbered, e.upstream));
        }
    });
    seen.sort_unstable();
    assert_eq!(seen, [(0, 1), (1, 2)]);
}

/// REQ: OBS-030, OBS-008 (ADR-1208) — the latency exemplars and an open live view that filters by an
/// upstream outlive a reload.
#[tokio::test]
async fn obs_030_exemplars_and_a_live_view_outlive_a_reload() {
    use wrendns_api::model::{TailItem, TailParams};
    let net = Net::new().await;
    let cfg = Net::cfg(&[&net.one, &net.two], ["one", "two"]);
    let mut src = crate::http::tests::sources();
    src.pipeline = pipeline_from(&cfg);
    let tail = crate::tail::Tail::new(0).unwrap();
    src.tail = Some(Arc::clone(&tail));
    let b = ApiBackend { src: Arc::new(src) };
    let hub = Arc::clone(&b.src.pipeline.telemetry);
    let mut of_one = b
        .tail(&TailParams {
            upstream: Some(1),
            ..TailParams::default()
        })
        .unwrap();
    asks(&b, ONE, 1).await;
    reload(&b, Net::cfg(&[&net.two, &net.one], ["one", "two"]));
    asks(&b, TWO, 1).await;
    asks(&b, ONE, 1).await;
    let sink = crate::traces::TraceSink::new(
        Arc::clone(&b.src.traces),
        Arc::clone(&hub),
        &Config::default(),
    );
    let sink = crate::tail::combine(None, Some((&tail, &hub)), Some(Box::new(sink)));
    drop(
        hub.spawn_aggregator(Duration::from_millis(1), sink)
            .unwrap(),
    );
    let mut got = Vec::new();
    while got.len() < 2 {
        let row = tokio::time::timeout(Duration::from_secs(5), of_one.recv());
        if let Some(TailItem::Query(q)) = row.await.expect("a query") {
            got.push(q.group.unwrap_or_default());
        }
    }
    assert_eq!(got, ["kids", "kids"]);
    let names = |b: &ApiBackend| -> Vec<_> {
        let all = b.exemplars(0, u64::MAX, None);
        all.into_iter().filter_map(|x| x.upstream).collect()
    };
    let before = names(&b);
    assert_eq!(before.last().map(String::as_str), Some("one"));
    reload(&b, Net::cfg(&[&net.one, &net.two], ["one", "two"]));
    assert_eq!(names(&b), before);
}

/// The counts that the last stored minutes have under an upstream, by its number.
fn under_upstreams(b: &ApiBackend) -> (Vec<u64>, Vec<String>) {
    let now = crate::pipeline::unix_now();
    let agg = b.src.pipeline.telemetry.aggregates();
    let minutes = wrendns_telemetry::agg::Resolution::Minute;
    let (mut counts, mut flows) = (vec![0u64; 64], Vec::new());
    for (_, mut c) in agg.series(minutes, now - 600, now + 60) {
        for (u, n) in c.upstreams.iter().enumerate() {
            counts[u] += u64::from(*n);
        }
        c.name_flow(&[], &[]);
        flows.extend(
            c.flow
                .iter()
                .flat_map(|f| &f.named)
                .map(|(k, _)| k.to_string()),
        );
    }
    (counts, flows)
}

/// REQ: OBS-005, OBS-004 (ADR-1208) — a query that can't be parsed carries the number of the
/// configuration that refused it: after more reloads than tables are kept, it still has no upstream
/// and counts for `default`.
#[tokio::test]
async fn obs_005_an_unparsable_query_after_reloads_has_no_upstream() {
    let net = Net::new().await;
    let cfg = || Net::cfg(&[&net.one, &net.two], ["one", "two"]);
    let b = node(cfg());
    for _ in 0..5 {
        reload(&b, cfg());
    }
    let hub = Arc::clone(&b.src.pipeline.telemetry);
    let mut drainer = hub.drainer();
    // Two questions announced and none there.
    let q = [0, 7, 1, 0, 0, 2, 0, 0, 0, 0, 0, 0];
    let meta = RequestMeta {
        peer: format!("{ONE}:1000").parse().unwrap(),
        local: None,
        transport: Transport::Udp,
        client_id: None,
        gated: false,
    };
    let mut out = [0u8; 512];
    let handler = Handler(Arc::clone(&b.src.pipeline));
    let refused = handler.handle(&q, &meta, &mut out);
    assert!(matches!(refused, Response::Ready(_)));
    let mut seen = Vec::new();
    drainer.drain(|r| {
        if let wrendns_telemetry::event::Record::Query(e, ..) = r {
            seen.push((e.numbered, e.group, e.upstream));
        }
    });
    let current = b.src.pipeline.current();
    let default = current.policy.clients.default_group_id();
    assert_eq!(seen, [(current.number, default, 0)]);
    let _ = handler.handle(&q, &meta, &mut out);
    hub.drain_once(&mut drainer);
    let (_, flows) = under_upstreams(&b);
    assert!(
        flows.iter().any(|k| k.starts_with("sr:malformed/")),
        "{flows:?}"
    );
    assert!(
        !flows
            .iter()
            .any(|k| k.starts_with("su:") || k.starts_with("ur:")),
        "{flows:?}"
    );
}

/// REQ: OBS-005, OBS-008, OBS-901 (ADR-1208) — an event whose configuration is gone and that has no
/// upstream stays without one, for the counts, the live map and a live view; a live view that filters
/// by an ID with no upstream shows nothing, not the rows of "other".
#[tokio::test]
async fn obs_008_no_upstream_stays_none_and_an_unknown_id_matches_no_row() {
    use wrendns_api::model::{TailItem, TailParams};
    let net = Net::new().await;
    let mut src = crate::http::tests::sources();
    let cfg = Net::cfg(&[&net.one, &net.two], ["one", "two"]);
    src.pipeline = pipeline_from(&cfg);
    let map = wrendns_telemetry::map::Settings::default();
    src.pipeline.telemetry.set_map(Some(map));
    let tail = crate::tail::Tail::new(0).unwrap();
    src.tail = Some(Arc::clone(&tail));
    src.config.store(Arc::new(cfg));
    let b = ApiBackend { src: Arc::new(src) };
    let hub = Arc::clone(&b.src.pipeline.telemetry);
    let view = |upstream| {
        b.tail(&TailParams {
            upstream,
            ..TailParams::default()
        })
        .unwrap()
    };
    let (mut all, mut none, mut unknown) = (view(None), view(Some(0)), view(Some(999)));
    let now = crate::pipeline::unix_now();
    // Of a configuration that no table is kept for: without an upstream, then with one.
    for upstream in [0, 1] {
        let e = wrendns_telemetry::QueryEvent {
            ts_us: now * 1_000_000,
            client_ip: [7; 16],
            client_ref: 0,
            numbered: 99,
            group: 0,
            qtype: 1,
            qclass: 1,
            rcode: Some(0),
            status: wrendns_telemetry::Status::Forwarded,
            proto: wrendns_telemetry::Proto::Udp,
            flags: 0,
            rule: None,
            upstream,
            attempts: 0,
            t_total_us: 5,
            t_upstream_us: 0,
            resp_size: 60,
            answers: 0,
        };
        hub.emit_query(&e, b"\x01a\x00");
    }
    hub.emit_upstream(&wrendns_telemetry::UpstreamEvent {
        ts_us: now * 1_000_000,
        numbered: 99,
        upstream: 0,
        latency_us: 9,
        ok: false,
        attempts: 1,
    });
    let sink = crate::tail::combine(None, Some((&tail, &hub)), None);
    drop(
        hub.spawn_aggregator(Duration::from_millis(1), sink)
            .unwrap(),
    );
    for _ in 0..2 {
        let row = tokio::time::timeout(Duration::from_secs(5), all.recv());
        assert!(matches!(row.await, Ok(Some(TailItem::Query(_)))));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(matches!(none.try_recv(), Ok(TailItem::Query(_))));
    assert!(none.try_recv().is_err(), "the other one has an upstream");
    assert!(
        unknown.try_recv().is_err(),
        "no row is of an ID that is not there"
    );
    let (counts, _) = under_upstreams(&b);
    // The failed exchange without an upstream is not one of "other".
    let other = usize::from(wrendns_telemetry::groups::OTHER);
    assert_eq!((counts[0], counts[other]), (1, 0));
    let mapped = hub.map_window(now).unwrap();
    let of_none = mapped.entries.iter().filter(|e| e.upstream == 0);
    assert_eq!(of_none.map(|e| e.c.sampled).sum::<u32>(), 1);
}
