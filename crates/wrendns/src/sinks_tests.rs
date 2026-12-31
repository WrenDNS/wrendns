//! REQ: API-016, OBS-010, OBS-006, NFR-007 (T23.11, ADR-984) - event sinks changed without a
//! restart: a sink added, changed or removed while the node runs, one that fails to build left
//! out alone, a name re-used for another collector never replaying the old one's kept events, a
//! drop counter that only grows, and the stored token or OTLP header read for every batch. The
//! collectors are local fakes on loopback; nothing reaches the network.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::*;

/// One request a fake collector took.
#[derive(Debug, Clone)]
struct Got {
    /// The request head, lower-cased.
    head: String,
    body: String,
}

/// A fake HTTP collector: answers 200 to everything and keeps what it was sent.
pub(crate) struct Collector {
    addr: SocketAddr,
    got: Arc<Mutex<Vec<Got>>>,
    stop: Arc<AtomicBool>,
}

impl Collector {
    pub(crate) fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let got = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (g, s) = (Arc::clone(&got), Arc::clone(&stop));
        std::thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((conn, _)) => {
                        let g = Arc::clone(&g);
                        std::thread::spawn(move || serve(conn, &g));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        });
        Self { addr, got, stop }
    }

    fn url(&self) -> String {
        format!("http://{}/in", self.addr)
    }

    /// The collector's base URL (an OTLP endpoint).
    pub(crate) fn url_base(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The head of each request received, lower-cased, in order.
    pub(crate) fn heads(&self) -> Vec<String> {
        self.requests().into_iter().map(|g| g.head).collect()
    }

    /// Every event line received so far (JSON lines bodies).
    fn lines(&self) -> Vec<String> {
        self.got
            .lock()
            .unwrap()
            .iter()
            .flat_map(|g| g.body.lines().map(str::to_owned).collect::<Vec<_>>())
            .collect()
    }

    fn requests(&self) -> Vec<Got> {
        self.got.lock().unwrap().clone()
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Reads requests off one connection until it closes.
fn serve(mut conn: std::net::TcpStream, got: &Mutex<Vec<Got>>) {
    let _ = conn.set_nonblocking(false);
    let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let head_end = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i;
            }
            match conn.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
        let len: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        while buf.len() < head_end + 4 + len {
            match conn.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        let body = String::from_utf8_lossy(&buf[head_end + 4..head_end + 4 + len]).into_owned();
        buf.drain(..head_end + 4 + len);
        got.lock().unwrap().push(Got { head, body });
        if conn
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
            .is_err()
        {
            return;
        }
    }
}

fn wait_for(mut f: impl FnMut() -> bool, secs: u64) -> bool {
    let until = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < until {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    f()
}

fn sink(toml: &str) -> SinkConfig {
    toml::from_str(toml).unwrap()
}

fn webhook(name: &str, url: &str, extra: &str) -> SinkConfig {
    sink(&format!(
        "name = \"{name}\"\ntype = \"webhook\"\nurl = \"{url}\"\nbatch = 1\nflush_secs = 1\nmax_buffer = 100\n{extra}"
    ))
}

/// A configuration holding exactly these sinks (as the node-managed ones) in `dir`.
fn config_with(dir: &std::path::Path, sinks: &[SinkConfig]) -> Config {
    let mut cfg = Config::default();
    cfg.node.data_dir = wrendns_config::SafeString::new(dir.to_str().unwrap()).unwrap();
    cfg.telemetry.managed_sink = sinks.to_vec();
    cfg
}

/// The newest list of sinks the manager sent the aggregator.
fn latest(rx: &Receiver<Vec<Out>>) -> Vec<Out> {
    let mut last = Vec::new();
    while let Ok(v) = rx.try_recv() {
        last = v;
    }
    last
}

fn out<'a>(outs: &'a [Out], name: &str) -> &'a Out {
    outs.iter().find(|o| o.name == name).unwrap()
}

/// REQ: API-016, OBS-010 (T23.11, AC1) - a sink added while the node runs gets events from the
/// next batch on, with no restart; a sink the node already runs is left alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_016_sink_added_without_restart() {
    let (hook, dir) = (Collector::new(), tempfile::tempdir().unwrap());
    let (m, rx) = Manager::new();
    let rt = tokio::runtime::Handle::current();
    m.apply(&config_with(dir.path(), &[]), None, &rt, None);
    assert!(latest(&rx).is_empty(), "no sink yet");
    let a = webhook("hook", &hook.url(), "");
    m.apply(
        &config_with(dir.path(), std::slice::from_ref(&a)),
        None,
        &rt,
        None,
    );
    let outs = latest(&rx);
    assert_eq!(outs.len(), 1);
    let first_thread = Arc::clone(&m.inner.lock().unwrap().running[0].ctl);
    outs[0].tx.try_send(r#"{"n":1}"#.to_owned()).unwrap();
    assert!(
        wait_for(|| hook.lines().iter().any(|l| l.contains("\"n\":1")), 5),
        "the new sink delivered: {:?}",
        hook.lines()
    );
    assert_eq!(
        m.states(),
        vec![SinkState {
            name: "hook".into(),
            running: true,
            reason: None
        }]
    );
    // A second sink is added; the first keeps running (the same channel, the same thread).
    let file = dir.path().join("second.jsonl");
    let b = sink(&format!(
        "name = \"second\"\ntype = \"file\"\npath = \"{}\"\n",
        file.display()
    ));
    m.apply(&config_with(dir.path(), &[a, b]), None, &rt, None);
    let outs2 = latest(&rx);
    assert_eq!(outs2.len(), 2);
    assert!(
        Arc::ptr_eq(&first_thread, &m.inner.lock().unwrap().running[0].ctl),
        "the first sink was not restarted"
    );
    out(&outs2, "second")
        .tx
        .try_send(r#"{"n":2}"#.to_owned())
        .unwrap();
    assert!(
        wait_for(
            || std::fs::read_to_string(&file).is_ok_and(|t| t.contains("\"n\":2")),
            5
        ),
        "the file sink wrote"
    );
}

/// REQ: API-016, OBS-010 (T23.11, AC2) - a removed sink sends what it holds and stops within two
/// seconds, and the batches it kept on disk go with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_016_removed_sink_flushes_then_stops() {
    let (hook, dir) = (Collector::new(), tempfile::tempdir().unwrap());
    let (m, rx) = Manager::new();
    let rt = tokio::runtime::Handle::current();
    // A big batch and a long wait: the events are held, not yet sent.
    let a = sink(&format!(
        "name = \"hold\"\ntype = \"webhook\"\nurl = \"{}\"\nbatch = 500\nflush_secs = 60\nmax_buffer = 100\nspill_max_bytes = \"1MiB\"\n",
        hook.url()
    ));
    m.apply(
        &config_with(dir.path(), std::slice::from_ref(&a)),
        None,
        &rt,
        None,
    );
    let outs = latest(&rx);
    for i in 0..3 {
        outs[0].tx.try_send(format!("{{\"held\":{i}}}")).unwrap();
    }
    let spill = Spill::new(&a, dir.path().to_str().unwrap()).unwrap();
    assert!(spill.push(&["{\"kept\":1}".to_owned()]));
    assert!(spill.path.exists());
    std::thread::sleep(Duration::from_millis(1200));
    assert!(
        hook.lines().is_empty(),
        "nothing sent yet: {:?}",
        hook.lines()
    );

    let started = Instant::now();
    let rt2 = rt.clone();
    let dir_path = dir.path().to_owned();
    let m2 = Arc::clone(&m);
    tokio::task::spawn_blocking(move || m2.apply(&config_with(&dir_path, &[]), None, &rt2, None))
        .await
        .unwrap();
    assert!(
        started.elapsed() <= Duration::from_millis(2500),
        "stopped in {:?}",
        started.elapsed()
    );
    let lines = hook.lines();
    for i in 0..3 {
        assert!(
            lines.iter().any(|l| l.contains(&format!("\"held\":{i}"))),
            "held event {i} was flushed: {lines:?}"
        );
    }
    assert!(
        !lines.iter().any(|l| l.contains("kept")),
        "the kept batches were not sent on the way out: {lines:?}"
    );
    assert!(
        wait_for(|| !spill.path.exists() && !spill.pos.exists(), 2),
        "its kept batches were deleted"
    );
    assert_eq!(m.states().len(), 0);
}

/// REQ: API-016, OBS-010 (T23.11, AC3) - a sink that can't be built is reported and left out; the
/// others carry on, and so does the manager.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_016_failing_sink_build_isolated() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("good.jsonl");
    let bad = sink(
        "name = \"bad\"\ntype = \"syslog\"\naddress = \"tls://127.0.0.1:6514\"\ntls_ca = \"/nonexistent/ca.pem\"\n",
    );
    let good = sink(&format!(
        "name = \"good\"\ntype = \"file\"\npath = \"{}\"\n",
        file.display()
    ));
    let (m, rx) = Manager::new();
    let rt = tokio::runtime::Handle::current();
    m.apply(&config_with(dir.path(), &[bad, good]), None, &rt, None);
    let states = m.states();
    assert_eq!(states.len(), 2);
    let bad_state = states.iter().find(|s| s.name == "bad").unwrap();
    assert!(!bad_state.running);
    assert!(
        bad_state
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("TLS")),
        "{bad_state:?}"
    );
    assert!(states.iter().any(|s| s.name == "good" && s.running));
    let outs = latest(&rx);
    assert_eq!(outs.len(), 1, "only the sink that built is handed on");
    outs[0].tx.try_send("{\"ok\":true}".to_owned()).unwrap();
    assert!(wait_for(
        || std::fs::read_to_string(&file).is_ok_and(|t| t.contains("ok")),
        5
    ));
}

/// REQ: API-016, OBS-010 (T23.11, AC4) - a name re-used for another URL never replays the old
/// destination's kept events to the new one; a change that keeps the URL keeps them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_016_readded_sink_name_new_url_no_replay() {
    let (live, dir) = (Collector::new(), tempfile::tempdir().unwrap());
    let dead = "http://127.0.0.1:1/in";
    let data = dir.path().to_str().unwrap().to_owned();
    let (m, _rx) = Manager::new();
    let rt = tokio::runtime::Handle::current();
    let spill_of = |c: &SinkConfig| Spill::new(c, &data).unwrap();
    let a = webhook("hook", dead, "spill_max_bytes = \"1MiB\"\n");
    m.apply(
        &config_with(dir.path(), std::slice::from_ref(&a)),
        None,
        &rt,
        None,
    );
    let old = spill_of(&a);
    assert!(old.push(&["{\"old\":1}".to_owned()]));

    // The same URL with another batch size: a new thread, and the kept events stay.
    let a2 = webhook("hook", dead, "spill_max_bytes = \"1MiB\"\n").tap_batch(2);
    m.apply(
        &config_with(dir.path(), std::slice::from_ref(&a2)),
        None,
        &rt,
        None,
    );
    assert!(old.path.exists(), "same URL: the kept events stay");

    // The name now sends to another collector: the old events must not follow.
    let b = webhook("hook", &live.url(), "spill_max_bytes = \"1MiB\"\n");
    let m2 = Arc::clone(&m);
    let (rt2, dir_path) = (rt.clone(), dir.path().to_owned());
    tokio::task::spawn_blocking(move || {
        m2.apply(
            &config_with(&dir_path, std::slice::from_ref(&b)),
            None,
            &rt2,
            None,
        );
    })
    .await
    .unwrap();
    assert!(
        wait_for(|| !old.path.exists(), 3),
        "the old destination's kept events are gone"
    );
    std::thread::sleep(Duration::from_millis(2500));
    assert!(
        live.lines().is_empty(),
        "nothing was replayed to the new URL: {:?}",
        live.lines()
    );

    // Removed and added again with the first URL: it starts empty.
    let m3 = Arc::clone(&m);
    let (rt3, dir_path) = (rt.clone(), dir.path().to_owned());
    tokio::task::spawn_blocking(move || {
        m3.apply(&config_with(&dir_path, &[]), None, &rt3, None);
    })
    .await
    .unwrap();
    assert!(!spill_of(&a).path.exists());
}

trait TapBatch {
    fn tap_batch(self, n: u32) -> Self;
}
impl TapBatch for SinkConfig {
    fn tap_batch(mut self, n: u32) -> Self {
        self.batch = n;
        self
    }
}

/// REQ: NFR-007, OBS-010 (T23.11, AC6) - a sink's dropped-event count survives a reload, a
/// change of its settings, and its removal and return: the metric only ever grows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nfr_007_sink_drops_counted_across_reload() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("d.jsonl");
    let a = sink(&format!(
        "name = \"d\"\ntype = \"file\"\npath = \"{}\"\n",
        file.display()
    ));
    let (m, rx) = Manager::new();
    let rt = tokio::runtime::Handle::current();
    m.apply(
        &config_with(dir.path(), std::slice::from_ref(&a)),
        None,
        &rt,
        None,
    );
    let outs = latest(&rx);
    // What the aggregator does when a sink's buffer is full.
    outs[0].dropped.fetch_add(7, Ordering::Relaxed);
    assert_eq!(m.drops(), vec![("d".to_owned(), 7)]);
    // A reload that adds another sink: the count carries on.
    let other = sink(&format!(
        "name = \"e\"\ntype = \"file\"\npath = \"{}\"\n",
        dir.path().join("e.jsonl").display()
    ));
    m.apply(
        &config_with(dir.path(), &[a.clone(), other.clone()]),
        None,
        &rt,
        None,
    );
    assert_eq!(m.drops()[0], ("d".to_owned(), 7));
    // A change to its settings restarts it; the counter is the same one.
    let mut changed = a.clone();
    changed.keep = 9;
    m.apply(&config_with(dir.path(), &[changed, other]), None, &rt, None);
    let outs = latest(&rx);
    out(&outs, "d").dropped.fetch_add(3, Ordering::Relaxed);
    assert_eq!(m.drops()[0], ("d".to_owned(), 10));
    // Removed, then back: not reset.
    m.apply(&config_with(dir.path(), &[]), None, &rt, None);
    assert!(m.drops().is_empty(), "no sink, nothing to report");
    m.apply(&config_with(dir.path(), &[a]), None, &rt, None);
    assert_eq!(m.drops(), vec![("d".to_owned(), 10)]);
}

/// REQ: API-016, OBS-010 (ADR-903 section 7) - a resolver pod holds no stored secrets: a sink
/// that names one isn't started there (with its reason), and the others are.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_016_ephemeral_member_skips_sinks_that_need_stored_secrets() {
    let (hook, dir) = (Collector::new(), tempfile::tempdir().unwrap());
    let needs = webhook("needs", &hook.url(), "token_ref = \"hook-token\"\n");
    let plain = webhook("plain", &hook.url(), "");
    let mut cfg = config_with(dir.path(), &[needs, plain]);
    cfg.cluster.ephemeral = true;
    let (m, rx) = Manager::new();
    m.apply(&cfg, None, &tokio::runtime::Handle::current(), None);
    let states = m.states();
    let needs = states.iter().find(|s| s.name == "needs").unwrap();
    assert!(!needs.running);
    assert!(
        needs
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("stored secrets"))
    );
    assert!(states.iter().any(|s| s.name == "plain" && s.running));
    assert_eq!(latest(&rx).len(), 1);
}

/// REQ: OPS-014, API-016 (T23.11) - a webhook's stored token is read for every batch: a rotated
/// secret is sent from the next batch on, and the value is never in the sink's settings.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_016_sink_token_ref_read_per_batch() {
    use crate::credential_tests::harness_toml;
    let hook = Collector::new();
    let h = harness_toml(
        "",
        None,
        vec![wrendns_config::Cidr::parse("127.0.0.0/8").unwrap()],
        wrendns_api::auth::Settings::default(),
    );
    let put = |v: &str| serde_json::json!({"value": v, "kind": "text"});
    let (s, _, out) = h
        .call(
            "PUT",
            "/api/v1/secrets/hook-token",
            Some(&put("first-token-3141")),
        )
        .await;
    assert_eq!(s, axum::http::StatusCode::OK, "{out}");
    let (s, _, out) = h
        .call(
            "PUT",
            "/api/v1/sinks/hook",
            Some(&serde_json::json!({
                "type": "webhook", "url": hook.url(), "batch": 1, "flush_secs": 1,
                "token_ref": "hook-token", "token_scheme": "Splunk"
            })),
        )
        .await;
    assert_eq!(s, axum::http::StatusCode::OK, "{out}");
    let cfg = h.src.config.load_full();
    let (m, rx) = Manager::new();
    m.apply(
        &cfg,
        None,
        &tokio::runtime::Handle::current(),
        Some(&h.src.secrets),
    );
    let outs = latest(&rx);
    outs[0].tx.try_send("{\"n\":1}".to_owned()).unwrap();
    assert!(wait_for(|| !hook.requests().is_empty(), 5));
    assert!(
        hook.requests()[0]
            .head
            .contains("authorization: splunk first-token-3141"),
        "{:?}",
        hook.requests()[0].head
    );
    let (s, _, _) = h
        .call(
            "PUT",
            "/api/v1/secrets/hook-token",
            Some(&put("second-token-2718")),
        )
        .await;
    assert_eq!(s, axum::http::StatusCode::OK);
    outs[0].tx.try_send("{\"n\":2}".to_owned()).unwrap();
    assert!(wait_for(|| hook.requests().len() >= 2, 5));
    assert!(
        hook.requests()[1]
            .head
            .contains("authorization: splunk second-token-2718"),
        "{:?}",
        hook.requests()[1].head
    );
    let (_, _, list) = h.call("GET", "/api/v1/sinks", None).await;
    let text = list.to_string();
    assert!(
        !text.contains("token-3141") && !text.contains("token-2718"),
        "{text}"
    );
}

/// REQ: API-016, OBS-010 (T23.11, review fix) - a webhook sink stopped while its collector
/// swallows requests doesn't hold up its replacement: the manager returns within the retire
/// wait, and the abandoned thread never touches the kept batches the new sink owns (an edit
/// that keeps the URL keeps the key).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_016_stopped_sink_against_blackhole_leaves_replacement_spill_alone() {
    // Accepts connections and never answers.
    let hole = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/in", hole.local_addr().unwrap());
    let held = Arc::new(Mutex::new(Vec::new()));
    let held_t = Arc::clone(&held);
    std::thread::spawn(move || {
        for c in hole.incoming().flatten() {
            held_t.lock().unwrap().push(c);
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let (m, rx) = Manager::new();
    let rt = tokio::runtime::Handle::current();
    let a = webhook("hole", &url, "spill_max_bytes = \"1MiB\"\n");
    m.apply(
        &config_with(dir.path(), std::slice::from_ref(&a)),
        None,
        &rt,
        None,
    );
    let outs = latest(&rx);
    for i in 0..10 {
        outs[0].tx.try_send(format!("{{\"n\":{i}}}")).unwrap();
    }
    std::thread::sleep(Duration::from_millis(500));

    // Same URL (same kept-batches key), another setting: the sink restarts.
    let b = webhook(
        "hole",
        &url,
        "spill_max_bytes = \"1MiB\"\nformat = \"json_array\"\n",
    );
    let started = Instant::now();
    let (m2, rt2, dir_path) = (Arc::clone(&m), rt.clone(), dir.path().to_owned());
    tokio::task::spawn_blocking(move || {
        m2.apply(
            &config_with(&dir_path, std::slice::from_ref(&b)),
            None,
            &rt2,
            None,
        );
    })
    .await
    .unwrap();
    assert!(
        started.elapsed() <= Duration::from_millis(3500),
        "the swap took {:?}",
        started.elapsed()
    );
    let spill = Spill::new(&a, dir.path().to_str().unwrap()).unwrap();
    assert!(spill.push(&["{\"mine\":1}".to_owned()]));
    // The straggler's request times out (15 s) and it ends; it must not have touched the files.
    assert!(
        wait_for(
            || {
                let inner = m.inner.lock().unwrap();
                inner
                    .stragglers
                    .iter()
                    .all(std::thread::JoinHandle::is_finished)
            },
            30
        ),
        "the abandoned thread ended"
    );
    let (events, _) = spill.take(100);
    assert_eq!(events, vec!["{\"mine\":1}".to_owned()]);
}

/// REQ: OBS-006 (T41.3, issue #155) — `otlp_logs` webhook sinks attach `wrendns.cluster.name`
/// and `[telemetry.otlp] resource_attributes` via `Manager::set_otlp_resource` (the post-
/// `cluster::start` hook) and `Manager::apply` (reload), without restarting the sink thread.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn obs_006_otlp_logs_sink_carries_cluster_and_resource_attributes() {
    let (hook, dir) = (Collector::new(), tempfile::tempdir().unwrap());
    let s = webhook(
        "otel-logs",
        &format!("{}/v1/logs", hook.url_base()),
        "format = \"otlp_logs\"\n",
    );
    let mut cfg = config_with(dir.path(), &[s]);
    cfg.node.name = wrendns_config::SafeString::new("pi-a").unwrap();
    cfg.telemetry.otlp.resource_attributes.insert(
        wrendns_config::SafeString::new("deployment.environment").unwrap(),
        wrendns_config::SafeString::new("home").unwrap(),
    );
    cfg.telemetry.otlp.resource_attributes.insert(
        wrendns_config::SafeString::new("team").unwrap(),
        wrendns_config::SafeString::new("net").unwrap(),
    );
    let (m, rx) = Manager::new();
    let rt = tokio::runtime::Handle::current();
    // Simulate `sinks::start` before `cluster::start`: no cluster name yet.
    m.apply(&cfg, None, &rt, None);
    let outs = latest(&rx);
    let first_ctl = Arc::clone(&m.inner.lock().unwrap().running[0].ctl);
    let ev = r#"{"time":"t","tsUnixMicros":1700000000000000,"client":"192.168.1.5","name":"ads.example","qtype":"A","status":"blocked","rcode":"NOERROR","proto":"udp","list":"ads","totalMs":0.2}"#;
    outs[0].tx.try_send(ev.to_owned()).unwrap();
    assert!(wait_for(|| !hook.requests().is_empty(), 5));

    let attr = |doc: &serde_json::Value, key: &str| {
        doc["resourceLogs"][0]["resource"]["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["key"] == key)
            .and_then(|a| a["value"]["stringValue"].as_str())
            .map(str::to_owned)
    };
    let doc0: serde_json::Value = serde_json::from_str(&hook.requests()[0].body).unwrap();
    assert_eq!(attr(&doc0, "service.name").as_deref(), Some("wrendns"));
    assert_eq!(attr(&doc0, "host.name").as_deref(), Some("pi-a"));
    assert_eq!(attr(&doc0, "service.instance.id").as_deref(), Some("pi-a"));
    assert_eq!(attr(&doc0, "wrendns.cluster.name"), None);
    assert_eq!(
        attr(&doc0, "deployment.environment").as_deref(),
        Some("home")
    );
    assert_eq!(attr(&doc0, "team").as_deref(), Some("net"));

    // Simulate `server.rs` calling `set_otlp_resource` right after `cluster::start`.
    m.set_otlp_resource(&cfg, Some("home-cluster"));
    assert!(
        Arc::ptr_eq(&first_ctl, &m.inner.lock().unwrap().running[0].ctl),
        "set_otlp_resource must not restart the sink thread"
    );
    outs[0].tx.try_send(ev.to_owned()).unwrap();
    assert!(wait_for(|| hook.requests().len() >= 2, 5));
    let doc1: serde_json::Value = serde_json::from_str(&hook.requests()[1].body).unwrap();
    assert_eq!(
        attr(&doc1, "wrendns.cluster.name").as_deref(),
        Some("home-cluster")
    );
    assert_eq!(
        attr(&doc1, "deployment.environment").as_deref(),
        Some("home")
    );
    assert_eq!(attr(&doc1, "team").as_deref(), Some("net"));
    let rec1 = &doc1["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0];
    assert!(
        rec1["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["key"] == "dns.question.name" && a["value"]["stringValue"] == "ads.example")
    );

    // Update resource_attributes and re-apply (as `sinks::run` does after `notify_telemetry_changed`).
    cfg.telemetry.otlp.resource_attributes.clear();
    cfg.telemetry.otlp.resource_attributes.insert(
        wrendns_config::SafeString::new("deployment.environment").unwrap(),
        wrendns_config::SafeString::new("staging").unwrap(),
    );
    m.apply(&cfg, Some("home-cluster"), &rt, None);
    assert!(
        Arc::ptr_eq(&first_ctl, &m.inner.lock().unwrap().running[0].ctl),
        "updating resource_attributes must not restart the sink thread"
    );
    outs[0].tx.try_send(ev.to_owned()).unwrap();
    assert!(wait_for(|| hook.requests().len() >= 3, 5));
    let doc2: serde_json::Value = serde_json::from_str(&hook.requests()[2].body).unwrap();
    assert_eq!(
        attr(&doc2, "wrendns.cluster.name").as_deref(),
        Some("home-cluster")
    );
    assert_eq!(
        attr(&doc2, "deployment.environment").as_deref(),
        Some("staging")
    );
    assert_eq!(attr(&doc2, "team"), None);
}

/// REQ: OBS-905 (T55.1, ADR-1139) — CEF, LEEF 2.0, and ECS webhooks send expected content types
/// and valid single-line bodies.
#[test]
fn obs_905_webhook_cef_leef_ecs_content_types_and_bodies() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let d = tempfile::tempdir().unwrap();
    let cef_col = Collector::new();
    let leef_col = Collector::new();
    let ecs_col = Collector::new();
    let cfg = config_with(
        d.path(),
        &[
            webhook(
                "c",
                &cef_col.url(),
                "format = \"cef\"\nevents = [\"audit\"]\n",
            ),
            webhook(
                "l",
                &leef_col.url(),
                "format = \"leef\"\nevents = [\"audit\"]\n",
            ),
            webhook(
                "e",
                &ecs_col.url(),
                "format = \"ecs\"\nevents = [\"audit\"]\n",
            ),
        ],
    );
    let (m, _rx) = Manager::new();
    m.apply(&cfg, None, rt.handle(), None);
    let state = wrendns_store::state::State::in_memory().unwrap();
    let mgr = Arc::clone(&m);
    state.set_audit_hook(Arc::new(move |entry| mgr.on_audit(entry)));
    state
        .audit_append(&wrendns_store::state::NewAudit {
            ts: 1_797_940_800,
            actor: "alice",
            actor_kind: "session",
            remote: Some("192.0.2.5"),
            action: "user.create",
            target: "bob",
            detail: "{}",
            reason: Some("onboarding"),
        })
        .unwrap();

    assert!(wait_for(|| !cef_col.requests().is_empty(), 5));
    assert!(wait_for(|| !leef_col.requests().is_empty(), 5));
    assert!(wait_for(|| !ecs_col.requests().is_empty(), 5));

    let cr = &cef_col.requests()[0];
    assert!(
        cr.head.contains("content-type: text/plain; charset=utf-8"),
        "{}",
        cr.head
    );
    assert!(cr.body.starts_with("CEF:0|WrenDNS|WrenDNS|"), "{}", cr.body);
    assert!(cr.body.contains("|Audit: user.create|5|"), "{}", cr.body);

    let lr = &leef_col.requests()[0];
    assert!(
        lr.head.contains("content-type: text/plain; charset=utf-8"),
        "{}",
        lr.head
    );
    assert!(
        lr.body.starts_with("LEEF:2.0|WrenDNS|WrenDNS|"),
        "{}",
        lr.body
    );
    assert!(lr.body.contains("^sev=5^"), "{}", lr.body);

    let er = &ecs_col.requests()[0];
    assert!(
        er.head.contains("content-type: application/x-ndjson"),
        "{}",
        er.head
    );
    let v: serde_json::Value = serde_json::from_str(er.body.trim()).unwrap();
    assert_eq!(v["ecs"]["version"], "8.11.0");
    assert_eq!(v["event"]["severity"], 5);
    assert_eq!(v["event"]["action"], "user.create");
}

/// REQ: OBS-905, OBS-906 (T55.1) — file and TCP syslog sinks emit CEF, LEEF 2.0, and ECS lines.
#[test]
fn obs_905_file_and_syslog_sinks_emit_cef_leef_ecs() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let d = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let got = Arc::new(Mutex::new(Vec::<u8>::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let (g2, s2) = (Arc::clone(&got), Arc::clone(&stop));
    let server = std::thread::spawn(move || {
        while !s2.load(Ordering::Relaxed) {
            if let Ok((mut conn, _)) = listener.accept() {
                let _ = conn.set_nonblocking(false);
                let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                while let Ok(n) = conn.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    g2.lock().unwrap().extend_from_slice(&buf[..n]);
                }
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let cef_file = d.path().join("audit.cef");
    let leef_file = d.path().join("audit.leef");
    let ecs_file = d.path().join("audit.ecs");
    let cfg = config_with(
        d.path(),
        &[
            sink(&format!(
                "name = \"fc\"\ntype = \"file\"\npath = \"{}\"\nformat = \"cef\"\nevents = [\"audit\"]\n",
                cef_file.display()
            )),
            sink(&format!(
                "name = \"fl\"\ntype = \"file\"\npath = \"{}\"\nformat = \"leef\"\nevents = [\"audit\"]\n",
                leef_file.display()
            )),
            sink(&format!(
                "name = \"fe\"\ntype = \"file\"\npath = \"{}\"\nformat = \"ecs\"\nevents = [\"audit\"]\n",
                ecs_file.display()
            )),
            sink(&format!(
                "name = \"sl\"\ntype = \"syslog\"\naddress = \"tcp://{addr}\"\nformat = \"cef\"\nevents = [\"audit\"]\n"
            )),
        ],
    );
    let (m, _rx) = Manager::new();
    m.apply(&cfg, None, rt.handle(), None);
    let state = wrendns_store::state::State::in_memory().unwrap();
    let mgr = Arc::clone(&m);
    state.set_audit_hook(Arc::new(move |entry| mgr.on_audit(entry)));
    state
        .audit_append(&wrendns_store::state::NewAudit {
            ts: 1_797_940_800,
            actor: "admin",
            actor_kind: "session",
            remote: Some("192.0.2.8"),
            action: "auth.lockout",
            target: "admin",
            detail: "{}",
            reason: None,
        })
        .unwrap();

    assert!(wait_for(
        || cef_file.exists() && leef_file.exists() && ecs_file.exists(),
        5
    ));
    assert!(wait_for(
        || String::from_utf8_lossy(&got.lock().unwrap()).contains("CEF:0|WrenDNS|WrenDNS|"),
        5
    ));
    stop.store(true, Ordering::Relaxed);
    m.apply(&config_with(d.path(), &[]), None, rt.handle(), None);
    let _ = server.join();

    let cf = std::fs::read_to_string(&cef_file).unwrap();
    assert!(
        cf.starts_with("CEF:0|WrenDNS|WrenDNS|") && cf.contains("|6|"),
        "{cf}"
    );
    let lf = std::fs::read_to_string(&leef_file).unwrap();
    assert!(
        lf.starts_with("LEEF:2.0|WrenDNS|WrenDNS|") && lf.contains("^sev=6^"),
        "{lf}"
    );
    let ef: serde_json::Value =
        serde_json::from_str(std::fs::read_to_string(&ecs_file).unwrap().trim()).unwrap();
    assert_eq!(ef["event"]["severity"], 6);
    let sl = String::from_utf8_lossy(&got.lock().unwrap()).into_owned();
    assert!(
        sl.contains("wrendns - audit - CEF:0|WrenDNS|WrenDNS|"),
        "{sl}"
    );
    // RFC 5424 PRI: facility 16 * 8 + severity 4 (warning for audit sev 6) = 132.
    assert!(sl.contains("<132>1 "), "{sl}");
}

fn test_query_event(ip: [u8; 4], status: Status) -> QueryEvent {
    QueryEvent {
        ts_us: 1_797_940_800_000_000,
        client_ip: std::net::Ipv4Addr::from(ip).to_ipv6_mapped().octets(),
        client_ref: 0,
        numbered: 0,
        group: 0,
        qtype: 1,
        qclass: 1,
        rcode: Some(if status == Status::Blocked { 3 } else { 0 }),
        status,
        proto: wrendns_telemetry::Proto::Udp,
        flags: 0,
        rule: None,
        upstream: 0,
        attempts: 0,
        t_total_us: 1000,
        t_upstream_us: 0,
        resp_size: 64,
        answers: 1,
    }
}

/// REQ: OBS-906 (T55.1, ADR-1139 point 10) — audit events are off by default, and `events` routes
/// query, block, and audit independently.
#[test]
fn obs_906_audit_events_off_by_default_and_routed_when_enabled() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let d = tempfile::tempdir().unwrap();
    let f_default = d.path().join("default.jsonl");
    let f_audit = d.path().join("audit.jsonl");
    let f_ba = d.path().join("block_audit.jsonl");
    let cfg = config_with(
        d.path(),
        &[
            sink(&format!(
                "name = \"def\"\ntype = \"file\"\npath = \"{}\"\n",
                f_default.display()
            )),
            sink(&format!(
                "name = \"aud\"\ntype = \"file\"\npath = \"{}\"\nevents = [\"audit\"]\n",
                f_audit.display()
            )),
            sink(&format!(
                "name = \"ba\"\ntype = \"file\"\npath = \"{}\"\nevents = [\"block\", \"audit\"]\n",
                f_ba.display()
            )),
        ],
    );
    let pipeline = Arc::new(crate::pipeline::Pipeline::new(
        crate::pipeline::Settings::default(),
        Arc::new(wrendns_cache::Cache::new(
            wrendns_cache::CachePolicy::default(),
        )),
        Arc::new(wrendns_upstream::Router::default()),
        crate::pipeline::Policy::default(),
    ));
    let (mut es, m) = start(&cfg, &pipeline, rt.handle(), None);
    let state = wrendns_store::state::State::in_memory().unwrap();
    let mgr = Arc::clone(&m);
    state.set_audit_hook(Arc::new(move |entry| mgr.on_audit(entry)));

    let mk = |status: Status| {
        Record::Query(
            test_query_event([192, 0, 2, 10], status),
            wrendns_telemetry::event::Name::from_wire(b"\x07example\x03com\x00"),
            wrendns_telemetry::event::Answer::default(),
        )
    };
    es.record(&mk(Status::Forwarded));
    es.record(&mk(Status::Blocked));
    state
        .audit_append(&wrendns_store::state::NewAudit {
            ts: 1_797_940_800,
            actor: "alice",
            actor_kind: "session",
            remote: None,
            action: "cache.flush",
            target: "all",
            detail: "{}",
            reason: None,
        })
        .unwrap();

    assert!(wait_for(
        || f_default.exists() && f_audit.exists() && f_ba.exists(),
        5
    ));
    m.apply(&config_with(d.path(), &[]), None, rt.handle(), None);

    let def_lines: Vec<String> = std::fs::read_to_string(&f_default)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(def_lines.len(), 2, "{def_lines:?}");
    assert!(def_lines.iter().all(|l| !l.contains("\"event\":\"audit\"")));

    let aud_lines: Vec<String> = std::fs::read_to_string(&f_audit)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(aud_lines.len(), 1, "{aud_lines:?}");
    assert!(aud_lines[0].contains("\"event\":\"audit\""));

    let ba_lines: Vec<String> = std::fs::read_to_string(&f_ba)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(ba_lines.len(), 2, "{ba_lines:?}");
    assert!(
        ba_lines
            .iter()
            .any(|l| l.contains("\"status\":\"blocked\""))
    );
    assert!(ba_lines.iter().any(|l| l.contains("\"event\":\"audit\"")));
    assert!(
        ba_lines
            .iter()
            .all(|l| !l.contains("\"status\":\"forwarded\""))
    );
}

/// REQ: OBS-906 (T55.1 AC 3) — a full sink buffer drops and counts audit events without delaying
/// `State::audit_append` or losing committed audit rows.
#[test]
fn obs_906_full_sink_buffer_drops_and_counts_audit_without_delay() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let d = tempfile::tempdir().unwrap();
    let addr = crate::test_ports::tcp();
    let cfg = config_with(
        d.path(),
        &[sink(&format!(
            "name = \"slow\"\ntype = \"syslog\"\naddress = \"tcp://{addr}\"\nmax_buffer = 100\nformat = \"cef\"\nevents = [\"audit\"]\n"
        ))],
    );
    let (m, _rx) = Manager::new();
    m.apply(&cfg, None, rt.handle(), None);
    let state = wrendns_store::state::State::in_memory().unwrap();
    let mgr = Arc::clone(&m);
    state.set_audit_hook(Arc::new(move |entry| mgr.on_audit(entry)));

    let t0 = Instant::now();
    for i in 0..250u64 {
        state
            .audit_append(&wrendns_store::state::NewAudit {
                ts: 1_797_940_800 + i,
                actor: "alice",
                actor_kind: "session",
                remote: None,
                action: "cache.flush",
                target: "all",
                detail: "{}",
                reason: None,
            })
            .unwrap();
    }
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "audit writes were delayed by full sink buffer: {elapsed:?}"
    );
    assert_eq!(state.audit_verify().unwrap().entries, 250);
    let dropped: u64 = m
        .drops()
        .into_iter()
        .find(|(n, _)| n == "slow")
        .map_or(0, |(_, n)| n);
    assert!(dropped > 0, "expected dropped audit events, got 0");
    m.apply(&config_with(d.path(), &[]), None, rt.handle(), None);
}

/// REQ: OBS-905 (T55.1 AC 4) — privacy levels 1 and 2 hold end to end across CEF, LEEF, and ECS.
#[test]
fn obs_905_privacy_levels_1_and_2_end_to_end() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let d = tempfile::tempdir().unwrap();
    let p_cef = d.path().join("p.cef");
    let p_leef = d.path().join("p.leef");
    let p_ecs = d.path().join("p.ecs");
    let mut cfg = config_with(
        d.path(),
        &[
            sink(&format!(
                "name = \"c\"\ntype = \"file\"\npath = \"{}\"\nformat = \"cef\"\n",
                p_cef.display()
            )),
            sink(&format!(
                "name = \"l\"\ntype = \"file\"\npath = \"{}\"\nformat = \"leef\"\n",
                p_leef.display()
            )),
            sink(&format!(
                "name = \"e\"\ntype = \"file\"\npath = \"{}\"\nformat = \"ecs\"\n",
                p_ecs.display()
            )),
        ],
    );
    cfg.telemetry.qlog.privacy_level = 1;
    let pipeline = Arc::new(crate::pipeline::Pipeline::new(
        crate::pipeline::Settings::default(),
        Arc::new(wrendns_cache::Cache::new(
            wrendns_cache::CachePolicy::default(),
        )),
        Arc::new(wrendns_upstream::Router::default()),
        crate::pipeline::Policy::default(),
    ));
    let (mut es, m) = start(&cfg, &pipeline, rt.handle(), None);
    let rec = Record::Query(
        test_query_event([192, 0, 2, 77], Status::Forwarded),
        wrendns_telemetry::event::Name::from_wire(b"\x06secret\x07example\x03com\x00"),
        wrendns_telemetry::event::Answer::default(),
    );
    es.record(&rec);
    m.set_privacy(2);
    es.record(&rec);

    assert!(wait_for(
        || {
            std::fs::read_to_string(&p_cef).is_ok_and(|s| s.lines().count() == 2)
                && std::fs::read_to_string(&p_leef).is_ok_and(|s| s.lines().count() == 2)
                && std::fs::read_to_string(&p_ecs).is_ok_and(|s| s.lines().count() == 2)
        },
        5
    ));
    m.apply(&config_with(d.path(), &[]), None, rt.handle(), None);

    for path in [&p_cef, &p_leef, &p_ecs] {
        let text = std::fs::read_to_string(path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert!(
            !text.contains("secret.example.com"),
            "raw name leaked in {text}"
        );
        assert!(
            lines[0].contains("192.0.2.77"),
            "privacy 1 keeps client: {}",
            lines[0]
        );
        assert!(
            !lines[1].contains("192.0.2.77"),
            "privacy 2 leaked client: {}",
            lines[1]
        );
    }
}

/// REQ: OBS-010 (ADR-1206) — webhooks and event sinks name the group of the configuration that answered
/// the query: a reload that moves the groups changes nothing for an event still on its way, and a
/// group that is gone keeps its name.
#[test]
fn obs_010_sinks_name_the_group_of_the_query() {
    const KIDS: &str = "[[group]]\nname = \"kids\"\nnetworks = [\"10.0.1.0/24\"]\n";
    const LAB: &str = "[[group]]\nname = \"lab\"\nnetworks = [\"10.0.2.0/24\"]\n";
    let rt = tokio::runtime::Runtime::new().unwrap();
    let d = tempfile::tempdir().unwrap();
    let (hook, file) = (Collector::new(), d.path().join("events.jsonl"));
    let to_file = format!(
        "name = \"f\"\ntype = \"file\"\npath = \"{}\"\n",
        file.display()
    );
    let sinks = [webhook("w", &hook.url(), ""), sink(&to_file)];
    let with = |toml: &str| -> Config { toml::from_str(toml).unwrap() };
    let pipeline = crate::pipeline::tests_support::pipeline_from(&with(&format!("{KIDS}{LAB}")));
    let (mut es, m) = start(&config_with(d.path(), &sinks), &pipeline, rt.handle(), None);
    let mut send = |numbered, group| {
        es.record(&Record::Query(
            QueryEvent {
                numbered,
                group,
                ..test_query_event([10, 0, 1, 9], Status::Forwarded)
            },
            wrendns_telemetry::event::Name::from_wire(b"\x04test\x00"),
            wrendns_telemetry::event::Answer::default(),
        ));
    };
    send(0, 0);
    let swapped = with(&format!("{LAB}{KIDS}"));
    crate::pipeline::tests_support::serve_config(&pipeline, &swapped);
    send(0, 0);
    send(1, 0);
    crate::pipeline::tests_support::serve_config(&pipeline, &with(LAB));
    send(1, 1);
    let lines = || std::fs::read_to_string(&file).unwrap_or_default();
    assert!(wait_for(
        || hook.lines().len() == 4 && lines().lines().count() == 4,
        10
    ));
    m.apply(&config_with(d.path(), &[]), None, rt.handle(), None);
    let groups = |lines: Vec<String>| -> Vec<String> {
        let group = |l: &String| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            v["group"].as_str().unwrap().to_owned()
        };
        lines.iter().map(group).collect()
    };
    let want = ["kids", "kids", "lab", "kids"];
    assert_eq!(groups(hook.lines()), want);
    assert_eq!(groups(lines().lines().map(str::to_owned).collect()), want);
}
