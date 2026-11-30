//! REQ: OBS-902 (T26.4, ADR-959) - the downloader against a fake HTTPS source: nothing is fetched
//! while the toggle is off, a good file is downloaded and built, and each verification failure
//! keeps the old database and reports a code.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use wrendns_config::SafeString;

use super::ttgeo::tests::{csv, gzip};
use super::*;

/// What the fake source answers for a path.
#[derive(Clone)]
enum Reply {
    Body(Vec<u8>),
    Status(u16),
    /// A redirect to `Location`.
    Redirect(String),
    /// A body with an `ETag` that honours `Range`; the first whole answer is cut after `drop_at`
    /// bytes (a dropped link), once.
    Resumable {
        body: Vec<u8>,
        drop_at: Option<usize>,
        dropped: Arc<std::sync::atomic::AtomicBool>,
        /// How a request with `Range` is answered.
        range: Rm,
        /// Every answer is cut after this many bytes (a link that drops on every request).
        step: Option<usize>,
    },
    /// A chunked body with no length: `body` sent `repeat` times; `free` is set to the number
    /// after the first copy (the volume fills while the body arrives).
    Chunked {
        body: Vec<u8>,
        repeat: usize,
        free: Option<(Arc<AtomicU64>, u64)>,
    },
    /// Announces twice the body, sends the first half and then says nothing.
    Stall {
        body: Vec<u8>,
    },
}

/// How the fake source answers a request with `Range`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rm {
    /// `206` with the right `Content-Range`.
    Honour,
    /// `200` with the whole body (the validator did not match).
    Ignore,
    /// `416`.
    Gone,
    /// `206` with a `Content-Range` that starts elsewhere.
    Wrong,
}

impl Reply {
    fn resumable(body: Vec<u8>, drop_at: Option<usize>) -> Self {
        Self::Resumable {
            body,
            drop_at,
            dropped: Arc::default(),
            range: Rm::Honour,
            step: None,
        }
    }
}

struct Source {
    url: String,
    hits: Arc<AtomicUsize>,
    /// The request heads, lower-cased, in the order they came.
    heads: Arc<Mutex<Vec<String>>>,
    replies: Arc<Mutex<HashMap<String, Reply>>>,
    cert: rustls::pki_types::CertificateDer<'static>,
}

impl Source {
    fn set(&self, path: &str, r: Reply) {
        self.replies.lock().unwrap().insert(path.to_owned(), r);
    }
}

/// An HTTPS server on 127.0.0.1 with a self-signed certificate the test trusts.
#[allow(clippy::too_many_lines)] // the fake server's one request handler
async fn source() -> Source {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
    let der = cert.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        cert.signing_key.serialize_der(),
    ));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let replies: Arc<Mutex<HashMap<String, Reply>>> = Arc::default();
    let heads: Arc<Mutex<Vec<String>>> = Arc::default();
    let (task_hits, task_replies) = (Arc::clone(&hits), Arc::clone(&replies));
    let task_heads = Arc::clone(&heads);
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let (counter, table) = (Arc::clone(&task_hits), Arc::clone(&task_replies));
            let seen_heads = Arc::clone(&task_heads);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(sock).await else {
                    return;
                };
                let mut buf = vec![0u8; 4096];
                let got = tls.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..got]).into_owned();
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
                counter.fetch_add(1, Ordering::SeqCst);
                seen_heads.lock().unwrap().push(head.to_ascii_lowercase());
                let start: usize = head
                    .to_ascii_lowercase()
                    .lines()
                    .find_map(|l| l.strip_prefix("range: bytes="))
                    .and_then(|r| r.trim_end_matches('-').parse().ok())
                    .unwrap_or(0);
                let reply = table.lock().unwrap().get(&path).cloned();
                if let Some(Reply::Resumable {
                    body,
                    drop_at,
                    dropped,
                    range,
                    step,
                }) = &reply
                {
                    let n = body.len();
                    if start > 0 && *range == Rm::Gone {
                        let _ = tls
                            .write_all(
                                b"HTTP/1.1 416 Range Not Satisfiable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                            )
                            .await;
                        let _ = tls.shutdown().await;
                        return;
                    }
                    let ranged = start > 0 && *range != Rm::Ignore;
                    let from = if ranged { start } else { 0 };
                    let said = if *range == Rm::Wrong { from + 1 } else { from };
                    let code = if ranged {
                        "206 Partial Content"
                    } else {
                        "200 OK"
                    };
                    let mut out = format!(
                        "HTTP/1.1 {code}\r\netag: \"v1\"\r\ncontent-length: {}\r\n{}connection: close\r\n\r\n",
                        n - from,
                        if ranged {
                            format!("content-range: bytes {said}-{}/{n}\r\n", n - 1)
                        } else {
                            String::new()
                        }
                    )
                    .into_bytes();
                    let cut = match (step, drop_at) {
                        (Some(k), _) => (from + k).min(n),
                        (None, Some(at)) if start == 0 && !dropped.swap(true, Ordering::SeqCst) => {
                            *at
                        }
                        _ => n,
                    };
                    out.extend_from_slice(&body[from..cut.max(from)]);
                    let _ = tls.write_all(&out).await;
                    let _ = tls.shutdown().await;
                    return;
                }
                if let Some(Reply::Chunked { body, repeat, free }) = &reply {
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n",
                        )
                        .await;
                    'send: for i in 0..*repeat {
                        for piece in body.chunks(64 * 1024) {
                            let mut c = format!("{:x}\r\n", piece.len()).into_bytes();
                            c.extend_from_slice(piece);
                            c.extend_from_slice(b"\r\n");
                            if tls.write_all(&c).await.is_err() {
                                break 'send;
                            }
                        }
                        if i == 0
                            && let Some((f, v)) = free
                        {
                            f.store(*v, Ordering::SeqCst);
                        }
                    }
                    let _ = tls.write_all(b"0\r\n\r\n").await;
                    let _ = tls.shutdown().await;
                    return;
                }
                if let Some(Reply::Stall { body }) = &reply {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len() * 2
                    );
                    let mut out = head.into_bytes();
                    out.extend_from_slice(body);
                    let _ = tls.write_all(&out).await;
                    tokio::time::sleep(Duration::from_secs(120)).await;
                    return;
                }
                let out: Vec<u8> = match reply {
                    Some(Reply::Body(payload)) => {
                        let mut head = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/gzip\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                            payload.len()
                        )
                        .into_bytes();
                        head.extend(payload);
                        head
                    }
                    Some(Reply::Redirect(to)) => format!(
                        "HTTP/1.1 302 Found\r\nlocation: {to}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                    )
                    .into_bytes(),
                    Some(Reply::Status(code)) => format!(
                        "HTTP/1.1 {code} X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                    )
                    .into_bytes(),
                    Some(Reply::Resumable { .. } | Reply::Chunked { .. } | Reply::Stall { .. }) => {
                        Vec::new()
                    }
                    None => b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                        .to_vec(),
                };
                let _ = tls.write_all(&out).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    Source {
        url: format!("https://127.0.0.1:{port}"),
        hits,
        heads,
        replies,
        cert: der,
    }
}

fn service(src: &Source) -> Arc<GeoIp> {
    Arc::new(GeoIp::new(
        Options {
            limits: Limits::TEST,
            extra_roots: vec![src.cert.clone()],
            free: None,
            retry_pause: Duration::ZERO,
            idle: Duration::from_secs(30),
        },
        0,
    ))
}

fn config(dir: &Path, url: Option<String>, enabled: bool) -> Config {
    let mut c = Config::default();
    c.node.data_dir = SafeString::new(dir.to_string_lossy().into_owned()).unwrap();
    c.map.geoip.enabled = enabled;
    c.map.geoip.source_url = url.map(|u| SafeString::new(u).unwrap());
    c
}

const NOW: u64 = 1_795_000_000; // 2026-11-18

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// REQ: OBS-902 (ADR-959 section 2) - with the toggle off nothing is requested and nothing is
/// written, however many times the task looks at the settings; the world view says it is off.
#[tokio::test]
async fn obs_902_geoip_off_makes_no_request() {
    let s = source().await;
    s.set("/db.csv.gz", Reply::Body(gzip(csv().as_bytes())));
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let cfg = config(dir.path(), Some(format!("{}/db.csv.gz", s.url)), false);
    for i in 0..5 {
        g.tick(&cfg, NOW + i * 10_000).await;
    }
    // "Update now" with the toggle off is still only a request flag: the task doesn't act on it.
    g.request_update();
    g.tick(&cfg, NOW + 100_000).await;
    assert_eq!(s.hits.load(Ordering::SeqCst), 0, "a request was made");
    assert!(!dir.path().join("geoip").exists(), "something was written");
    let st = g.status(&cfg.map.geoip, NOW);
    assert_eq!(st.state, State::Off);
    assert!(matches!(
        g.locate(&cfg.map.geoip, &[ip("8.8.8.8")]),
        Err(Unavailable::Off)
    ));
}

/// REQ: OBS-902 (ADR-959 sections 3 and 5) - on, the node downloads from the HTTPS source, builds
/// the database, answers lookups from it, and does not fetch again within the day.
#[tokio::test]
async fn obs_902_geoip_download_and_build() {
    let s = source().await;
    s.set("/db.csv.gz", Reply::Body(gzip(csv().as_bytes())));
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let cfg = config(dir.path(), Some(format!("{}/db.csv.gz", s.url)), true);
    // Before the first tick the status is "missing", not "ready".
    assert_eq!(g.status(&cfg.map.geoip, NOW).state, State::Missing);
    g.tick(&cfg, NOW).await;
    assert_eq!(s.hits.load(Ordering::SeqCst), 1);
    let st = g.status(&cfg.map.geoip, NOW);
    assert_eq!(st.state, State::Ready, "{st:?}");
    assert_eq!(st.rows, 10);
    assert_eq!(st.source_month, Some(202_611));
    assert!(st.size_bytes > 40 && st.last_error.is_none());
    assert!(st.next_check_at.unwrap() >= NOW + 86_400);
    let found = g
        .locate(
            &cfg.map.geoip,
            &[ip("8.8.8.8"), ip("2001:db8::7"), ip("10.0.0.1")],
        )
        .unwrap();
    assert_eq!(found, vec![Some(*b"US"), Some(*b"NL"), None]);
    assert!(dir.path().join("geoip").join(ttgeo::FILE).exists());
    // Within the day, and with this month's database, nothing more is asked.
    g.tick(&cfg, NOW + 3_600).await;
    g.tick(&cfg, NOW + 80_000).await;
    assert_eq!(s.hits.load(Ordering::SeqCst), 1);
    // A restart finds the file and does not download either.
    let g2 = service(&s);
    g2.tick(&cfg, NOW + 200_000).await;
    assert_eq!(s.hits.load(Ordering::SeqCst), 1);
    assert_eq!(g2.status(&cfg.map.geoip, NOW).state, State::Ready);
    // A new month and a due check: it fetches again.
    g2.tick(&cfg, NOW + 40 * 86_400).await;
    assert_eq!(s.hits.load(Ordering::SeqCst), 2);
    // Turning it off drops the handle (the file stays); turning it on finds it again.
    let off = config(
        dir.path(),
        cfg.map
            .geoip
            .source_url
            .as_ref()
            .map(|u| u.as_str().to_owned()),
        false,
    );
    g2.tick(&off, NOW + 41 * 86_400).await;
    assert!(matches!(
        g2.locate(&off.map.geoip, &[ip("8.8.8.8")]),
        Err(Unavailable::Off)
    ));
    assert!(dir.path().join("geoip").join(ttgeo::FILE).exists());
    g2.tick(&cfg, NOW + 41 * 86_400).await;
    assert!(g2.locate(&cfg.map.geoip, &[ip("8.8.8.8")]).is_ok());
    // "Delete database": the files go and nothing is fetched again until an admin asks.
    let hits = s.hits.load(Ordering::SeqCst);
    g2.delete().unwrap();
    assert!(!dir.path().join("geoip").join(ttgeo::FILE).exists());
    g2.tick(&cfg, NOW + 90 * 86_400).await;
    assert_eq!(s.hits.load(Ordering::SeqCst), hits);
    assert_eq!(g2.status(&cfg.map.geoip, NOW).state, State::Missing);
    assert!(matches!(
        g2.locate(&cfg.map.geoip, &[ip("8.8.8.8")]),
        Err(Unavailable::Missing)
    ));
    // Update now lifts it.
    assert!(g2.request_update());
    g2.tick(&cfg, NOW + 90 * 86_400).await;
    assert_eq!(s.hits.load(Ordering::SeqCst), hits + 1);
    assert_eq!(g2.status(&cfg.map.geoip, NOW).state, State::Ready);
}

/// REQ: OBS-902 (ADR-959 section 3) - the default source asks for this month's file and, when the
/// publisher has not put it out yet (404), for last month's, before the attempt counts as failed.
#[test]
fn obs_902_geoip_months_and_urls() {
    assert_eq!(month_of(NOW), 202_611);
    assert_eq!(month_of(0), 197_001);
    assert_eq!(month_of(1_782_864_000), 202_607);
    assert_eq!(prev_month(202_601), 202_512);
    assert_eq!(prev_month(202_611), 202_610);
    assert_eq!(
        default_url(202_601),
        "https://download.db-ip.com/free/dbip-country-lite-2026-01.csv.gz"
    );
    // Jitter is bounded and stable per node.
    assert!(GeoIp::jitter_of("node-a") < JITTER_MAX);
    assert_eq!(GeoIp::jitter_of("node-a"), GeoIp::jitter_of("node-a"));
    assert_ne!(GeoIp::jitter_of("node-a"), GeoIp::jitter_of("node-b"));
    // Failures back off from an hour, doubling, to a day at most.
    assert_eq!(BACKOFF_FIRST, 3_600);
    assert_eq!(CHECK_EVERY, 86_400);
}

/// REQ: OBS-902 (ADR-959 section 4) - every failure keeps the database it has and reports a code:
/// a truncated download, overlapping ranges, too few rows, a wrong digest, a redirect to plain
/// HTTP and an oversize body. A later good file is accepted.
#[tokio::test]
async fn obs_902_geoip_verification_failures() {
    let s = source().await;
    let good = gzip(csv().as_bytes());
    s.set("/good.csv.gz", Reply::Body(good.clone()));
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let url = |p: &str| format!("{}/{p}", s.url);
    let mut cfg = config(dir.path(), Some(url("good.csv.gz")), true);
    g.tick(&cfg, NOW).await;
    assert_eq!(g.status(&cfg.map.geoip, NOW).state, State::Ready);
    let before = std::fs::read(dir.path().join("geoip").join(ttgeo::FILE)).unwrap();

    // Each case: the file the source serves, the setting, the code the status reports.
    let overlap = gzip(format!("{}\n1.0.0.128,1.0.1.10,AU", csv()).as_bytes());
    let few = gzip(b"1.0.0.0,1.0.0.255,AU\n2001:db8::,2001:db8::ffff,NL\n");
    let cases: Vec<(&str, Reply, Option<&str>, &str)> = vec![
        (
            "truncated",
            Reply::Body(good[..good.len() / 2].to_vec()),
            None,
            "corrupt_download",
        ),
        ("overlap", Reply::Body(overlap), None, "overlapping_ranges"),
        ("few", Reply::Body(few), None, "too_few_rows"),
        (
            "pinned",
            Reply::Body(good.clone()),
            Some("0000000000000000000000000000000000000000000000000000000000000000"),
            "digest_mismatch",
        ),
        (
            "toohttp",
            Reply::Redirect("http://127.0.0.1:9/x".into()),
            None,
            "redirect_refused",
        ),
        ("gone", Reply::Status(404), None, "not_found"),
        ("busy", Reply::Status(503), None, "http_error"),
    ];
    let mut now = NOW + 40 * 86_400; // a new month: a check is due
    for (name, reply, pin, code) in cases {
        s.set(&format!("/{name}"), reply);
        cfg.map.geoip.source_url = Some(SafeString::new(url(name)).unwrap());
        cfg.map.geoip.sha256 = pin.map(|p| SafeString::new(p).unwrap());
        // The settings changed, so the source is fetched at once, whatever the backoff.
        g.tick(&cfg, now).await;
        let st = g.status(&cfg.map.geoip, now);
        // The old database still works, so the state stays ready and the error is shown beside it.
        assert_eq!(st.state, State::Ready, "{name}: {st:?}");
        assert_eq!(st.last_error.as_deref(), Some(code), "{name}");
        // The old database is intact and still answers.
        assert_eq!(
            std::fs::read(dir.path().join("geoip").join(ttgeo::FILE)).unwrap(),
            before,
            "{name}: the database changed"
        );
        assert!(g.locate(&cfg.map.geoip, &[ip("8.8.8.8")]).is_ok(), "{name}");
        assert!(
            st.next_check_at.is_some_and(|t| t > now),
            "{name}: backs off"
        );
        now += 100;
    }
    // A good file after the failures is accepted (the pin matches the real digest).
    let digest = hex(ring::digest::digest(&ring::digest::SHA256, &good).as_ref());
    cfg.map.geoip.source_url = Some(SafeString::new(url("good.csv.gz")).unwrap());
    cfg.map.geoip.sha256 = Some(SafeString::new(digest).unwrap());
    g.tick(&cfg, now).await;
    let st = g.status(&cfg.map.geoip, now);
    assert_eq!(st.state, State::Ready, "{st:?}");
    assert!(st.last_error.is_none());
}

/// REQ: OBS-902 (ADR-959 section 3) - a download over the size limit is refused, not buffered.
#[tokio::test]
async fn obs_902_geoip_oversize_download_is_refused() {
    let s = source().await;
    s.set("/big.csv.gz", Reply::Body(vec![7u8; 4096]));
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let mut cfg = config(dir.path(), Some(format!("{}/big.csv.gz", s.url)), true);
    cfg.map.geoip.max_size = wrendns_config::ByteSize(1024);
    g.tick(&cfg, NOW).await;
    let st = g.status(&cfg.map.geoip, NOW);
    assert_eq!(st.state, State::Failed);
    assert_eq!(st.last_error.as_deref(), Some("too_large"));
    assert!(!dir.path().join("geoip").join(ttgeo::FILE).exists());
}

/// REQ: OBS-902 (ADR-959 section 5) - a crash while writing leaves the old database in place and
/// the status failed with `write_failed`.
#[tokio::test]
async fn obs_902_geoip_crash_during_write_keeps_the_old_database() {
    let s = source().await;
    s.set("/db.csv.gz", Reply::Body(gzip(csv().as_bytes())));
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let mut cfg = config(dir.path(), Some(format!("{}/db.csv.gz", s.url)), true);
    g.tick(&cfg, NOW).await;
    let before = std::fs::read(dir.path().join("geoip").join(ttgeo::FILE)).unwrap();
    g.crash_next_write_after(30);
    cfg.map.geoip.source_url = Some(SafeString::new(format!("{}/db.csv.gz?again", s.url)).unwrap());
    s.set("/db.csv.gz?again", Reply::Body(gzip(csv().as_bytes())));
    g.tick(&cfg, NOW + 1).await;
    assert_eq!(
        g.status(&cfg.map.geoip, NOW).last_error.as_deref(),
        Some("write_failed")
    );
    assert_eq!(
        std::fs::read(dir.path().join("geoip").join(ttgeo::FILE)).unwrap(),
        before
    );
    assert!(g.locate(&cfg.map.geoip, &[ip("8.8.8.8")]).is_ok());
}

/// REQ: OBS-902 (T26.4 review) - a node with a working database whose later refresh failed is
/// still `ready`: the status carries the error, it does not call the database failed.
#[tokio::test]
async fn obs_902_geoip_failed_refresh_keeps_ready() {
    let s = source().await;
    s.set("/db.csv.gz", Reply::Body(gzip(csv().as_bytes())));
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let cfg = config(dir.path(), Some(format!("{}/db.csv.gz", s.url)), true);
    g.tick(&cfg, NOW).await;
    assert_eq!(g.status(&cfg.map.geoip, NOW).state, State::Ready);
    s.set("/db.csv.gz", Reply::Status(500));
    g.tick(&cfg, NOW + 40 * 86_400).await;
    let st = g.status(&cfg.map.geoip, NOW + 40 * 86_400);
    assert_eq!(st.state, State::Ready, "{st:?}");
    assert!(st.last_error.is_some());
    assert!(g.locate(&cfg.map.geoip, &[ip("8.8.8.8")]).is_ok());
}

/// REQ: OBS-902 (T26.4 review) - a delete bumps the generation an attempt started under, so an
/// attempt that was running keeps nothing.
#[tokio::test]
async fn obs_902_geoip_delete_bumps_generation() {
    let g = GeoIp::default();
    let before = g.inner().generation;
    let _ = g.delete();
    assert_ne!(g.inner().generation, before);
}

/// REQ: OBS-902 - a body of another format is reported as `unsupported_format`, not as
/// `malformed_row` or `corrupt_download`, and the hint names the supported source. The bodies are
/// under every size cap: a raw `MaxMind` database, a gzipped one, and a zip. The old database is kept.
#[tokio::test]
async fn obs_902_geoip_other_formats_report_unsupported_format() {
    // A MaxMind-format file: binary data with NUL bytes (the tree), then the metadata marker.
    let mut mmdb: Vec<u8> = (0..4096u32).flat_map(u32::to_le_bytes).collect();
    mmdb.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    let s = source().await;
    s.set("/raw.mmdb", Reply::Body(mmdb.clone()));
    s.set("/gz.mmdb.gz", Reply::Body(gzip(&mmdb)));
    s.set(
        "/x.zip",
        Reply::Body(b"PK\x03\x04 and more bytes here".to_vec()),
    );
    s.set("/good.csv.gz", Reply::Body(gzip(csv().as_bytes())));
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let mut cfg = config(dir.path(), Some(format!("{}/good.csv.gz", s.url)), true);
    g.tick(&cfg, NOW).await;
    assert_eq!(g.status(&cfg.map.geoip, NOW).state, State::Ready);
    let mut now = NOW + 40 * 86_400;
    for name in ["raw.mmdb", "gz.mmdb.gz", "x.zip"] {
        cfg.map.geoip.source_url = Some(SafeString::new(format!("{}/{name}", s.url)).unwrap());
        g.tick(&cfg, now).await;
        let st = g.status(&cfg.map.geoip, now);
        assert_eq!(
            st.last_error.as_deref(),
            Some("unsupported_format"),
            "{name}"
        );
        now += 100;
    }
    let h = hint("unsupported_format", &Limits::PRODUCTION, 2 << 30);
    assert!(h.contains("country-level CSV"), "{h}");
    let h = hint("too_large", &Limits::PRODUCTION, 32 << 20);
    assert!(
        h.contains("32 MiB") && h.contains("96 MiB") && h.contains("country-level"),
        "{h}"
    );
}

// ---------------------------------------------------------------------------------------------
// T26.9: every download goes to disk

fn service_free(src: &Source, free: &Arc<AtomicU64>) -> Arc<GeoIp> {
    Arc::new(GeoIp::new(
        Options {
            limits: Limits::TEST,
            extra_roots: vec![src.cert.clone()],
            free: Some(Arc::clone(free)),
            retry_pause: Duration::ZERO,
            idle: Duration::from_secs(30),
        },
        0,
    ))
}

fn geo_dir(dir: &Path) -> PathBuf {
    dir.join("geoip")
}

fn files_in(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// REQ: OBS-902 (T26.9) - a link that drops at half is resumed: the next request asks for the rest
/// (`Range` with the validator as `If-Range`), a `206` appends, the database is built from the
/// whole body, and the `.part` is gone.
#[tokio::test]
async fn obs_902_geoip_resume_after_a_dropped_link() {
    let s = source().await;
    let body = gzip(csv().as_bytes());
    s.set(
        "/db.csv.gz",
        Reply::resumable(body.clone(), Some(body.len() / 2)),
    );
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let cfg = config(dir.path(), Some(format!("{}/db.csv.gz", s.url)), true);
    g.tick(&cfg, NOW).await;
    let st = g.status(&cfg.map.geoip, NOW);
    assert_eq!(st.state, State::Ready, "{st:?}");
    assert_eq!(st.rows, 10);
    assert_eq!(s.hits.load(Ordering::SeqCst), 2, "one drop, one resume");
    let heads = s.heads.lock().unwrap().clone();
    assert!(
        !heads[0].contains("range:"),
        "the first ask is whole: {}",
        heads[0]
    );
    assert!(
        heads[1].contains("range: bytes=") && heads[1].contains("if-range: \"v1\""),
        "{}",
        heads[1]
    );
    // The resume asks from where the first answer was cut, not from 0.
    let asked: usize = heads[1]
        .split("range: bytes=")
        .nth(1)
        .and_then(|r| r.split('-').next())
        .and_then(|n| n.parse().ok())
        .unwrap();
    assert!(asked > 0 && asked < body.len(), "{asked}");
    let found = g
        .locate(&cfg.map.geoip, &[ip("8.8.8.8"), ip("2001:db8::7")])
        .unwrap();
    assert_eq!(found, vec![Some(*b"US"), Some(*b"NL")]);
    assert!(
        files_in(&geo_dir(dir.path()))
            .iter()
            .all(|f| f.starts_with(ttgeo::FILE)),
        "no .part is left: {:?}",
        files_in(&geo_dir(dir.path()))
    );
    assert!(!disk::part_path(&geo_dir(dir.path()), ttgeo::PART).exists());
}

/// REQ: OBS-902 (T26.9) - a download that the volume cannot take is refused before a byte is
/// written, as `no_space`, with the need and the free space in the words.
#[tokio::test]
async fn obs_902_geoip_refuses_without_space() {
    let s = source().await;
    let body = gzip(csv().as_bytes());
    s.set("/db.csv.gz", Reply::Body(body.clone()));
    let dir = tempfile::tempdir().unwrap();
    let free = Arc::new(AtomicU64::new(10 * 1024 * 1024));
    let g = service_free(&s, &free);
    let cfg = config(dir.path(), Some(format!("{}/db.csv.gz", s.url)), true);
    g.tick(&cfg, NOW).await;
    let st = g.status(&cfg.map.geoip, NOW);
    assert_eq!(st.state, State::Failed, "{st:?}");
    assert_eq!(st.last_error.as_deref(), Some("no_space"));
    let why = st.last_error_detail.unwrap();
    assert!(
        why.contains("needs 64.0 MiB") && why.contains("10.0 MiB is free"),
        "{why}"
    );
    assert_eq!(st.free_bytes, Some(10 * 1024 * 1024));
    assert!(
        !geo_dir(dir.path()).join(ttgeo::FILE).exists(),
        "nothing was installed"
    );
    // Nothing was written for it either: no body, no `.part` of any size.
    let part = disk::part_path(&geo_dir(dir.path()), ttgeo::PART);
    assert!(!part.exists() || part.metadata().unwrap().len() == 0);
    // Room is made: the next attempt goes through.
    free.store(10 * 1024 * 1024 * 1024, Ordering::SeqCst);
    g.request_update();
    g.tick(&cfg, NOW + 10).await;
    assert_eq!(g.status(&cfg.map.geoip, NOW).state, State::Ready);
}

/// REQ: OBS-902 (T26.9) - a file longer than `max_size` is refused as `too_large` with both
/// numbers, before a byte is written.
#[tokio::test]
async fn obs_902_geoip_refuses_above_max_size() {
    let s = source().await;
    let body = gzip(csv().as_bytes());
    s.set("/db.csv.gz", Reply::Body(body.clone()));
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let mut cfg = config(dir.path(), Some(format!("{}/db.csv.gz", s.url)), true);
    cfg.map.geoip.max_size = wrendns_config::ByteSize(100);
    g.tick(&cfg, NOW).await;
    let st = g.status(&cfg.map.geoip, NOW);
    assert_eq!(st.last_error.as_deref(), Some("too_large"), "{st:?}");
    let why = st.last_error_detail.unwrap();
    assert!(
        why.contains(&format!("{} B", body.len())) && why.contains("100 B"),
        "{why}"
    );
    assert!(!geo_dir(dir.path()).join(ttgeo::FILE).exists());
    assert!(!disk::part_path(&geo_dir(dir.path()), ttgeo::PART).exists());
}

/// REQ: OBS-902 (T26.9, ADR-1122 section 3) - on a volume shared with a full query log the country
/// update still goes through while 64 MiB plus its need are free; one byte less is refused as
/// `no_space` naming the query log, and the database in use is kept and answering.
#[tokio::test]
async fn obs_902_geoip_country_update_with_a_full_query_log() {
    let s = source().await;
    let body = gzip(csv().as_bytes());
    s.set("/db.csv.gz", Reply::Body(body.clone()));
    let dir = tempfile::tempdir().unwrap();
    let free = Arc::new(AtomicU64::new(u64::MAX / 2));
    let g = service_free(&s, &free);
    let cfg = config(dir.path(), Some(format!("{}/db.csv.gz", s.url)), true);
    g.tick(&cfg, NOW).await;
    let before = g.status(&cfg.map.geoip, NOW);
    assert_eq!(before.state, State::Ready);
    // The query log has the volume: its segments sit under the data directory.
    let qlog = dir.path().join("qlog");
    std::fs::create_dir_all(&qlog).unwrap();
    std::fs::write(qlog.join("seg-0001"), vec![0u8; 2 * 1024 * 1024]).unwrap();
    let total = disk::need(
        disk::Kind::Csv,
        body.len() as u64,
        before.size_bytes,
        None,
        None,
    )
    .total();
    assert!(
        total > 64 * 1024 * 1024 && total < 65 * 1024 * 1024,
        "64 MiB plus a small need: {total}"
    );
    free.store(total - 1, Ordering::SeqCst);
    g.request_update();
    g.tick(&cfg, NOW + 10).await;
    let st = g.status(&cfg.map.geoip, NOW + 10);
    assert_eq!(st.last_error.as_deref(), Some("no_space"), "{st:?}");
    assert!(
        st.last_error_detail
            .as_deref()
            .unwrap()
            .contains("the query log holds 2.0 MiB"),
        "{st:?}"
    );
    assert_eq!(st.state, State::Ready, "the database in use is kept");
    assert!(g.locate(&cfg.map.geoip, &[ip("8.8.8.8")]).is_ok());
    free.store(total, Ordering::SeqCst);
    g.request_update();
    g.tick(&cfg, NOW + 20).await;
    let st = g.status(&cfg.map.geoip, NOW + 20);
    assert!(st.last_error.is_none(), "{st:?}");
}

/// REQ: OBS-902 (T26.9) - a scheduled update goes ahead on its own only within 30 % of the last
/// download; a file of another size waits (`needs_download`) for an admin's Download, which takes
/// it. The database in use stays.
#[tokio::test]
async fn obs_902_geoip_scheduled_update_waits_for_a_big_change() {
    let s = source().await;
    s.set("/db.csv.gz", Reply::Body(gzip(csv().as_bytes())));
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let cfg = config(dir.path(), Some(format!("{}/db.csv.gz", s.url)), true);
    g.tick(&cfg, NOW).await;
    assert_eq!(g.status(&cfg.map.geoip, NOW).state, State::Ready);
    // A file five times as long.
    s.set(
        "/db.csv.gz",
        Reply::Body(vec![7u8; gzip(csv().as_bytes()).len() * 5]),
    );
    let later = NOW + 40 * 86_400;
    g.tick(&cfg, later).await;
    let st = g.status(&cfg.map.geoip, later);
    assert_eq!(st.last_error.as_deref(), Some("needs_download"), "{st:?}");
    assert!(st.last_error_detail.unwrap().contains("press Download"));
    assert_eq!(st.state, State::Ready);
    // Download takes it past the rule (the body is not a database, so it fails on that).
    g.request_update();
    g.tick(&cfg, later + 10).await;
    let st = g.status(&cfg.map.geoip, later + 10);
    assert_eq!(
        st.last_error.as_deref(),
        Some("unsupported_format"),
        "{st:?}"
    );
    assert!(!disk::part_path(&geo_dir(dir.path()), ttgeo::PART).exists());
}

/// REQ: OBS-902 (T26.9) - `keep_previous`: `never` leaves no `.prev` after an install, `always` and
/// `auto` (a small file) keep the old one.
#[tokio::test]
async fn obs_902_geoip_keep_previous_setting() {
    for (keep, has_prev) in [
        (wrendns_config::GeoipKeepPrevious::Never, false),
        (wrendns_config::GeoipKeepPrevious::Always, true),
        (wrendns_config::GeoipKeepPrevious::Auto, true),
    ] {
        let s = source().await;
        s.set("/db.csv.gz", Reply::Body(gzip(csv().as_bytes())));
        let dir = tempfile::tempdir().unwrap();
        let g = service(&s);
        let mut cfg = config(dir.path(), Some(format!("{}/db.csv.gz", s.url)), true);
        cfg.map.geoip.keep_previous = keep;
        g.tick(&cfg, NOW).await;
        g.request_update();
        g.tick(&cfg, NOW + 10).await;
        assert_eq!(g.status(&cfg.map.geoip, NOW).state, State::Ready);
        let prev = geo_dir(dir.path()).join(format!("{}.prev", ttgeo::FILE));
        assert_eq!(prev.exists(), has_prev, "{keep:?}");
    }
}

/// REQ: OBS-902 (T26.9) - `dir` moves the database: the files are written there, not under the data
/// directory.
#[tokio::test]
async fn obs_902_geoip_dir_setting() {
    let s = source().await;
    s.set("/db.csv.gz", Reply::Body(gzip(csv().as_bytes())));
    let data = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let g = service(&s);
    let mut cfg = config(data.path(), Some(format!("{}/db.csv.gz", s.url)), true);
    cfg.map.geoip.dir =
        Some(SafeString::new(elsewhere.path().to_string_lossy().into_owned()).unwrap());
    g.tick(&cfg, NOW).await;
    assert_eq!(g.status(&cfg.map.geoip, NOW).state, State::Ready);
    assert!(elsewhere.path().join(ttgeo::FILE).exists());
    assert!(!data.path().join("geoip").exists());
}

/// REQ: OBS-902 (T26.9) - a body that fails its checks leaves no `.part` behind to be resumed or
/// mistaken for a good one, and the digest pin is checked against the streamed hash.
#[tokio::test]
async fn obs_902_geoip_failed_checks_remove_the_part() {
    let s = source().await;
    let good = gzip(csv().as_bytes());
    let mut cut = good.clone();
    cut.truncate(good.len() - 6);
    s.set("/cut.csv.gz", Reply::Body(cut));
    s.set("/good.csv.gz", Reply::Body(good.clone()));
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let cfg = config(dir.path(), Some(format!("{}/cut.csv.gz", s.url)), true);
    g.tick(&cfg, NOW).await;
    assert_eq!(
        g.status(&cfg.map.geoip, NOW).last_error.as_deref(),
        Some("corrupt_download")
    );
    assert!(!disk::part_path(&geo_dir(dir.path()), ttgeo::PART).exists());
    // A pin that is wrong: refused; the right one: accepted.
    let mut cfg = config(dir.path(), Some(format!("{}/good.csv.gz", s.url)), true);
    cfg.map.geoip.sha256 = Some(SafeString::new("0".repeat(64)).unwrap());
    g.request_update();
    g.tick(&cfg, NOW + 10).await;
    assert_eq!(
        g.status(&cfg.map.geoip, NOW).last_error.as_deref(),
        Some("digest_mismatch")
    );
    let right = hex(ring::digest::digest(&ring::digest::SHA256, &good).as_ref());
    cfg.map.geoip.sha256 = Some(SafeString::new(right).unwrap());
    g.request_update();
    g.tick(&cfg, NOW + 20).await;
    assert_eq!(g.status(&cfg.map.geoip, NOW).state, State::Ready);
}

/// REQ: OBS-902, API-901 (T26.9) - "Check" asks for the size and nothing else: the announced
/// length, the need, the free space, and the refusals an install would meet; nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn obs_902_geoip_check_reports_size_and_space() {
    let s = source().await;
    let body = gzip(csv().as_bytes());
    s.set("/db.csv.gz", Reply::Body(body.clone()));
    let dir = tempfile::tempdir().unwrap();
    let free = Arc::new(AtomicU64::new(10 * 1024 * 1024 * 1024));
    let g = service_free(&s, &free);
    let mut cfg = config(dir.path(), Some(format!("{}/db.csv.gz", s.url)), true);
    let run = |g: Arc<GeoIp>, cfg: Config| async move {
        tokio::task::spawn_blocking(move || g.check(&cfg.map.geoip, NOW))
            .await
            .unwrap()
    };
    let c = run(Arc::clone(&g), cfg.clone()).await;
    assert!(c.ok, "{c:?}");
    assert_eq!(c.size, Some(body.len() as u64));
    assert_eq!(c.inflated_estimate, Some(body.len() as u64 * 8));
    assert_eq!(c.free, Some(10 * 1024 * 1024 * 1024));
    let need = c.need.unwrap();
    assert_eq!(need.min_free, 64 * 1024 * 1024);
    assert!(c.dir_writable);
    // Only the directory was made: no body, no part, no database.
    assert_eq!(files_in(&geo_dir(dir.path())), Vec::<String>::new());
    assert_eq!(s.hits.load(Ordering::SeqCst), 1);
    // No room.
    free.store(1024, Ordering::SeqCst);
    let c = run(Arc::clone(&g), cfg.clone()).await;
    assert!(!c.ok);
    assert_eq!(c.code.as_deref(), Some("no_space"));
    assert!(c.detail.unwrap().contains("1.0 KiB is free"));
    // Above max_size.
    free.store(10 * 1024 * 1024 * 1024, Ordering::SeqCst);
    cfg.map.geoip.max_size = wrendns_config::ByteSize(50);
    let c = run(Arc::clone(&g), cfg.clone()).await;
    assert_eq!(c.code.as_deref(), Some("too_large"));
    assert_eq!(c.size, Some(body.len() as u64));
    // A source that does not have the file.
    cfg.map.geoip.max_size = wrendns_config::ByteSize::gib(2);
    cfg.map.geoip.source_url = Some(SafeString::new(format!("{}/missing.csv.gz", s.url)).unwrap());
    let c = run(Arc::clone(&g), cfg).await;
    assert!(!c.ok);
    assert_eq!(c.code.as_deref(), Some("not_found"));
    assert_eq!(files_in(&geo_dir(dir.path())), Vec::<String>::new());
}

/// REQ: OBS-902 (T26.9) - the status carries the running download's bytes and the free space.
#[tokio::test]
async fn obs_902_geoip_status_carries_progress_and_space() {
    let s = source().await;
    let body = gzip(csv().as_bytes());
    s.set("/db.csv.gz", Reply::Body(body.clone()));
    let dir = tempfile::tempdir().unwrap();
    let free = Arc::new(AtomicU64::new(5 * 1024 * 1024 * 1024));
    let g = service_free(&s, &free);
    let cfg = config(dir.path(), Some(format!("{}/db.csv.gz", s.url)), true);
    g.tick(&cfg, NOW).await;
    let st = g.status(&cfg.map.geoip, NOW);
    assert_eq!(st.downloaded_bytes, body.len() as u64);
    assert_eq!(st.download_total_bytes, body.len() as u64);
    assert_eq!(st.free_bytes, Some(5 * 1024 * 1024 * 1024));
    let m = g.model(&cfg.map.geoip, NOW);
    assert!(m.free_checked);
    assert_eq!(m.free_bytes, Some(5 * 1024 * 1024 * 1024));
    assert_eq!(m.downloaded_bytes, body.len() as u64);
    // Off: no free-space figure is made.
    let off = config(dir.path(), None, false);
    assert_eq!(g.status(&off.map.geoip, NOW).free_bytes, None);
}

// ---------------------------------------------------------------------------------------------
// T26.9 review fixes: what a failed download leaves, and the resume paths

fn part_exists(dir: &Path) -> bool {
    disk::part_path(&geo_dir(dir), ttgeo::PART).exists()
}

fn no_part_files(dir: &Path) {
    let left: Vec<String> = files_in(&geo_dir(dir))
        .into_iter()
        .filter(|f| f.contains(".part"))
        .collect();
    assert!(left.is_empty(), "left behind: {left:?}");
}

/// REQ: OBS-902 (T26.9) - a chunked body with no length that grows past `max_size` is refused as
/// `too_large` and the bytes written so far are deleted, not kept for a resume.
#[tokio::test]
async fn obs_902_geoip_chunked_body_past_max_size_leaves_no_part() {
    let s = source().await;
    s.set(
        "/db.csv.gz",
        Reply::Chunked {
            body: vec![7u8; 512],
            repeat: 8,
            free: None,
        },
    );
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let mut cfg = config(dir.path(), Some(format!("{}/db.csv.gz", s.url)), true);
    cfg.map.geoip.max_size = wrendns_config::ByteSize(1024);
    g.tick(&cfg, NOW).await;
    let st = g.status(&cfg.map.geoip, NOW);
    assert_eq!(st.last_error.as_deref(), Some("too_large"), "{st:?}");
    no_part_files(dir.path());
}

/// REQ: OBS-902 (T26.9) - a body with no length is judged by the reserve as it arrives: when the
/// volume fills below it the download stops as `no_space` and the `.part` is deleted.
#[tokio::test]
async fn obs_902_geoip_chunked_body_is_stopped_by_the_reserve() {
    let s = source().await;
    let free = Arc::new(AtomicU64::new(u64::MAX / 2));
    s.set(
        "/db.csv.gz",
        Reply::Chunked {
            body: vec![7u8; 9 * 1024 * 1024],
            repeat: 2,
            free: Some((Arc::clone(&free), 0)),
        },
    );
    let dir = tempfile::tempdir().unwrap();
    let g = service_free(&s, &free);
    let cfg = config(dir.path(), Some(format!("{}/db.csv.gz", s.url)), true);
    g.tick(&cfg, NOW).await;
    let st = g.status(&cfg.map.geoip, NOW);
    assert_eq!(st.last_error.as_deref(), Some("no_space"), "{st:?}");
    no_part_files(dir.path());
}

/// REQ: OBS-902 (T26.9) - a `200` to a request with `Range` (the file changed) starts again from
/// nothing: the digest is reset (the pin of the whole file still matches) and the build succeeds.
#[tokio::test]
async fn obs_902_geoip_a_200_to_a_range_request_restarts_the_file() {
    let s = source().await;
    let body = gzip(csv().as_bytes());
    s.set(
        "/db.csv.gz",
        Reply::Resumable {
            body: body.clone(),
            drop_at: Some(body.len() / 2),
            dropped: Arc::default(),
            range: Rm::Ignore,
            step: None,
        },
    );
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let mut cfg = config(dir.path(), Some(format!("{}/db.csv.gz", s.url)), true);
    let pin = hex(ring::digest::digest(&ring::digest::SHA256, &body).as_ref());
    cfg.map.geoip.sha256 = Some(SafeString::new(pin).unwrap());
    g.tick(&cfg, NOW).await;
    let st = g.status(&cfg.map.geoip, NOW);
    assert_eq!(st.state, State::Ready, "{st:?}");
    assert_eq!(s.hits.load(Ordering::SeqCst), 2);
    assert!(s.heads.lock().unwrap()[1].contains("range: bytes="));
    no_part_files(dir.path());
}

/// REQ: OBS-902 (T26.9) - a `416` starts again once; a second `416` is an error and leaves no
/// `.part`.
#[tokio::test]
async fn obs_902_geoip_a_416_restarts_once() {
    let s = source().await;
    let body = gzip(csv().as_bytes());
    s.set(
        "/once.csv.gz",
        Reply::Resumable {
            body: body.clone(),
            drop_at: Some(body.len() / 2),
            dropped: Arc::default(),
            range: Rm::Gone,
            step: None,
        },
    );
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let cfg = config(dir.path(), Some(format!("{}/once.csv.gz", s.url)), true);
    g.tick(&cfg, NOW).await;
    assert_eq!(g.status(&cfg.map.geoip, NOW).state, State::Ready);
    assert_eq!(s.hits.load(Ordering::SeqCst), 3, "cut, 416, whole");
    no_part_files(dir.path());

    // Cut on every request: the second `416` ends it.
    s.hits.store(0, Ordering::SeqCst);
    s.set(
        "/twice.csv.gz",
        Reply::Resumable {
            body: body.clone(),
            drop_at: None,
            dropped: Arc::default(),
            range: Rm::Gone,
            step: Some(10),
        },
    );
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let cfg = config(dir.path(), Some(format!("{}/twice.csv.gz", s.url)), true);
    g.tick(&cfg, NOW).await;
    let st = g.status(&cfg.map.geoip, NOW);
    assert_eq!(st.state, State::Failed, "{st:?}");
    assert_eq!(s.hits.load(Ordering::SeqCst), 4, "cut, 416, cut, 416");
    no_part_files(dir.path());
}

/// REQ: OBS-902 (T26.9) - a `206` whose `Content-Range` does not start where asked is refused and
/// the `.part` is deleted.
#[tokio::test]
async fn obs_902_geoip_a_wrong_content_range_is_refused() {
    let s = source().await;
    let body = gzip(csv().as_bytes());
    s.set(
        "/db.csv.gz",
        Reply::Resumable {
            body: body.clone(),
            drop_at: Some(body.len() / 2),
            dropped: Arc::default(),
            range: Rm::Wrong,
            step: None,
        },
    );
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let cfg = config(dir.path(), Some(format!("{}/db.csv.gz", s.url)), true);
    g.tick(&cfg, NOW).await;
    let st = g.status(&cfg.map.geoip, NOW);
    assert_eq!(st.state, State::Failed, "{st:?}");
    assert_eq!(s.hits.load(Ordering::SeqCst), 2);
    no_part_files(dir.path());
}

/// REQ: OBS-902 (T26.9) - a link that drops on every request is resumed three times and then
/// given up: four requests, a failed status, and the bytes kept for the next try.
#[tokio::test]
async fn obs_902_geoip_the_resume_cap_holds() {
    let s = source().await;
    let body = gzip(csv().as_bytes());
    s.set(
        "/db.csv.gz",
        Reply::Resumable {
            body,
            drop_at: None,
            dropped: Arc::default(),
            range: Rm::Honour,
            step: Some(10),
        },
    );
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let cfg = config(dir.path(), Some(format!("{}/db.csv.gz", s.url)), true);
    g.tick(&cfg, NOW).await;
    let st = g.status(&cfg.map.geoip, NOW);
    assert_eq!(st.state, State::Failed, "{st:?}");
    assert_eq!(
        s.hits.load(Ordering::SeqCst),
        4,
        "one try and three resumes"
    );
    // A dropped link is what a later try can use: the bytes are kept (and only those).
    assert!(part_exists(dir.path()));
}

/// REQ: OBS-902 (T26.9) - a body that stalls ends at the idle limit as `timeout`; the bytes
/// that arrived are kept for a resume.
#[tokio::test]
async fn obs_902_geoip_a_stalled_body_times_out() {
    let s = source().await;
    s.set(
        "/db.csv.gz",
        Reply::Stall {
            body: gzip(csv().as_bytes()),
        },
    );
    let dir = tempfile::tempdir().unwrap();
    let g = Arc::new(GeoIp::new(
        Options {
            limits: Limits::TEST,
            extra_roots: vec![s.cert.clone()],
            free: None,
            retry_pause: Duration::ZERO,
            idle: Duration::from_millis(300),
        },
        0,
    ));
    let cfg = config(dir.path(), Some(format!("{}/db.csv.gz", s.url)), true);
    let t = Instant::now();
    g.tick(&cfg, NOW).await;
    assert!(t.elapsed() < Duration::from_secs(20));
    let st = g.status(&cfg.map.geoip, NOW);
    assert_eq!(st.last_error.as_deref(), Some("timeout"), "{st:?}");
    assert!(part_exists(dir.path()));
}

/// REQ: OBS-902 (T26.9) - the country source has a cap of its own (64 MiB), whatever `max_size`
/// says: a body that grows past it is refused as `too_large` and leaves no `.part`.
#[tokio::test]
async fn obs_902_geoip_the_country_file_has_its_own_cap() {
    let s = source().await;
    s.set(
        "/db.csv.gz",
        Reply::Chunked {
            body: vec![7u8; 1024 * 1024],
            repeat: 70,
            free: None,
        },
    );
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let mut cfg = config(dir.path(), Some(format!("{}/db.csv.gz", s.url)), true);
    cfg.map.geoip.max_size = wrendns_config::ByteSize(2 * 1024 * 1024 * 1024);
    g.tick(&cfg, NOW).await;
    let st = g.status(&cfg.map.geoip, NOW);
    assert_eq!(st.last_error.as_deref(), Some("too_large"), "{st:?}");
    assert!(st.downloaded_bytes <= 64 * 1024 * 1024, "{st:?}");
    no_part_files(dir.path());
}

/// REQ: OBS-902 (T26.9) - the last download's size survives a restart: a new service on the same
/// directory still holds a scheduled update that is far from it; a stray temporary record is
/// removed with the `.part`.
#[tokio::test]
async fn obs_902_geoip_the_last_size_survives_a_restart() {
    let s = source().await;
    s.set("/db.csv.gz", Reply::Body(gzip(csv().as_bytes())));
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path(), Some(format!("{}/db.csv.gz", s.url)), true);
    service(&s).tick(&cfg, NOW).await;
    s.set(
        "/db.csv.gz",
        Reply::Body(vec![7u8; gzip(csv().as_bytes()).len() * 5]),
    );
    let g = service(&s);
    let later = NOW + 40 * 86_400;
    g.tick(&cfg, later).await;
    let st = g.status(&cfg.map.geoip, later);
    assert_eq!(st.last_error.as_deref(), Some("needs_download"), "{st:?}");
    let stray = geo_dir(dir.path()).join("country.part.json.tmp");
    std::fs::write(&stray, b"{").unwrap();
    disk::remove_part(&geo_dir(dir.path()), ttgeo::PART);
    assert!(!stray.exists());
}
