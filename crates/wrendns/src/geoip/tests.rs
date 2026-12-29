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
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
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
    service_with(src, |_| {})
}

/// The service of `service`, with a change to its options.
fn service_with(src: &Source, change: impl FnOnce(&mut Options)) -> Arc<GeoIp> {
    let mut o = Options {
        limits: Limits::TEST,
        extra_roots: vec![src.cert.clone()],
        free: None,
        retry_pause: Duration::ZERO,
        idle: Duration::from_secs(30),
        edition_base: Some(format!("{}/", src.url)),
        ..Options::default()
    };
    change(&mut o);
    Arc::new(GeoIp::new(o, 0))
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
            edition_base: None,
            ..Options::default()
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
            edition_base: None,
            ..Options::default()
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

// ---------------------------------------------------------------------------------------------
// REQ: OBS-902, NFR-001, NFR-003 (T26.10) - the city and network owner editions

use super::mmdb::build::{self as mmb, V, map as vmap, s as vs};

const CITY_PATH: &str = "/dbip-city-lite-2026-11.mmdb.gz";
const OWNER_PATH: &str = "/dbip-asn-lite-2026-11.mmdb.gz";

/// A DB-IP-shaped city file the test writes: 28-bit records, an IPv6 tree.
fn city_file(epoch: u64) -> Vec<u8> {
    let rec = |cc: &str, city: &str| {
        vmap(vec![
            ("country", vmap(vec![("iso_code", vs(cc))])),
            ("city", vmap(vec![("names", vmap(vec![("en", vs(city))]))])),
            (
                "location",
                vmap(vec![
                    ("latitude", V::F64(37.4)),
                    ("longitude", V::F64(-122.0)),
                ]),
            ),
        ])
    };
    let mut sp = mmb::Spec::new(28, 6)
        .net("8.8.8.0", 24, rec("US", "Mountain View"))
        .net("2001:db8::", 32, rec("NL", "Amsterdam"));
    sp.database_type = "DBIP-City-Lite".to_owned();
    sp.build_epoch = epoch;
    mmb::build(&sp).unwrap()
}

/// A DB-IP-shaped network owner file: 24-bit records.
fn owner_file(epoch: u64) -> Vec<u8> {
    let mut sp = mmb::Spec::new(24, 6).net(
        "8.8.8.0",
        24,
        vmap(vec![
            ("autonomous_system_number", V::U32(15169)),
            ("autonomous_system_organization", vs("Example Org")),
        ]),
    );
    sp.database_type = "DBIP-ASN-Lite (compat=GeoLite2-ASN)".to_owned();
    sp.build_epoch = epoch;
    mmb::build(&sp).unwrap()
}

fn editions_config(dir: &Path, city: bool, owner: bool) -> Config {
    let mut c = config(dir, None, true);
    c.map.geoip.databases = wrendns_config::GeoipDatabases {
        country: false,
        city,
        network_owner: owner,
    };
    c.map.geoip.min_free = Some(wrendns_config::ByteSize(1));
    c
}

fn edition_of(g: &GeoIp, cfg: &Config, name: &str) -> wrendns_api::model::GeoipEditionStatus {
    g.edition_models(&cfg.map.geoip, NOW)
        .into_iter()
        .find(|e| e.edition == name)
        .unwrap()
}

fn served(s: &Source) {
    s.set(CITY_PATH, Reply::Body(gzip(&city_file(NOW - 1_000_000))));
    s.set(OWNER_PATH, Reply::Body(gzip(&owner_file(NOW - 1_000_000))));
}

/// REQ: OBS-902 (T26.10 AC 7's server side) - the city file is downloaded, inflated to disk,
/// checked, installed and looked up; the country file is not fetched while its switch is off, and
/// the world view's country comes from the city file.
#[tokio::test]
async fn obs_902_geoip_city_edition_installs_and_looks_up() {
    let s = source().await;
    served(&s);
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let cfg = editions_config(dir.path(), true, false);
    assert_eq!(edition_of(&g, &cfg, "city").state, "missing");
    g.tick(&cfg, NOW).await;
    assert_eq!(
        s.hits.load(Ordering::SeqCst),
        1,
        "one request, for the city file only"
    );
    let city = edition_of(&g, &cfg, "city");
    assert_eq!(city.state, "ready", "{city:?}");
    assert_eq!(city.database_type.as_deref(), Some("DBIP-City-Lite"));
    assert_eq!(city.record_size, Some(28));
    assert_eq!(city.source_month.as_deref(), Some("2026-11"));
    assert!(city.size_bytes > 40 && city.node_count.unwrap() > 1);
    assert!(city.attribution.contains("DB-IP"));
    // the file is in the directory under its own name, and nothing of the country file
    let files = files_in(&geo_dir(dir.path()));
    assert!(files.contains(&"city.mmdb".to_owned()), "{files:?}");
    assert!(
        !files
            .iter()
            .any(|f| f.contains("country") || f.contains(".part") || f.contains(".tmp")),
        "{files:?}"
    );
    assert_eq!(edition_of(&g, &cfg, "country").state, "off");
    assert_eq!(edition_of(&g, &cfg, "network_owner").state, "off");
    // a lookup
    let db = g.city_db().unwrap();
    let r = db
        .lookup(ip("8.8.8.8"), &mut super::mmdb::Pages::new())
        .unwrap()
        .unwrap();
    assert_eq!(
        (r.country, r.city.as_deref()),
        (Some(*b"US"), Some("Mountain View"))
    );
    // the country answer of the world view
    let found = g
        .locate(
            &cfg.map.geoip,
            &[ip("8.8.8.8"), ip("2001:db8::1"), ip("10.0.0.1")],
        )
        .unwrap();
    assert_eq!(found, vec![Some(*b"US"), Some(*b"NL"), None]);
    // not fetched again within the month
    g.tick(&cfg, NOW + 86_400).await;
    g.tick(&cfg, NOW + 3 * 86_400).await;
    assert_eq!(s.hits.load(Ordering::SeqCst), 1);
}

/// REQ: OBS-902 (T26.10) - the network owner file, 24-bit records, beside the city file; each is
/// its own file and its own status.
#[tokio::test]
async fn obs_902_geoip_network_owner_edition_installs_beside_the_city_file() {
    let s = source().await;
    served(&s);
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let cfg = editions_config(dir.path(), true, true);
    g.tick(&cfg, NOW).await;
    assert_eq!(s.hits.load(Ordering::SeqCst), 2);
    let owner = edition_of(&g, &cfg, "network_owner");
    assert_eq!(owner.state, "ready", "{owner:?}");
    assert_eq!(owner.record_size, Some(24));
    assert_eq!(edition_of(&g, &cfg, "city").state, "ready");
    let files = files_in(&geo_dir(dir.path()));
    assert!(
        files.contains(&"city.mmdb".to_owned()) && files.contains(&"network_owner.mmdb".to_owned()),
        "{files:?}"
    );
    let r = g
        .owner_db()
        .unwrap()
        .lookup(ip("8.8.8.8"), &mut super::mmdb::Pages::new())
        .unwrap()
        .unwrap();
    assert_eq!(
        (r.asn, r.owner.as_deref()),
        (Some(15169), Some("Example Org"))
    );
}

/// REQ: OBS-902, NFR-003 (T26.10 AC 2) - a file that fails a check never replaces the one in use:
/// a damaged tree, a bad marker, a file that is not gzip.
#[tokio::test]
async fn obs_902_geoip_edition_keeps_the_old_file_when_the_new_one_is_bad() {
    let s = source().await;
    served(&s);
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let cfg = editions_config(dir.path(), true, false);
    g.tick(&cfg, NOW).await;
    assert_eq!(edition_of(&g, &cfg, "city").state, "ready");
    let before = std::fs::read(geo_dir(dir.path()).join("city.mmdb")).unwrap();
    let next = NOW + 40 * 86_400; // 2026-12-28
    let city = city_file(next - 1_000_000);
    // a record that points past the data section
    let mut bad_tree = city.clone();
    let tree_len = {
        let db = super::mmdb::Mmdb::open(Box::new(city.clone()), u64::MAX).unwrap();
        usize::try_from(u64::from(db.meta.node_count) * 7).unwrap()
    };
    for b in &mut bad_tree[tree_len - 7..tree_len] {
        *b = 0xff;
    }
    let mut no_marker = city.clone();
    let at = no_marker
        .windows(super::mmdb::MARKER.len())
        .rposition(|w| w == super::mmdb::MARKER)
        .unwrap();
    no_marker[at + 4] ^= 0xff;
    for (bytes, code) in [
        (gzip(&bad_tree), "mmdb_bad_pointer"),
        (gzip(&no_marker), "mmdb_no_marker"),
        (city.clone(), "unsupported_format"),
    ] {
        s.set("/dbip-city-lite-2026-12.mmdb.gz", Reply::Body(bytes));
        // each try is a manual one (the backoff of the last would hold a scheduled one)
        assert!(g.update_for(super::editions::EditionId::City));
        g.tick(&cfg, next).await;
        let st = edition_of(&g, &cfg, "city");
        assert_eq!(st.state, "ready", "the old database is kept: {st:?}");
        assert_eq!(st.last_error.as_deref(), Some(code), "{st:?}");
        assert_eq!(
            std::fs::read(geo_dir(dir.path()).join("city.mmdb")).unwrap(),
            before
        );
        let files = files_in(&geo_dir(dir.path()));
        assert!(
            !files
                .iter()
                .any(|f| f.contains(".tmp") || f.contains(".part")),
            "{files:?}"
        );
    }
    // a good one then replaces it and the old one is kept as `.prev`
    s.set("/dbip-city-lite-2026-12.mmdb.gz", Reply::Body(gzip(&city)));
    assert!(g.update_for(super::editions::EditionId::City));
    g.tick(&cfg, next).await;
    let st = edition_of(&g, &cfg, "city");
    assert_eq!(
        (st.state.as_str(), st.last_error.as_deref()),
        ("ready", None),
        "{st:?}"
    );
    assert_eq!(st.source_month.as_deref(), Some("2026-12"));
    let files = files_in(&geo_dir(dir.path()));
    assert!(files.contains(&"city.mmdb.prev".to_owned()), "{files:?}");
}

/// REQ: OBS-902 (T26.10) - Delete removes an edition's files and nothing is fetched again until
/// an admin asks; switching an edition off drops its handle, and on again opens the file with no
/// request.
#[tokio::test]
async fn obs_902_geoip_edition_delete_and_the_switch() {
    let s = source().await;
    served(&s);
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let mut cfg = editions_config(dir.path(), true, true);
    g.tick(&cfg, NOW).await;
    assert_eq!(s.hits.load(Ordering::SeqCst), 2);
    // off: the handle goes, the file stays
    cfg.map.geoip.databases.city = false;
    g.tick(&cfg, NOW + 10).await;
    assert!(g.city_db().is_none());
    assert_eq!(edition_of(&g, &cfg, "city").state, "off");
    assert!(geo_dir(dir.path()).join("city.mmdb").exists());
    // on again: opened from disk, no request
    cfg.map.geoip.databases.city = true;
    g.tick(&cfg, NOW + 20).await;
    assert!(g.city_db().is_some());
    assert_eq!(s.hits.load(Ordering::SeqCst), 2);
    // delete the city file: its files go, the owner file stays, and nothing is fetched
    g.delete_for(super::editions::EditionId::City).unwrap();
    assert!(g.city_db().is_none());
    let files = files_in(&geo_dir(dir.path()));
    assert!(!files.iter().any(|f| f.starts_with("city")), "{files:?}");
    assert!(files.contains(&"network_owner.mmdb".to_owned()));
    g.tick(&cfg, NOW + 2 * 86_400).await;
    assert_eq!(
        s.hits.load(Ordering::SeqCst),
        2,
        "a deleted file is not fetched again"
    );
    assert_eq!(edition_of(&g, &cfg, "city").state, "missing");
    // an admin's Update now fetches it again
    assert!(g.update_for(super::editions::EditionId::City));
    g.tick(&cfg, NOW + 3 * 86_400).await;
    assert_eq!(edition_of(&g, &cfg, "city").state, "ready");
    assert_eq!(s.hits.load(Ordering::SeqCst), 3);
}

/// REQ: OBS-902, API-901 (T26.10) - Check for an edition: the announced size and the need, with
/// the 3 times estimate of a MaxMind-format file, and nothing written.
#[tokio::test]
async fn obs_902_geoip_edition_check_reports_the_size() {
    let s = source().await;
    served(&s);
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let cfg = editions_config(dir.path(), true, false);
    g.tick(&cfg, NOW).await; // sets the directory
    let before = files_in(&geo_dir(dir.path()));
    let check = |g: Arc<GeoIp>, cfg: Config| async move {
        tokio::task::spawn_blocking(move || {
            g.check_for(
                super::editions::EditionId::NetworkOwner,
                &cfg.map.geoip,
                NOW,
            )
        })
        .await
        .unwrap()
    };
    let c = check(Arc::clone(&g), cfg.clone()).await;
    assert!(c.ok, "{c:?}");
    assert!(c.url.unwrap().ends_with(OWNER_PATH));
    let size = c.size.unwrap();
    assert_eq!(c.inflated_estimate, Some(size * 3));
    assert_eq!(
        files_in(&geo_dir(dir.path())),
        before,
        "nothing was written"
    );
    // above max_size: refused with both numbers
    let mut cfg2 = cfg.clone();
    cfg2.map.geoip.max_size = wrendns_config::ByteSize(size - 1);
    let c = check(Arc::clone(&g), cfg2).await;
    assert_eq!(c.code.as_deref(), Some("too_large"), "{c:?}");
}

/// REQ: OBS-902 (T26.10) - an edition that is switched off is never requested, and the status
/// says so.
#[tokio::test]
async fn obs_902_geoip_editions_off_make_no_request() {
    let s = source().await;
    served(&s);
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let mut cfg = editions_config(dir.path(), false, false);
    cfg.map.geoip.databases.country = true;
    cfg.map.geoip.source_url = Some(SafeString::new(format!("{}/db.csv.gz", s.url)).unwrap());
    s.set("/db.csv.gz", Reply::Body(gzip(csv().as_bytes())));
    g.tick(&cfg, NOW).await;
    assert_eq!(s.hits.load(Ordering::SeqCst), 1, "only the country file");
    let all = g.edition_models(&cfg.map.geoip, NOW);
    assert_eq!(
        all.iter()
            .map(|e| (e.edition.as_str(), e.state.as_str()))
            .collect::<Vec<_>>(),
        vec![
            ("country", "ready"),
            ("city", "off"),
            ("network_owner", "off")
        ]
    );
}

/// REQ: OBS-902 (T26.10) - an edition that was deleted, switched off and on again is fetched again
/// (the delete's hold ends with the switch).
#[tokio::test]
async fn obs_902_geoip_edition_deleted_then_switched_off_and_on_is_fetched_again() {
    let s = source().await;
    served(&s);
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let mut cfg = editions_config(dir.path(), true, false);
    g.tick(&cfg, NOW).await;
    assert_eq!(s.hits.load(Ordering::SeqCst), 1);
    g.delete_for(super::editions::EditionId::City).unwrap();
    cfg.map.geoip.databases.city = false;
    g.tick(&cfg, NOW + 10).await;
    cfg.map.geoip.databases.city = true;
    g.tick(&cfg, NOW + 20).await;
    assert_eq!(s.hits.load(Ordering::SeqCst), 2, "fetched again");
    assert_eq!(edition_of(&g, &cfg, "city").state, "ready");
}

// ---------------------------------------------------------------------------------------------
// REQ: OBS-902, NFR-001 (T26.10 AC 5) - a synthetic file of up to 4 GiB, installed and looked up

/// A gzip file written as a stream, so a 4 GiB body is never on the heap.
struct GzStream<W: std::io::Write> {
    out: W,
    comp: Box<miniz_oxide::deflate::core::CompressorOxide>,
    crc: ttgeo::Crc,
    len: u32,
    buf: Vec<u8>,
}

impl<W: std::io::Write> GzStream<W> {
    fn new(mut out: W) -> Self {
        use miniz_oxide::deflate::core::{CompressorOxide, create_comp_flags_from_zip_params};
        out.write_all(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff])
            .unwrap();
        // a negative window: raw deflate, no zlib header
        let flags = create_comp_flags_from_zip_params(1, -15, 0);
        Self {
            out,
            comp: Box::new(CompressorOxide::new(flags)),
            crc: ttgeo::Crc::new(),
            len: 0,
            buf: vec![0u8; 256 * 1024],
        }
    }

    fn push(&mut self, mut data: &[u8], last: bool) {
        use miniz_oxide::deflate::core::{TDEFLFlush, TDEFLStatus, compress};
        self.crc.update(data);
        self.len = self
            .len
            .wrapping_add(u32::try_from(data.len() % (1 << 32)).unwrap());
        let flush = if last {
            TDEFLFlush::Finish
        } else {
            TDEFLFlush::None
        };
        loop {
            let (status, read, wrote) = compress(&mut self.comp, data, &mut self.buf, flush);
            self.out.write_all(&self.buf[..wrote]).unwrap();
            data = &data[read..];
            match status {
                TDEFLStatus::Done => break,
                TDEFLStatus::Okay if data.is_empty() && !last => break,
                TDEFLStatus::Okay => {}
                _ => panic!("deflate failed"),
            }
        }
    }

    fn finish(mut self) -> W {
        self.push(&[], true);
        self.out
            .write_all(&self.crc.finish().to_le_bytes())
            .unwrap();
        self.out.write_all(&self.len.to_le_bytes()).unwrap();
        self.out
    }
}

/// Peak resident memory of this process, in KiB (Linux).
fn peak_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("VmHWM:"))
                .and_then(|v| v.split_whitespace().next().map(str::to_owned))
        })
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

/// Puts `file` gzipped as the `.part` of `id` and installs it.
fn install_bytes(
    dir: &Path,
    id: super::editions::EditionId,
    file: &[u8],
    stop: Option<&dyn Fn() -> bool>,
) -> Result<super::mmdb::Mmdb, String> {
    let geo = geo_dir(dir);
    std::fs::create_dir_all(&geo).unwrap();
    std::fs::write(disk::part_path(&geo, id.word()), gzip(file)).unwrap();
    super::editions::install_mmdb(&super::editions::Install {
        dir: &geo,
        id,
        max_size: 1 << 30,
        rate: 1 << 30,
        isize: None,
        keep: false,
        stop,
    })
}

/// REQ: OBS-902 (T26.10) - a file of another kind, or a valid tree over garbage records, is
/// refused at install and the database in use stays; a delete during the tree pass ends it.
#[test]
fn obs_902_geoip_install_checks_the_kind_and_the_records() {
    use super::editions::EditionId::{City, NetworkOwner};
    let dir = tempfile::tempdir().unwrap();
    // an ASN file under the city name
    assert_eq!(
        install_bytes(dir.path(), City, &owner_file(NOW), None).err(),
        Some("mmdb_bad_metadata".to_owned())
    );
    // a city file under the ASN name
    assert_eq!(
        install_bytes(dir.path(), NetworkOwner, &city_file(NOW), None).err(),
        Some("mmdb_bad_metadata".to_owned())
    );
    // a good tree over a data section whose first record is garbage
    let mut sp = mmb::Spec::new(24, 6).at("8.8.8.0", 24, 0);
    sp.database_type = "DBIP-City-Lite".to_owned();
    sp.data_prefix = vec![0xff; 8];
    let bad = mmb::build(&sp).unwrap();
    assert!(super::mmdb::Mmdb::open(Box::new(bad.clone()), u64::MAX).is_ok());
    assert!(
        install_bytes(dir.path(), City, &bad, None).is_err(),
        "the records are decoded at install"
    );
    let geo = geo_dir(dir.path());
    assert!(!geo.join("city.mmdb").exists());
    assert!(!geo.join("city.mmdb.tmp").exists(), "the .tmp is removed");
    // a stop during the tree pass
    let stopped = install_bytes(dir.path(), City, &city_file(NOW), Some(&|| true));
    assert_eq!(stopped.err(), Some("budget".to_owned()));
    assert!(!geo.join("city.mmdb").exists());
    // and the good one installs, and the handle returned is the file in place
    let db = install_bytes(dir.path(), City, &city_file(NOW), Some(&|| false)).unwrap();
    assert!(geo.join("city.mmdb").exists());
    let r = db
        .lookup("8.8.8.8".parse().unwrap(), &mut super::mmdb::Pages::new())
        .unwrap()
        .unwrap();
    assert_eq!(r.country, Some(*b"US"));
}

/// REQ: OBS-902, OBS-003 (T26.10, T26.12) - when the request's time runs out, the loop stops at the
/// first address that needed a read and the answer says it is partial; with time, the same
/// addresses are all placed.
#[tokio::test]
async fn obs_902_geoip_world_lookup_stops_at_the_budget() {
    let s = source().await;
    served(&s);
    let dir = tempfile::tempdir().unwrap();
    let cfg = editions_config(dir.path(), true, false);
    let ips: Vec<IpAddr> = ["8.8.8.8", "2001:db8::1", "8.8.8.9"]
        .iter()
        .map(|a| a.parse().unwrap())
        .collect();
    let g = service(&s);
    g.tick(&cfg, NOW).await;
    let p = g.place(&cfg.map.geoip, &ips).unwrap();
    assert!(!p.cut);
    let ccs: Vec<Option<[u8; 2]>> = p
        .places
        .iter()
        .map(|x| x.as_ref().and_then(|x| x.country))
        .collect();
    assert_eq!(ccs, vec![Some(*b"US"), Some(*b"NL"), Some(*b"US")]);
    // The same files with no time to read: nothing is placed and the answer says so.
    let short = service_with(&s, |o| o.locate_budget = Duration::ZERO);
    short.tick(&cfg, NOW).await;
    let p = short.place(&cfg.map.geoip, &ips).unwrap();
    assert!(p.cut);
    assert!(p.places.iter().all(Option::is_none), "{p:?}");
}

/// The install of a real DB-IP file, from its gzip: `WRENDNS_MMDB_REAL_GZ=<path>` and
/// `WRENDNS_MMDB_REAL_EDITION=city|network_owner`. Prints the time and the peak resident memory
/// (Linux). The providers' files are never kept in the repository, so this is run by hand.
#[test]
#[ignore = "needs a real gzip database; WRENDNS_MMDB_REAL_GZ=<path>"]
fn obs_902_mmdb_real_install() {
    let Some(gz) = std::env::var_os("WRENDNS_MMDB_REAL_GZ") else {
        return;
    };
    let id = if std::env::var("WRENDNS_MMDB_REAL_EDITION").is_ok_and(|e| e == "network_owner") {
        super::editions::EditionId::NetworkOwner
    } else {
        super::editions::EditionId::City
    };
    let dir = tempfile::tempdir().unwrap();
    let geo = geo_dir(dir.path());
    std::fs::create_dir_all(&geo).unwrap();
    std::fs::copy(&gz, disk::part_path(&geo, id.word())).unwrap();
    let (before, t) = (peak_kib(), Instant::now());
    let db = super::editions::install_mmdb(&super::editions::Install {
        dir: &geo,
        id,
        max_size: 4 * 1024 * 1024 * 1024,
        rate: 1 << 30,
        isize: None,
        keep: false,
        stop: None,
    })
    .unwrap();
    println!(
        "REAL {} install_ms={} file_bytes={} nodes={} record_size={} peak_kib_before={before} after={}",
        id.word(),
        t.elapsed().as_millis(),
        db.size(),
        db.meta.node_count,
        db.meta.record_size,
        peak_kib()
    );
}

/// The nightly run (`M26_SYNTH_MIB`, default 256; the nightly job sets 4095): a synthetic city file
/// of that many MiB (a real tree and records in front, zero bytes in the data section) is
/// installed from its gzip `.part` (inflated to disk, the tree read once, swapped in), then looked
/// up cold and warm. Time and peak resident memory are printed; the peak must not follow the file.
#[test]
#[ignore = "writes a file as big as M26_SYNTH_MIB: run by hand and by the nightly job"]
#[allow(clippy::too_many_lines)] // one run: build, install, look up, report
fn obs_902_mmdb_synthetic_install() {
    use super::mmdb::build as mb;
    let mib: u64 = std::env::var("M26_SYNTH_MIB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(256);
    let dir = tempfile::tempdir().unwrap();
    let geo = geo_dir(dir.path());
    std::fs::create_dir_all(&geo).unwrap();
    // The file: 100,000 /24 networks (a tree of a few MiB with 32-bit records), the records, then
    // zeros up to the size asked, then the metadata.
    let mut sp = mb::Spec::new(32, 6);
    for i in 0..100_000u32 {
        sp.nets.push((
            IpAddr::from([
                i.to_be_bytes()[1] + 1,
                i.to_be_bytes()[2],
                i.to_be_bytes()[3],
                0,
            ]),
            24,
            mb::Rec::Val(mb::map(vec![(
                "country",
                mb::map(vec![("iso_code", mb::s("NL"))]),
            )])),
        ));
    }
    sp.database_type = "Synthetic-City".to_owned();
    let (tree, data, nc) = mb::parts(&sp).unwrap();
    let meta = mb::metadata(&sp, nc);
    let mut tail = super::mmdb::MARKER.to_vec();
    mb::encode(&meta, &mut tail);
    let used = (tree.len() + data.len() + tail.len() + 16) as u64;
    let pad = (mib * 1024 * 1024).saturating_sub(used);
    let part = disk::part_path(&geo, "city");
    let mut gz = GzStream::new(std::io::BufWriter::new(
        std::fs::File::create(&part).unwrap(),
    ));
    gz.push(&tree, false);
    gz.push(&[0u8; 16], false);
    gz.push(&data, false);
    let zeros = vec![0u8; 1024 * 1024];
    let mut left = pad;
    while left > 0 {
        let n = usize::try_from(left.min(zeros.len() as u64)).unwrap();
        gz.push(&zeros[..n], false);
        left -= n as u64;
    }
    gz.push(&tail, false);
    gz.finish().into_inner().unwrap().sync_all().unwrap();
    let gz_len = std::fs::metadata(&part).unwrap().len();

    let before = peak_kib();
    let t = Instant::now();
    let db = super::editions::install_mmdb(&super::editions::Install {
        dir: &geo,
        id: super::editions::EditionId::City,
        max_size: 4 * 1024 * 1024 * 1024,
        rate: 1 << 30,
        isize: None,
        keep: false,
        stop: None,
    })
    .unwrap();
    let install = t.elapsed();
    let after_install = peak_kib();
    let size = std::fs::metadata(geo.join("city.mmdb")).unwrap().len();
    assert!(size >= mib * 1024 * 1024 - 64, "{size}");
    // Cold lookups: a new page set for each, as a request has.
    let probes: Vec<IpAddr> = (0..2_000u32)
        .map(|i| {
            IpAddr::from([
                (i * 37 % 150).to_be_bytes()[3] + 1,
                (i % 256).to_be_bytes()[3],
                (i * 7 % 256).to_be_bytes()[3],
                9,
            ])
        })
        .collect();
    let t = Instant::now();
    let mut found = 0;
    for ip in &probes {
        if db
            .lookup(*ip, &mut super::mmdb::Pages::new())
            .unwrap()
            .is_some()
        {
            found += 1;
        }
    }
    let cold = t.elapsed();
    let t = Instant::now();
    for ip in &probes {
        let _ = db.lookup(*ip, &mut super::mmdb::Pages::new());
    }
    let warm = t.elapsed();
    let after_lookup = peak_kib();
    println!(
        "SYNTH mib={mib} gz_bytes={gz_len} file_bytes={size} nodes={} install_ms={} lookups=2000 found={found} cold_ms={} warm_ms={} peak_kib_before={before} after_install={after_install} after_lookup={after_lookup}",
        db.meta.node_count,
        install.as_millis(),
        cold.as_millis(),
        warm.as_millis()
    );
    assert!(found > 0);
    // The peak resident memory does not follow the file: a few MiB for the tree pass's buffer and
    // the pages this process touched, never the file's size.
    assert!(
        after_lookup <= before + 24 * 1024,
        "peak {before} KiB before, {after_lookup} KiB after a {mib} MiB install"
    );
    assert!(!geo.join("city.mmdb.tmp").exists());
}

// ---------------------------------------------------------------------------------------------
// REQ: OBS-902, OPS-014, API-901 (T26.11) - MaxMind, custom URL, placed files, streamed uploads

fn mm_country_file(epoch: u64) -> Vec<u8> {
    let mut sp = mmb::Spec::new(24, 6)
        .net(
            "8.8.8.0",
            24,
            vmap(vec![("country", vmap(vec![("iso_code", vs("US"))]))]),
        )
        .net(
            "2001:db8::",
            32,
            vmap(vec![("country", vmap(vec![("iso_code", vs("NL"))]))]),
        );
    sp.database_type = "GeoLite2-Country".to_owned();
    sp.build_epoch = epoch;
    mmb::build(&sp).unwrap()
}

fn sha256_hex(data: &[u8]) -> String {
    use std::fmt::Write as _;
    let d = ring::digest::digest(&ring::digest::SHA256, data);
    d.as_ref().iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// REQ: OBS-902, NFR-001 (T26.11 AC 3) - streamed upload accepts plain `.mmdb`, `.mmdb.gz`, and
/// `.tar.gz`, rejects oversize (announced or streamed) and corrupt payloads, leaves no
/// `.upload.part`, and keeps the previous live database answering lookups.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn obs_902_geoip_upload_is_streamed_and_bounded() {
    let s = source().await;
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let mut cfg = editions_config(dir.path(), true, false);
    cfg.map.geoip.databases.country = true;
    let city_bytes = city_file(NOW - 10_000);
    let country_bytes = mm_country_file(NOW - 10_000);

    // 1. Plain `.mmdb` upload for city.
    let mut up = g
        .begin_upload(
            super::editions::EditionId::City,
            &cfg.map.geoip,
            dir.path(),
            Some(city_bytes.len() as u64),
            NOW,
        )
        .unwrap();
    for chunk in city_bytes.chunks(128) {
        up.chunk(chunk).unwrap();
    }
    let st = up.finish().unwrap();
    assert_eq!(
        st.editions
            .iter()
            .find(|e| e.edition == "city")
            .unwrap()
            .state,
        "ready"
    );
    assert!(!geo_dir(dir.path()).join("city.upload.part").exists());
    let placed = g.place(&cfg.map.geoip, &[ip("8.8.8.8")]).unwrap();
    assert_eq!(
        placed.places[0].as_ref().unwrap().city.as_deref(),
        Some("Mountain View")
    );

    // 2. Oversize announced -> BodyTooLarge, live city intact.
    let mut small_cfg = cfg.clone();
    small_cfg.map.geoip.max_size = wrendns_config::ByteSize(100);
    let err = g
        .begin_upload(
            super::editions::EditionId::City,
            &small_cfg.map.geoip,
            dir.path(),
            Some(101),
            NOW,
        )
        .err()
        .unwrap();
    assert_eq!(err.code, wrendns_api::problem::Code::BodyTooLarge);
    assert!(!geo_dir(dir.path()).join("city.upload.part").exists());

    // 3. Oversize streamed without announced length -> BodyTooLarge, live city intact.
    let mut up = g
        .begin_upload(
            super::editions::EditionId::City,
            &small_cfg.map.geoip,
            dir.path(),
            None,
            NOW,
        )
        .unwrap();
    let err = up.chunk(&[0u8; 101]).unwrap_err();
    assert_eq!(err.code, wrendns_api::problem::Code::BodyTooLarge);
    drop(up);
    assert!(!geo_dir(dir.path()).join("city.upload.part").exists());

    // 4. Corrupt MMDB -> Invalid, live city still serves Mountain View.
    let mut up = g
        .begin_upload(
            super::editions::EditionId::City,
            &cfg.map.geoip,
            dir.path(),
            None,
            NOW,
        )
        .unwrap();
    up.chunk(b"definitely not an mmdb").unwrap();
    let err = up.finish().unwrap_err();
    assert_eq!(err.code, wrendns_api::problem::Code::InvalidParameter);
    assert!(!geo_dir(dir.path()).join("city.upload.part").exists());
    let placed = g.place(&cfg.map.geoip, &[ip("8.8.8.8")]).unwrap();
    assert_eq!(
        placed.places[0].as_ref().unwrap().city.as_deref(),
        Some("Mountain View")
    );

    // 5. `.mmdb.gz` upload for city.
    let gz_city = gzip(&city_bytes);
    let mut up = g
        .begin_upload(
            super::editions::EditionId::City,
            &cfg.map.geoip,
            dir.path(),
            Some(gz_city.len() as u64),
            NOW,
        )
        .unwrap();
    up.chunk(&gz_city).unwrap();
    up.finish().unwrap();

    // 6. `.tar.gz` upload for country (suppressed under dbip_lite so tick won't overwrite it).
    let tar_country = super::tar::tests::make_tar_gz(&[(
        "GeoLite2-Country_20261222/GeoLite2-Country.mmdb",
        b'0',
        "",
        &country_bytes,
    )]);
    let mut up = g
        .begin_upload(
            super::editions::EditionId::Country,
            &cfg.map.geoip,
            dir.path(),
            Some(tar_country.len() as u64),
            NOW,
        )
        .unwrap();
    up.chunk(&tar_country).unwrap();
    up.finish().unwrap();
    let placed = g.place(&cfg.map.geoip, &[ip("2001:db8::1")]).unwrap();
    assert_eq!(placed.places[0].as_ref().unwrap().country, Some(*b"NL"));
    assert!(!geo_dir(dir.path()).join("country.upload.part").exists());
}

/// REQ: OBS-902, OPS-014 (T26.11 AC 4) - a locked secret store stops `MaxMind` check/download with
/// `secrets_locked`, makes zero HTTP requests, and leaves an existing live database untouched.
#[tokio::test]
async fn obs_902_geoip_locked_store_stops_licensed_downloads() {
    let s = source().await;
    let dir = tempfile::tempdir().unwrap();
    let g = service_with(&s, |o| {
        o.maxmind_base = Some(format!("{}/maxmind/", s.url));
    });
    let mut cfg = editions_config(dir.path(), true, false);
    cfg.node.secrets_key_file = SafeString::new("/nonexistent/wrendns/secrets.key").unwrap();
    cfg.map.geoip.provider = wrendns_config::GeoipProvider::Maxmind;
    cfg.map.geoip.account_id = Some(SafeString::new("123456").unwrap());
    cfg.map.geoip.license_key_ref = Some(SafeString::new("geoip.maxmind.license-key").unwrap());

    let store = Arc::new(crate::secrets::SecretStore::with_env(
        &cfg,
        Arc::new(|_| None),
        false,
        false,
    ));
    g.set_secrets(store);
    // Pre-load a live database to verify it remains unaffected.
    g.load_for_test(super::editions::EditionId::City, city_file(NOW - 10_000));

    let chk = g.check_for(super::editions::EditionId::City, &cfg.map.geoip, NOW);
    assert!(!chk.ok);
    assert_eq!(chk.code.as_deref(), Some("secrets_locked"));

    assert!(g.update_for_config(super::editions::EditionId::City, &cfg.map.geoip));
    g.tick(&cfg, NOW).await;
    assert_eq!(
        s.hits.load(Ordering::SeqCst),
        0,
        "no HTTP request when locked"
    );
    let city = edition_of(&g, &cfg, "city");
    assert_eq!(city.last_error.as_deref(), Some("secrets_locked"));
    assert_eq!(city.state, "ready", "existing DB stays live");
    let placed = g.place(&cfg.map.geoip, &[ip("8.8.8.8")]).unwrap();
    assert_eq!(
        placed.places[0].as_ref().unwrap().city.as_deref(),
        Some("Mountain View")
    );
}

/// REQ: OBS-902, OPS-014 (T26.11) - `MaxMind` downloads verify `.sha256`, map 401/429 to
/// `auth_failed`/`rate_limited`, display `MaxMind` attribution, and delete `.prev` after 7 days
/// even when `keep_previous = Always`.
#[tokio::test]
async fn obs_902_geoip_maxmind_downloads_verifies_sha256_and_deletes_prev_after_7_days() {
    let s = source().await;
    let dir = tempfile::tempdir().unwrap();
    let g = service_with(&s, |o| {
        o.maxmind_base = Some(format!("{}/maxmind/", s.url));
    });
    let mut cfg = editions_config(dir.path(), true, false);
    cfg.map.geoip.provider = wrendns_config::GeoipProvider::Maxmind;
    cfg.map.geoip.account_id = Some(SafeString::new("123456").unwrap());
    cfg.map.geoip.license_key_ref = Some(SafeString::new("geoip.maxmind.license-key").unwrap());
    cfg.map.geoip.keep_previous = wrendns_config::GeoipKeepPrevious::Always;

    let store = Arc::new(crate::secrets::SecretStore::with_env(
        &cfg,
        Arc::new(|_| None),
        true,
        false,
    ));
    let val = crate::secrets::SecretValue::new(
        crate::secrets::value::Kind::Text,
        zeroize::Zeroizing::new("mm-test-key".to_owned()),
    )
    .unwrap();
    store
        .put(
            "geoip.maxmind.license-key",
            crate::secrets::value::Kind::Text,
            &val,
            0,
            "admin",
            "local",
            NOW,
        )
        .unwrap();
    g.set_secrets(store);

    let archive_path = "/maxmind/GeoLite2-City/download?suffix=tar.gz";
    let sha_path = "/maxmind/GeoLite2-City/download?suffix=tar.gz.sha256";
    let tar_bytes = super::tar::tests::make_tar_gz(&[(
        "GeoLite2-City_20261118/GeoLite2-City.mmdb",
        b'0',
        "",
        &city_file(NOW - 10_000),
    )]);
    let good_sha = format!("{}  GeoLite2-City.tar.gz\n", sha256_hex(&tar_bytes));

    // 401 -> auth_failed
    s.set(sha_path, Reply::Status(401));
    g.tick(&cfg, NOW).await;
    assert_eq!(
        edition_of(&g, &cfg, "city").last_error.as_deref(),
        Some("auth_failed")
    );

    // 429 -> rate_limited
    s.set(sha_path, Reply::Status(429));
    let _ = g.update_for_config(super::editions::EditionId::City, &cfg.map.geoip);
    g.tick(&cfg, NOW).await;
    assert_eq!(
        edition_of(&g, &cfg, "city").last_error.as_deref(),
        Some("rate_limited")
    );

    // Bad sha256 -> digest_mismatch
    s.set(archive_path, Reply::Body(tar_bytes.clone()));
    s.set(
        sha_path,
        Reply::Body(format!("{}  GeoLite2-City.tar.gz\n", "0".repeat(64)).into_bytes()),
    );
    let _ = g.update_for_config(super::editions::EditionId::City, &cfg.map.geoip);
    g.tick(&cfg, NOW).await;
    assert_eq!(
        edition_of(&g, &cfg, "city").last_error.as_deref(),
        Some("digest_mismatch")
    );
    assert_eq!(edition_of(&g, &cfg, "city").state, "failed");

    // Good sha256 + Basic Auth -> installed with MaxMind attribution.
    s.set(sha_path, Reply::Body(good_sha.into_bytes()));
    let _ = g.update_for_config(super::editions::EditionId::City, &cfg.map.geoip);
    g.tick(&cfg, NOW).await;
    assert_eq!(edition_of(&g, &cfg, "city").state, "ready");
    assert_eq!(
        g.model(&cfg.map.geoip, NOW).attribution,
        MAXMIND_ATTRIBUTION
    );
    let saw_basic = s
        .heads
        .lock()
        .unwrap()
        .iter()
        .any(|h| h.contains("authorization: basic "));
    assert!(saw_basic, "expected Basic Auth header");

    // Second install creates `.prev` and `.prev.until` (because keep_previous = Always).
    let _ = g.update_for_config(super::editions::EditionId::City, &cfg.map.geoip);
    g.tick(&cfg, NOW + 60).await;
    let prev = geo_dir(dir.path()).join("city.mmdb.prev");
    let until = geo_dir(dir.path()).join("city.mmdb.prev.until");
    assert!(
        prev.exists() && until.exists(),
        "expected .prev and .prev.until"
    );

    // Before 7 days: kept. After 7 days: deleted even with keep_previous = Always.
    g.tick(&cfg, NOW + 60 + MAXMIND_PREV_TTL - 1).await;
    assert!(prev.exists());
    g.tick(&cfg, NOW + 60 + MAXMIND_PREV_TTL + 1).await;
    assert!(
        !prev.exists() && !until.exists(),
        "MaxMind .prev must be deleted after 7 days"
    );
}

/// REQ: OBS-902 (T26.11) - placed local files are copied into `dir` through verification, and
/// subsequent in-place edits are ignored until an explicit refresh or path change.
#[tokio::test]
async fn obs_902_geoip_placed_file_copies_and_ignores_in_place_edits() {
    let s = source().await;
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let src_path = outside.path().join("placed-city.mmdb");
    std::fs::write(&src_path, city_file(NOW - 10_000)).unwrap();

    let g = service(&s);
    let mut cfg = editions_config(dir.path(), true, false);
    cfg.map.geoip.provider = wrendns_config::GeoipProvider::File;
    cfg.map.geoip.path.city =
        Some(SafeString::new(src_path.to_string_lossy().into_owned()).unwrap());

    g.tick(&cfg, NOW).await;
    assert_eq!(edition_of(&g, &cfg, "city").state, "ready");
    let placed = g.place(&cfg.map.geoip, &[ip("8.8.8.8")]).unwrap();
    assert_eq!(
        placed.places[0].as_ref().unwrap().city.as_deref(),
        Some("Mountain View")
    );

    // Overwrite source file in place with garbage: live copy stays untouched on subsequent tick.
    std::fs::write(&src_path, b"corrupted in place").unwrap();
    g.tick(&cfg, NOW + 86_400).await;
    assert_eq!(edition_of(&g, &cfg, "city").state, "ready");
    let placed = g.place(&cfg.map.geoip, &[ip("8.8.8.8")]).unwrap();
    assert_eq!(
        placed.places[0].as_ref().unwrap().city.as_deref(),
        Some("Mountain View")
    );

    // Explicit refresh sees the corrupted file, rejects it, and still keeps the live copy.
    assert!(g.update_for_config(super::editions::EditionId::City, &cfg.map.geoip));
    g.tick(&cfg, NOW + 86_500).await;
    assert_eq!(edition_of(&g, &cfg, "city").state, "ready");
    assert!(edition_of(&g, &cfg, "city").last_error.is_some());
    assert_eq!(s.hits.load(Ordering::SeqCst), 0);
}

/// REQ: OBS-902 (T26.11) - custom HTTPS URLs fetch `.mmdb.gz` and propagate custom `attribution`
/// verbatim (including markup-like characters, which the UI renders as plain text).
#[tokio::test]
async fn obs_902_geoip_custom_url_and_attribution() {
    let s = source().await;
    s.set(
        "/custom/city.mmdb.gz",
        Reply::Body(gzip(&city_file(NOW - 10_000))),
    );
    let dir = tempfile::tempdir().unwrap();
    let g = service(&s);
    let mut cfg = editions_config(dir.path(), true, false);
    cfg.map.geoip.provider = wrendns_config::GeoipProvider::Url;
    cfg.map.geoip.url.city =
        Some(SafeString::new(format!("{}/custom/city.mmdb.gz", s.url)).unwrap());
    let custom = "Internal Corp GeoIP <script>alert(1)</script>";
    cfg.map.geoip.attribution = Some(SafeString::new(custom).unwrap());

    g.tick(&cfg, NOW).await;
    assert_eq!(edition_of(&g, &cfg, "city").state, "ready");
    let model = g.model(&cfg.map.geoip, NOW);
    assert_eq!(model.attribution, custom);
    assert_eq!(
        model
            .editions
            .iter()
            .find(|e| e.edition == "city")
            .unwrap()
            .attribution,
        custom
    );
    let world = wrendns_api::map::world(
        &wrendns_api::map::MapParts::default(),
        &wrendns_api::map::Thresholds {
            min_sample: 20,
            warn_slow_pct: 10,
            warn_error_pct: 5,
            error_pct: 25,
            warn_blocked_pct: 60,
            warn_latency_ms: 200,
        },
        0,
        None,
        &|_| wrendns_api::map::GeoAnswer {
            state: wrendns_api::map::GeoState::Ready,
            home: None,
            countries: Vec::new(),
            cities: Vec::new(),
            owners: Vec::new(),
            partial: false,
            attribution: Some(model.attribution.clone()),
        },
    );
    assert_eq!(world.attribution.as_deref(), Some(custom));
}
