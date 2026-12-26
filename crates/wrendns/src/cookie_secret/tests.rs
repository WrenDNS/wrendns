// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DNS-908, CLU-004 (T40.7, ADR-1204) — the cluster's DNS cookie secret, over the real
//! channel of two nodes.
#![allow(clippy::unwrap_used)]

use std::net::IpAddr;
use std::sync::Mutex;

use axum::http::StatusCode;
use wrendns_proto::cookie::Cookie;

use super::*;
use crate::credential_tests::{Harness, harness_in};
use crate::secrets_api_tests::{Pair, pair, pair_features};

const ON: &str = "[edns]\ncookies = true\n";
const DAY: u64 = 24 * 3600;
const T0: u64 = 1_800_000_000;

fn nodes(p: &Pair, toml: &str) -> (Harness, Harness) {
    let ph = harness_in(toml, Some(Arc::clone(&p.primary)));
    crate::http::serve_peers(&ph.src);
    let rh = harness_in(toml, Some(Arc::clone(&p.replica)));
    crate::http::serve_peers(&rh.src);
    // The harness does not build its pipeline from the configuration.
    for h in [&ph, &rh] {
        h.src.pipeline.set_edns(&h.src.config.load());
    }
    (ph, rh)
}

/// Runs the replication of stored secrets until the replica holds what the primary holds.
async fn replicate(p: &Pair, ph: &Harness, rh: &Harness) {
    for _ in 0..200 {
        crate::secrets::sync::run_once(&ph.src, &p.primary).await;
        crate::secrets::sync::run_once(&rh.src, &p.replica).await;
        if ph.src.secrets.head() == rh.src.secrets.head() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the replica never caught up");
}

fn ip() -> IpAddr {
    "192.0.2.7".parse().unwrap()
}

/// A cookie `h` gives a client now.
fn cookie(h: &Harness) -> [u8; 24] {
    let edns = &h.src.pipeline.edns;
    edns.secrets().make([7; 8], ip(), 1)
}

fn takes(h: &Harness, c: &[u8]) -> bool {
    h.src.pipeline.edns.secrets().check(c, ip(), 1) == Cookie::Valid
}

/// The secret `h` holds, as it is stored.
fn stored(h: &Harness) -> Option<String> {
    let v = h.src.secrets.get_dns_cookie_secret().ok()?;
    Some(v.expose().to_owned())
}

/// AC (2): a cookie one node gave is good at the other, across a rotation too, and the cookie
/// each node gave before there was a shared secret stays good at that node.
#[tokio::test]
async fn dns_908_a_cookie_is_good_at_every_node() {
    let p = pair(crate::build_info::VERSION, crate::build_info::VERSION).await;
    let (ph, rh) = nodes(&p, ON);
    let (old_p, old_r) = (cookie(&ph), cookie(&rh));
    assert!(!takes(&rh, &old_p), "each node has its own secret first");
    pass(&rh.src, T0);
    assert!(stored(&rh).is_none(), "a replica makes none");
    pass(&ph.src, T0);
    replicate(&p, &ph, &rh).await;
    pass(&rh.src, T0 + 60);
    let first = cookie(&ph);
    assert!(takes(&rh, &first) && takes(&ph, &cookie(&rh)));
    assert!(
        takes(&ph, &old_p) && takes(&rh, &old_r),
        "no client loses its cookie"
    );

    // Within the day nothing changes; after it the primary has a new one, the replica not yet.
    let before = stored(&ph);
    pass(&ph.src, T0 + DAY - 1);
    assert_eq!(stored(&ph), before);
    pass(&ph.src, T0 + DAY);
    assert_ne!(stored(&ph), before);
    let second = cookie(&ph);
    assert!(takes(&ph, &first), "the one a moment ago is still good");
    assert!(
        takes(&ph, &cookie(&rh)),
        "the replica behind gives good ones"
    );
    // Unknown to the replica: worth no more than a client cookie, so it gets a fresh one.
    assert!(!takes(&rh, &second));
    replicate(&p, &ph, &rh).await;
    pass(&rh.src, T0 + DAY + 60);
    assert!(takes(&rh, &second) && takes(&rh, &first));
    let _ = p.stop.send(true);
}

/// A member that was offline for two rotations: until it hears the new secret, its cookies and the
/// others' only lead to fresh ones; then they agree again, and what it gave last stays good there.
#[tokio::test]
async fn dns_908_a_member_that_missed_rotations_comes_back() {
    let p = pair(crate::build_info::VERSION, crate::build_info::VERSION).await;
    let (ph, rh) = nodes(&p, ON);
    pass(&ph.src, T0);
    replicate(&p, &ph, &rh).await;
    pass(&rh.src, T0);
    pass(&ph.src, T0 + DAY);
    pass(&ph.src, T0 + 2 * DAY);
    pass(&rh.src, T0 + 2 * DAY);
    let (new, old) = (cookie(&ph), cookie(&rh));
    assert!(!takes(&rh, &new) && !takes(&ph, &old));
    assert!(takes(&ph, &new) && takes(&rh, &old));
    replicate(&p, &ph, &rh).await;
    pass(&rh.src, T0 + 2 * DAY + 60);
    assert!(takes(&rh, &new) && takes(&ph, &cookie(&rh)));
    assert!(takes(&rh, &old), "what it gave a moment ago");
    let _ = p.stop.send(true);
}

/// CLU-004: with no primary a node goes on with the secret it has, however old. Without a shared
/// secret it goes back to its own, and what it gave a moment ago stays good.
#[tokio::test]
async fn dns_908_no_primary_and_no_secret_are_both_survived() {
    let p = pair(crate::build_info::VERSION, crate::build_info::VERSION).await;
    let (ph, rh) = nodes(&p, ON);
    pass(&ph.src, T0);
    replicate(&p, &ph, &rh).await;
    pass(&rh.src, T0);
    let _ = p.stop.send(true);
    let c = cookie(&rh);
    for day in 1..5 {
        pass(&rh.src, T0 + day * DAY);
        assert!(cookie(&rh) == c, "day {day}: the last secret stays in use");
    }
    // The row is gone (the node left the cluster).
    rh.src.secrets.purge_cluster().unwrap();
    pass(&rh.src, T0 + 5 * DAY);
    let own = cookie(&rh);
    assert!(own != c && takes(&rh, &c));
    assert!(!takes(&ph, &own));
    // Its own secret is replaced every day too.
    pass(&rh.src, T0 + 6 * DAY - 1);
    assert_eq!(cookie(&rh), own);
    pass(&rh.src, T0 + 6 * DAY);
    assert!(cookie(&rh) != own && takes(&rh, &own));
}

/// CLU-010: while one member's build does not know the shared secret none is stored, every node
/// uses its own, and health has nothing to report.
#[tokio::test]
async fn dns_908_an_older_member_holds_the_shared_secret_back() {
    let older: Vec<String> = wrendns_cluster::gate::own_features()
        .into_iter()
        .filter(|f| f != "shared_cookie_secret")
        .collect();
    let p = pair_features(
        crate::build_info::VERSION,
        crate::build_info::VERSION,
        Some(older),
    )
    .await;
    let (ph, _rh) = nodes(&p, ON);
    let c = cookie(&ph);
    pass(&ph.src, T0);
    assert!(ph.src.pipeline.edns.cookies());
    assert!(stored(&ph).is_none());
    assert_eq!(cookie(&ph), c);
    assert!(
        !crate::upgrade_gate::standing(Some(&p.primary))
            .iter()
            .any(|r| r.contains("cookie secret"))
    );
    let _ = p.stop.send(true);
}

/// CLU-004: a node that holds the shared secret uses it, and the primary replaces it, whatever the
/// other members have reported: a node that restarts while a member is down has heard from nobody.
#[tokio::test]
async fn dns_908_a_held_secret_is_used_whoever_is_missing() {
    let p = pair_features(
        crate::build_info::VERSION,
        crate::build_info::VERSION,
        Some(Vec::new()),
    )
    .await;
    let (ph, _rh) = nodes(&p, ON);
    assert!(!crate::upgrade_gate::known(
        Some(&p.primary),
        Feature::SharedCookieSecret
    ));
    let held = Shared {
        made: T0,
        current: [3; 16],
        previous: [4; 16],
    };
    let v = SecretValue::new(Kind::Text, held.text()).unwrap();
    let (_, epoch) = p.primary.role();
    ph.src
        .secrets
        .put(NAME, Kind::Text, &v, epoch, "cluster", "cluster", T0)
        .unwrap();
    pass(&ph.src, T0 + 60);
    let shared = wrendns_proto::cookie::Secrets::new([3; 16], None);
    let c = shared.make([7; 8], ip(), 1);
    assert_eq!(cookie(&ph), c);
    pass(&ph.src, T0 + DAY);
    assert!(
        cookie(&ph) != c && takes(&ph, &c),
        "replaced when it is due"
    );
    let _ = p.stop.send(true);
}

/// Off by default: no secret is made for a cluster that does not give cookies.
#[tokio::test]
async fn dns_908_no_shared_secret_while_cookies_are_off() {
    let p = pair(crate::build_info::VERSION, crate::build_info::VERSION).await;
    let (ph, _rh) = nodes(&p, "");
    pass(&ph.src, T0);
    assert!(stored(&ph).is_none());
    let _ = p.stop.send(true);
}

/// A log writer that keeps everything.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The secret is in no log line, no answer of the API, no support package, no backup and not
/// readable on disk; nobody can set, clear or name it.
#[tokio::test]
async fn dns_908_the_shared_secret_is_shown_nowhere() {
    let p = pair(crate::build_info::VERSION, crate::build_info::VERSION).await;
    let (ph, rh) = nodes(&p, ON);
    let log = Log::default();
    let w = log.clone();
    let sub = tracing_subscriber::fmt()
        .with_writer(move || w.clone())
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let guard = tracing::subscriber::set_default(sub);
    tracing::callsite::rebuild_interest_cache();
    pass(&ph.src, T0);
    pass(&ph.src, T0 + DAY);
    replicate(&p, &ph, &rh).await;
    pass(&rh.src, T0 + DAY);
    tracing::info!("the log is captured {:?}", ph.src.pipeline.edns);
    drop(guard);

    let text = stored(&ph).unwrap();
    let mut parts = text.split(':').skip(2);
    let keys = [parts.next().unwrap(), parts.next().unwrap()];
    let clean = |what: &str, hay: &[u8]| {
        for k in keys {
            let raw = key(k).unwrap();
            let debug = format!("{raw:?}");
            for n in [k.as_bytes(), &raw[..], debug.as_bytes()] {
                assert!(!hay.windows(n.len()).any(|w| w == n), "in {what}");
            }
        }
    };
    let logged = log.0.lock().unwrap().clone();
    assert!(String::from_utf8_lossy(&logged).contains("the log is captured"));
    clean("the log", &logged);

    for h in [&ph, &rh] {
        for path in [
            "/api/v1/secrets",
            "/api/v1/config",
            "/api/v1/audit",
            "/api/v1/health",
            "/metrics",
        ] {
            let (_, _, v) = h.call("GET", path, None).await;
            let v = v.to_string();
            clean(path, v.as_bytes());
            assert!(!v.contains(NAME), "{path} names it");
        }
        for method in ["PUT", "DELETE"] {
            let body = serde_json::json!({ "value": "x" });
            let path = format!("/api/v1/secrets/{NAME}");
            let (s, _, v) = h.call(method, &path, Some(&body)).await;
            assert_eq!(s, StatusCode::CONFLICT, "{method}: {v}");
        }
        assert_eq!(stored(h).as_deref(), Some(text.as_str()));
        // A `*_ref` field that names it gets nothing to send.
        assert!(h.src.secrets.get(NAME).is_err() && h.src.secrets.readable(NAME).is_err());
        assert_eq!(h.src.secrets.export_rows().unwrap().rows.len(), 0);

        let req = wrendns_api::model::SupportPackageRequest {
            level: Some("none".into()),
            reveal: Vec::new(),
            query_sample: 0,
            keep_map: false,
            cluster: false,
        };
        let (pkg, _) = crate::support::offline(&h.src.config.load(), &req).unwrap();
        let files = wrendns_support::archive::read_tar_gz(&pkg.archive).unwrap();
        assert_ne!(files.len(), 0);
        for f in files {
            clean(&f.path, &f.data);
        }
        let dir = h.src.config.load().node.data_dir.as_str().to_owned();
        for f in walk(std::path::Path::new(&dir)) {
            clean(&f.display().to_string(), &std::fs::read(&f).unwrap());
        }
    }
    let _ = p.stop.send(true);
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else if p.is_file() {
            out.push(p);
        }
    }
    out
}

#[test]
fn dns_908_the_stored_text_is_read_strictly() {
    let s = Shared {
        made: 5,
        current: [1; 16],
        previous: [0xfe; 16],
    };
    let t = s.text();
    let back = Shared::parse(&t).unwrap();
    assert!(back.made == 5 && back.current == [1; 16] && back.previous == [0xfe; 16]);
    let k = "0".repeat(32);
    for bad in [
        String::new(),
        format!("2:5:{k}:{k}"),
        format!("1:x:{k}:{k}"),
        format!("1:5:{k}"),
        format!("1:5:{k}:{k}:"),
        format!("1:5:+{}:{k}", "0".repeat(31)),
        format!("1:5:{}:{k}", "0".repeat(31)),
    ] {
        assert!(Shared::parse(&bad).is_none(), "{bad}");
    }
}
