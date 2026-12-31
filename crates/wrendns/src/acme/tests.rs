// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-903, CLD-920, CLU-004 (T36.10d; ADR-1082, ADR-1085, ADR-1232) - certificates from a fake authority
//! on the loopback address, proved in the in-memory DNS provider: nothing here reaches Let's Encrypt
//! or a DNS host.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio_rustls::client::TlsStream;
use wrendns_api::auth::{self, Role};
use wrendns_api::problem::{Code, Problem};
use wrendns_api::{CertificateAction, CertificateOp};

use super::csr::Csr;
use super::fake_ca::{self, FakeCa};
use super::order::{
    Finish, Got, Guard, Late, Old, Order, Step, Unrevoked, Why, late_chain, revoke,
};
use super::{DAY, HOUR, Worker, store, unix_now};
use crate::credential_tests::{Harness, harness, harness_in};
use crate::dns_provider::engine::Who;
use crate::dns_provider::fake::{self, FakeProvider};
use crate::dns_provider::{ProviderError, ProviderErrorKind, RecordSet, RecordType};
use crate::dns_provider_engine_tests::store_secret;
use crate::secrets_api_tests::{json_of, lone_primary, req_from, token};

/// A node with the location `slug`, the fake provider `fake-<slug>`, a DoT listener that uses the
/// certificate, and its entry with `more`.
fn toml(slug: &str, more: &str) -> String {
    format!(
        r#"
[[location]]
slug = "{slug}"
domain = "example.net"
networks = ["192.0.2.0/24"]
[[dns_provider]]
name = "fake-{slug}"
kind = "cloudflare"
zone = "example.net"
credential_ref = "cf"
dry_run = false
max_writes_per_minute = 60
max_writes_per_hour = 1000
[[listen]]
proto = "dot"
addr = "127.0.0.1:8853"
certificate = "{slug}"
[[certificate]]
name = "{slug}"
names = ["*.{slug}.example.net", "{slug}.example.net"]
provider = "fake-{slug}"
agree_terms = true
{more}
"#
    )
}

struct Rig {
    h: Harness,
    w: Worker,
    ca: Arc<FakeCa>,
    fake: Arc<FakeProvider>,
    slug: String,
    t0: i64,
}

async fn rig_on(slug: &str, h: Harness) -> Rig {
    let provider = format!("fake-{slug}");
    Rig {
        h,
        w: Worker::default(),
        ca: fake_ca::start(&provider, "example.net").await,
        fake: fake::for_entry(&provider, "example.net"),
        slug: slug.to_owned(),
        t0: unix_now(),
    }
}

async fn rig(slug: &str, more: &str) -> Rig {
    let h = harness(&toml(slug, more));
    store_secret(&h).await;
    rig_on(slug, h).await
}

const LIVE: &str = "staging = false";

impl Rig {
    async fn at(&self, secs: i64) {
        self.ca.set(|k| k.now = self.t0 + secs);
        self.w.tick(&self.h.src, self.t0 + secs).await;
    }

    fn op(&self, action: CertificateAction, secs: i64) -> Result<Value, Problem> {
        let op = CertificateOp {
            action,
            by: "ada".to_owned(),
            remote: None,
            reason: None,
        };
        super::ops::run_on(&self.w, &self.h.src, &op, self.t0 + secs)
    }

    fn renew(&self, dry_run: bool, secs: i64) -> Result<Value, Problem> {
        let name = self.slug.clone();
        self.op(CertificateAction::Renew { name, dry_run }, secs)
    }

    fn state(&self, secs: i64) -> Value {
        self.op(CertificateAction::Status, secs).unwrap()["items"][0]["state"].clone()
    }

    fn stored(&self) -> Option<String> {
        store::stored_chain(&self.h.src, &self.slug).map(|c| c.to_string())
    }

    fn proof(&self) -> String {
        format!("_acme-challenge.{}.example.net", self.slug)
    }

    fn zone(&self) -> Option<RecordSet> {
        self.fake.get(&self.proof(), RecordType::Txt)
    }

    /// Changes the running configuration, as a reload does.
    fn change(&self, f: impl FnOnce(&mut wrendns_config::Config)) {
        let mut c = (*self.h.src.config.load_full()).clone();
        f(&mut c);
        self.h.src.config.store(Arc::new(c));
    }

    fn health(&self, secs: i64) -> Vec<(&'static str, &'static str, String)> {
        self.w.health(&self.h.src, self.t0 + secs)
    }
}

type Tls = TlsStream<tokio::net::TcpStream>;

/// A phone that trusts the public root alone opens a name below the wildcard.
async fn dial(ca: &FakeCa, slug: &str, port: u16) -> std::io::Result<Tls> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(ca.roots())
        .with_no_client_auth();
    let name = format!("phone.{slug}.example.net");
    let name = rustls::pki_types::ServerName::try_from(name).unwrap();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
}

fn leaf(tls: &Tls) -> Vec<u8> {
    tls.get_ref().1.peer_certificates().unwrap()[0].to_vec()
}

/// One query on the connection, answered.
async fn ask(tls: &mut Tls) -> std::io::Result<()> {
    use wrendns_proto::{EdnsOut, NameBuf, build_query, rtype};
    let mut q = [0u8; 512];
    let name = NameBuf::from_presentation("version.bind").unwrap();
    let edns = Some(EdnsOut::new(1232));
    let len = build_query(&mut q, 0x4242, &name, rtype::TXT, 3, true, edns).unwrap();
    tls.write_all(&u16::try_from(len).unwrap().to_be_bytes())
        .await?;
    tls.write_all(&q[..len]).await?;
    tls.flush().await?;
    let mut n = [0u8; 2];
    tls.read_exact(&mut n).await?;
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(n))];
    tls.read_exact(&mut answer).await?;
    assert_eq!(answer[..2], [0x42, 0x42]);
    Ok(())
}

/// AC 1: a wildcard is ordered through the provider, a listener that waited for it answers without a
/// restart, the renewal takes over on the same socket, and no query is lost on the way: neither on a
/// connection that was open nor on a new one. The proof is gone afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_903_issues_and_renews_a_wildcard_and_the_listener_reloads_without_a_lost_query() {
    let r = rig("live", LIVE).await;
    let cfg = r.h.src.config.load_full();
    let (_run, _, [port, ..]) = crate::server::tests::listeners_without_files(&cfg).await;
    assert!(dial(&r.ca, "live", port).await.is_err(), "none yet");
    r.at(0).await;
    assert_eq!(r.ca.faults(), Vec::<String>::new());
    let mut open = dial(&r.ca, "live", port).await.unwrap();
    let first = leaf(&open);
    ask(&mut open).await.unwrap();
    assert_eq!(
        r.ca.orders(),
        [(
            vec![
                "*.live.example.net".to_owned(),
                "live.example.net".to_owned()
            ],
            None
        )]
    );
    assert_eq!(r.zone(), None, "the proof is taken away");
    assert_eq!(r.state(0)["state"], "valid", "{}", r.state(0));

    // Nothing is due: nothing is ordered.
    r.at(60).await;
    assert_eq!(r.ca.orders().len(), 1);

    // Queries go on, on one open connection and on new ones, while the renewal runs.
    let (stop, asked) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicU64::new(0)),
    );
    let busy = {
        let (ca, stop, asked) = (Arc::clone(&r.ca), Arc::clone(&stop), Arc::clone(&asked));
        tokio::spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                ask(&mut open).await.expect("the open connection answers");
                let mut new = dial(&ca, "live", port).await.expect("a new one opens");
                ask(&mut new).await.expect("and answers");
                asked.fetch_add(2, Ordering::SeqCst);
            }
            open
        })
    };
    // The authority says that it is time (ARI); the order names the certificate it replaces.
    r.ca.set(|k| k.window = Some((r.t0 - DAY, r.t0 - HOUR)));
    // Only the node looks later: the authority's clock stays right, as the phone's is.
    for secs in [7 * HOUR, 7 * HOUR + 10] {
        r.w.tick(&r.h.src, r.t0 + secs).await;
    }
    let before = asked.load(Ordering::SeqCst);
    while asked.load(Ordering::SeqCst) < before + 4 && !busy.is_finished() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    stop.store(true, Ordering::SeqCst);
    let mut open = busy.await.unwrap();
    assert_eq!(r.ca.orders().len(), 2);
    assert!(r.ca.orders()[1].1.is_some(), "{:?}", r.ca.orders());
    assert_eq!(r.ca.accounts(), 1, "one account for every order");
    assert_eq!(leaf(&open), first, "the open connection kept its own");
    ask(&mut open).await.unwrap();
    let new = dial(&r.ca, "live", port).await.unwrap();
    assert_ne!(leaf(&new), first, "a new connection gets the new one");
    assert_eq!(r.zone(), None);
    assert_eq!(r.ca.faults(), Vec::<String>::new());
}

/// AC 2, CLU-004: whatever goes wrong with a renewal, the certificate in use stays, the listener
/// answers, health says it, and the proof does not stay in the zone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_903_a_failed_renewal_never_affects_an_answer() {
    type Break = fn(&Rig);
    let cases: [(&str, Break, &str); 8] = [
        (
            "order",
            |r| {
                r.ca.set(|k| k.refuse.push_back((429, "rateLimited", "too many".into())));
            },
            "too many",
        ),
        (
            "dead",
            |r| {
                r.ca.set(|k| {
                    k.refuse
                        .extend((0..3).map(|_| (500, "serverInternal", "down".into())));
                });
            },
            "down",
        ),
        (
            "write",
            |r| {
                r.fake.fail_next_write(ProviderError::new(
                    ProviderErrorKind::Unavailable,
                    "no".to_owned(),
                ));
            },
            "",
        ),
        (
            "hidden",
            |r| r.ca.set(|k| k.hidden = true),
            "not at the name servers",
        ),
        ("key", |r| r.ca.set(|k| k.other_key = true), "another key"),
        (
            "names",
            |r| r.ca.set(|k| k.fewer_names = true),
            "exactly the names",
        ),
        ("ended", |r| r.ca.set(|k| k.ended = true), "not valid now"),
        ("root", |r| r.ca.set(|k| k.untrusted = true), "public root"),
    ];
    for (what, breaks, says) in cases {
        let slug = format!("fail-{what}");
        let r = rig(&slug, LIVE).await;
        let cfg = r.h.src.config.load_full();
        let (_run, _, [port, ..]) = crate::server::tests::listeners_without_files(&cfg).await;
        r.at(0).await;
        let have = r.stored().unwrap();
        let mut open = dial(&r.ca, &slug, port).await.unwrap();
        breaks(&r);
        r.at(60 * DAY).await;
        let s = r.state(60 * DAY);
        assert_eq!(s["state"], "failed", "{what}: {s}");
        assert!(s["reason"].as_str().unwrap().contains(says), "{what}: {s}");
        // A day from the end of the order, which takes a moment.
        let late = s["nextTry"].as_i64().unwrap() - (r.t0 + 61 * DAY);
        assert!((0..60).contains(&late), "{what}: {late}");
        assert_eq!(r.stored().unwrap(), have, "{what}: the one in use stays");
        ask(&mut open).await.unwrap();
        let mut new = dial(&r.ca, &slug, port).await.unwrap();
        ask(&mut new).await.unwrap();
        assert_eq!(leaf(&new), leaf(&open), "{what}");
        assert_eq!(r.zone(), None, "{what}: the proof is taken away");
        // It is not late yet; a day on it is, and close to the end it is severe.
        assert!(r.health(60 * DAY).is_empty(), "{what}");
        let h = r.health(62 * DAY);
        assert_eq!(
            (h[0].0, h[0].1),
            (crate::health::DEGRADED, "certificate_overdue")
        );
        let h = r.health(84 * DAY);
        assert_eq!(
            (h[0].0, h[0].1),
            (crate::health::SEVERE, "certificate_expiring")
        );
        assert!(h[0].2.contains(says), "{what}: {h:?}");
        assert!(r.h.audit_text().contains("certificate.order"));
    }
}

/// The waits after a failure double, "renew now" skips the wait but not the weekly limit, and both
/// outlive a restart; the limit outlives a change of the entry too.
#[tokio::test]
async fn cld_903_failures_wait_and_the_weekly_limit_stands() {
    let r = rig("waits", LIVE).await;
    let no = |n: usize| {
        r.ca.set(|k| {
            k.refuse
                .extend((0..n).map(|_| (403, "unauthorized", "no".to_owned())));
        });
    };
    no(20);
    let left = || {
        let mut n = 0;
        r.ca.set(|k| n = k.refuse.len());
        n
    };
    r.at(0).await;
    assert_eq!(left(), 19);
    r.at(DAY - 10).await;
    assert_eq!(left(), 19, "still waiting");
    r.at(DAY + 10).await;
    assert_eq!(left(), 18);
    r.at(3 * DAY - 10).await;
    assert_eq!(left(), 18, "the wait doubled");
    let mut r = r;
    // A restart forgets neither the wait nor the orders.
    r.w = Worker::default();
    r.at(3 * DAY - 5).await;
    let left = |r: &Rig| {
        let mut n = 0;
        r.ca.set(|k| n = k.refuse.len());
        n
    };
    assert_eq!(left(&r), 18);
    let v = r.renew(true, 3 * DAY - 5).unwrap();
    assert_eq!((&v["dryRun"], &v["started"]), (&json!(true), &json!(false)));
    r.at(3 * DAY - 5).await;
    assert_eq!(left(&r), 18, "a dry run orders nothing");
    for n in 0..3 {
        let v = r.renew(false, 3 * DAY - 5 + n).unwrap();
        assert_eq!(v["started"], true);
        r.at(3 * DAY - 5 + n).await;
    }
    assert_eq!(left(&r), 15, "an admin skips the wait");
    let e = r.renew(false, 3 * DAY).unwrap_err();
    assert_eq!(e.code, Code::Conflict);
    assert!(e.detail.contains("last 7 days"), "{}", e.detail);
    r.change(|c| c.certificate[0].enabled = false);
    r.change(|c| c.certificate[0].enabled = true);
    r.w = Worker::default();
    r.at(4 * DAY).await;
    assert!(r.renew(true, 4 * DAY).is_err());
    assert_eq!(left(&r), 15, "the limit stands");
    r.at(15 * DAY).await;
    assert_eq!(left(&r), 14, "and ends");
}

/// A refused `replaces` is the only error after which an order is asked for again, and the second one
/// counts too. After a limit or any other error one request was made and one is counted; the next
/// try names no old certificate, so that one which can't be replaced does not refuse it for ever.
#[tokio::test]
async fn cld_903_a_second_order_is_asked_for_only_when_the_old_certificate_is_refused() {
    for (what, kind, again) in [
        ("replaced", "alreadyReplaced", true),
        ("badid", "malformed", true),
        ("limited", "rateLimited", false),
        ("broken", "serverInternal", false),
        ("denied", "unauthorized", false),
    ] {
        let slug = format!("second-{what}");
        let r = rig(&slug, LIVE).await;
        let asked = || {
            let mut n = 0;
            r.ca.set(|k| n = k.asked);
            n
        };
        let counted = || super::orders::made(&r.h.src, &slug).unwrap().len();
        r.at(0).await;
        assert_eq!((asked(), counted()), (1, 1), "{what}");
        let refuse = || {
            r.ca.set(|k| k.refuse.push_back((409, kind, "no".to_owned())));
        };
        refuse();
        r.ca.set(|k| k.window = Some((r.t0 - DAY, r.t0 - HOUR)));
        r.renew(false, 10).unwrap();
        r.at(10).await;
        if again {
            assert_eq!((asked(), counted()), (3, 3), "{what}");
            assert_eq!(r.state(10)["state"], "valid", "{what}");
            assert_eq!(r.ca.orders()[1].1, None, "{what}: an ordinary order");
            // The fifth of the week is refused, and there is no room for a sixth.
            r.renew(false, 20).unwrap();
            r.at(20).await;
            assert_eq!((asked(), counted()), (4, 4), "{what}");
            refuse();
            r.renew(false, 30).unwrap();
            r.at(30).await;
            assert_eq!((asked(), counted()), (5, 5), "{what}");
            let s = r.state(30);
            assert!(s["reason"].as_str().unwrap().contains("last 7 days"), "{s}");
        } else {
            assert_eq!((asked(), counted()), (2, 2), "{what}");
            assert_eq!(r.state(10)["state"], "failed", "{what}");
            r.renew(false, 20).unwrap();
            r.at(20).await;
            assert_eq!((asked(), counted()), (3, 3), "{what}");
            assert_eq!(r.ca.orders()[1].1, None, "{what}");
        }
    }
}

/// An order takes minutes: its certificate is judged by the time when it arrives, not when the order
/// began.
#[tokio::test]
async fn cld_903_the_chain_is_judged_by_the_time_it_arrives() {
    let r = rig("later", LIVE).await;
    r.ca.set(|k| k.no_backdate = true);
    r.fake.set_latency(Duration::from_millis(1200));
    r.w.tick(&r.h.src, unix_now()).await;
    let s = r.state(300);
    assert_eq!(s["state"], "valid", "{s}");
    // An order made just before the clock was set back still counts.
    let full = [r.t0; super::orders::WEEKLY];
    let may = |now| super::orders::allowed(&full, now, false);
    assert!(may(r.t0 - HOUR).is_err());
    assert!(may(r.t0 - 2 * DAY).is_ok(), "a clock that was far off");
}

/// CLU-015: the authority counts the cluster's orders, not a node's. The count reaches every member with
/// the node-managed entries, and a replica that is promoted goes on from it. An order that can't be
/// counted is not made.
#[tokio::test]
async fn cld_903_the_weekly_count_survives_a_failover() {
    let old = rig("count", LIVE).await;
    for n in 0..4 {
        old.renew(false, n).unwrap();
        old.at(n).await;
    }
    assert_eq!(old.ca.orders().len(), 4);
    let blob = crate::node_managed::export(old.h.auth.state());

    // The new primary: another state database, seeded as a promotion does.
    let h = harness(&toml("count", LIVE));
    store_secret(&h).await;
    let dir = wrendns_cluster::node::dir_of(h.dir_path());
    std::fs::create_dir_all(&dir).unwrap();
    let state = h.dir_path().join("state.db");
    assert!(crate::node_managed::seed_once(&state, &dir, "x", &blob));
    let new = rig_on("count", h).await;
    let made = super::orders::made(&new.h.src, "count").unwrap();
    assert_eq!(made.len(), 4);
    let new = Rig { t0: old.t0, ..new };
    new.at(10).await;
    assert_eq!(new.ca.orders().len(), 1, "one is left of the five");
    let e = new.renew(false, 20).unwrap_err();
    assert!(e.detail.contains("last 7 days"), "{}", e.detail);
    // A replica keeps no row of its own.
    crate::node_managed::clear_stale(&state, &dir);
    assert_eq!(super::orders::made(&new.h.src, "count"), Ok(Vec::new()));

    // A count that can't be read stops the order.
    let state = new.h.auth.state();
    let kind = super::orders::KIND;
    state
        .put_managed(kind, "count", "{\"orders\":\"?\"}", None, None, 1, "x")
        .unwrap();
    assert!(new.renew(false, 30).is_err());
    new.at(100 * DAY).await;
    assert_eq!(new.ca.orders().len(), 1);
}

/// CLU-015: a promoted node orders nothing before the count of the former primary is its own: an order
/// counted before that would take the place of that count.
#[tokio::test]
async fn cld_903_a_new_primary_orders_nothing_before_it_has_the_old_count() {
    let old = rig("taken", LIVE).await;
    for n in 0..4 {
        old.renew(false, n).unwrap();
        old.at(n).await;
    }
    let blob = crate::node_managed::export(old.h.auth.state());
    let blob_ref = wrendns_cluster::sync::blob_ref(crate::node_managed::BLOB, &blob);

    // The new primary, between its promotion and the seeding of its rows.
    let (cluster, _dir) = lone_primary("api");
    let h = harness_in(&toml("taken", LIVE), Some(cluster));
    store_secret(&h).await;
    let dir = wrendns_cluster::node::dir_of(h.dir_path());
    std::fs::create_dir_all(&dir).unwrap();
    let manifest = wrendns_cluster::sync::ClusterManifest {
        node_managed: Some(blob_ref.clone()),
        ..Default::default()
    };
    std::fs::write(
        dir.join(crate::replication::APPLIED),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let new = rig_on("taken", h).await;
    let new = Rig { t0: old.t0, ..new };
    new.at(10).await;
    assert_eq!((new.ca.accounts(), new.ca.orders().len()), (0, 0));
    let e = new.renew(false, 10).unwrap_err();
    assert!(e.detail.contains("not taken over"), "{}", e.detail);

    let state = new.h.dir_path().join("state.db");
    assert!(crate::node_managed::seed_once(
        &state,
        &dir,
        &blob_ref.hash,
        &blob
    ));
    new.at(20).await;
    assert_eq!(new.ca.orders().len(), 1);
    assert_eq!(super::orders::made(&new.h.src, "taken").unwrap().len(), 5);
}

/// An admin drops a count that can't be read, and only such a one.
#[tokio::test]
async fn cld_903_an_admin_clears_a_count_that_cannot_be_read() {
    let r = rig("torn", LIVE).await;
    let clear = |dry_run| {
        let name = "torn".to_owned();
        r.op(CertificateAction::ClearCount { name, dry_run }, 0)
    };
    r.at(0).await;
    let e = clear(false).unwrap_err();
    assert!(e.detail.contains("can be read"), "{}", e.detail);
    assert_eq!(super::orders::made(&r.h.src, "torn").unwrap().len(), 1);

    let state = r.h.auth.state();
    let kind = super::orders::KIND;
    state
        .put_managed(kind, "torn", "{\"orders\":\"?\"}", None, None, 1, "x")
        .unwrap();
    assert!(r.renew(false, 0).is_err());
    assert_eq!(r.state(0)["countUnreadable"], true, "{}", r.state(0));
    assert_eq!(clear(true).unwrap()["cleared"], false);
    assert_eq!(r.state(0)["countUnreadable"], true);
    assert_eq!(clear(false).unwrap()["cleared"], true);
    assert_eq!(r.state(0)["countUnreadable"], Value::Null);
    assert!(r.h.audit_text().contains("certificate.count_clear"));
    r.renew(false, 0).unwrap();
    r.at(1).await;
    assert_eq!(r.ca.orders().len(), 2);
}

/// A restore in place keeps the listener's file and loses the stored pair: its end is warned about.
#[tokio::test]
async fn cld_903_a_served_file_without_a_stored_certificate_warns_before_it_ends() {
    let r = rig("leftover", LIVE).await;
    let file = store::file(r.h.dir_path(), "leftover");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let names = vec!["leftover.example.net".to_owned()];
    let mut p = rcgen::CertificateParams::new(names).unwrap();
    let time = |s: i64| time::OffsetDateTime::from_unix_timestamp(r.t0 + s).unwrap();
    (p.not_before, p.not_after) = (time(-HOUR), time(20 * DAY));
    let chain = p.self_signed(&key).unwrap().pem();
    std::fs::write(&file, format!("{chain}{}", key.serialize_pem())).unwrap();
    assert!(r.stored().is_none());
    let expiring =
        |secs| (r.health(secs).into_iter()).find(|(_, code, _)| *code == "certificate_expiring");
    assert_eq!(expiring(0), None);
    let (level, _, why) = expiring(15 * DAY).unwrap();
    assert_eq!(level, crate::health::SEVERE);
    assert!(why.contains("ends in 5 days"), "{why}");
    assert!(expiring(21 * DAY).unwrap().2.contains("has ended"));
}

/// The staging service first: its certificate is a test one that nothing trusts; leaving staging orders
/// at once; and turning staging on never takes a trusted certificate away.
#[tokio::test]
async fn cld_903_a_test_certificate_never_replaces_a_trusted_one() {
    let r = rig("steps", "").await;
    r.at(0).await;
    assert_eq!(r.state(0)["state"], "test", "{}", r.state(0));
    r.change(|c| c.certificate[0].staging = false);
    r.at(10).await;
    let s = r.state(10);
    assert_eq!(s["state"], "valid", "{s}");
    assert!(
        r.ca.orders()[1].1.is_none(),
        "another authority's certificate is not named"
    );
    let have = r.stored();
    r.change(|c| c.certificate[0].staging = true);
    r.at(20).await;
    r.at(30 * DAY).await;
    // Not at its renewal, not for other names, and not when an admin asks.
    r.at(61 * DAY).await;
    let s = r.state(61 * DAY);
    assert!(s["waits"].as_str().unwrap().contains("trusted"), "{s}");
    let e = r.renew(false, 61 * DAY).unwrap_err();
    assert!(e.detail.contains("trusted"), "{}", e.detail);
    let h = r.health(62 * DAY);
    assert_eq!(h[0].1, "certificate_overdue", "{h:?}");
    assert!(h[0].2.contains("Test certificates off"), "{h:?}");
    let names = ["*.steps.lab.example.net", "steps.lab.example.net"];
    r.change(|c| {
        c.certificate[0].names = names
            .map(|n| wrendns_config::SafeString::new(n).unwrap())
            .to_vec();
    });
    r.at(63 * DAY).await;
    assert_eq!(r.stored(), have);
    assert_eq!(r.ca.orders().len(), 2);
    // It has ended: there is nothing left to take away.
    r.at(91 * DAY).await;
    assert_eq!(r.state(91 * DAY)["state"], "test");
    assert_eq!(r.ca.faults(), Vec::<String>::new());
}

/// A record at the proof's name that the node did not make is never changed or deleted.
#[tokio::test]
async fn cld_919_a_foreign_record_at_the_proofs_name_stays() {
    let r = rig("foreign", LIVE).await;
    let theirs = RecordSet {
        name: r.proof(),
        rtype: RecordType::Txt,
        ttl: 300,
        values: vec!["someone else's".to_owned()],
    };
    r.fake.seed(theirs.clone());
    r.at(0).await;
    assert_eq!(r.zone(), Some(theirs));
    assert_eq!(r.fake.writes(), 0);
    assert_eq!(r.state(0)["state"], "failed");
    assert!(r.stored().is_none());
}

/// Ten names are ten records, and a provider's entry takes five writes a minute by default: the order
/// waits for the limit, and so does the clean-up. A limit that frees no place in time ends the order,
/// and it says why.
#[tokio::test]
async fn cld_903_the_writes_are_paced_by_the_providers_limit() {
    let r = rig("paced", LIVE).await;
    let names: Vec<String> = (0..10).map(|n| format!("n{n}.example.net")).collect();
    r.change(|c| {
        c.dns_provider[0].max_writes_per_minute = 5;
        c.dns_provider[0].max_writes_per_hour = 30;
        c.certificate[0].name = wrendns_config::SafeString::new("cluster").unwrap();
        c.certificate[0].names = (names.iter())
            .map(|n| wrendns_config::SafeString::new(n).unwrap())
            .collect();
    });
    let first = || r.op(CertificateAction::Status, 0).unwrap()["items"][0]["state"].clone();
    r.at(0).await;
    assert_eq!(first()["state"], "valid", "{}", first());
    assert_eq!(r.fake.writes(), 20, "ten written and ten taken away");
    for n in &names {
        let there = r.fake.get(&format!("_acme-challenge.{n}"), RecordType::Txt);
        assert_eq!(there, None, "{n}");
    }
    // 20 of the 30 writes of an hour are used. A second order writes its proofs with the rest and can't
    // take them away; a third can't write at all. An hour is too long to wait.
    for t in [1, 2] {
        r.op(
            CertificateAction::Renew {
                name: "cluster".to_owned(),
                dry_run: false,
            },
            t,
        )
        .unwrap();
        r.at(t).await;
    }
    let s = first();
    assert_eq!(s["state"], "failed", "{s}");
    assert!(
        s["reason"].as_str().unwrap().contains("writes an hour"),
        "{s}"
    );
}

/// Only what was ordered is proved: an authority that asks about another name gets nothing written.
#[tokio::test]
async fn cld_903_a_proof_for_another_name_is_refused() {
    let r = rig("other", LIVE).await;
    r.ca.set(|k| k.asks_about = Some("www.example.net".to_owned()));
    r.at(0).await;
    let s = r.state(0);
    assert!(s["reason"].as_str().unwrap().contains("not ordered"), "{s}");
    assert_eq!(r.fake.writes(), 0);
}

/// An operator may change a location's domain, and that must order nothing: the certificate stays, and is
/// renewed, for the names an admin confirmed. The change itself is not refused; health and the list ask
/// an admin, whose write of the entry confirms the names and orders them. The same for an entry in a
/// file that has no names.
#[tokio::test]
async fn cld_903_only_an_admin_makes_a_change_of_names_an_order() {
    let text = toml("pins", LIVE);
    let (_, rest) = text.split_once("[[dns_provider]]").unwrap();
    let (base, _) = rest.split_once("[[certificate]]").unwrap();
    let h = harness(&format!("[[dns_provider]]{base}"));
    store_secret(&h).await;
    let r = rig_on("pins", h).await;
    let place = |domain: &str| json!({"domain": domain, "networks": ["192.0.2.0/24"]});
    let (at, uri) = ("/api/v1/locations/pins", "/api/v1/certificates/pins");
    let (s, _, v) = r.h.call("PUT", at, Some(&place("example.net"))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let entry = json!({"provider": "fake-pins", "agree_terms": true, "staging": false});
    let (s, _, v) = r.h.call("PUT", uri, Some(&entry)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let old = ["*.pins.example.net", "pins.example.net"].map(str::to_owned);
    assert_eq!(v["after"]["names"], json!(old), "the write confirms them");
    r.at(0).await;
    let asked = || -> Vec<_> { r.ca.orders().into_iter().map(|o| o.0).collect() };
    assert_eq!(asked(), [old.to_vec()]);
    assert_eq!(r.health(0), Vec::new());

    let op = token(&r.h, "olive-pins", Role::Operator, None);
    let there = place("lab.example.net");
    let req = req_from(&op, [127, 0, 0, 1], "PUT", at, Some(&there));
    let (s, _, v) = json_of(&r.h, req).await;
    assert_eq!(s, StatusCode::OK, "the change is not refused: {v}");
    r.at(10).await;
    assert_eq!(asked().len(), 1, "it orders nothing");
    let new = ["*.pins.lab.example.net", "pins.lab.example.net"].map(str::to_owned);
    let list = r.op(CertificateAction::Status, 10).unwrap();
    assert_eq!(list["items"][0]["names"], json!(old));
    assert_eq!(list["items"][0]["newNames"], json!(new));
    let said = r.health(10);
    assert_eq!(said[0].1, "certificate_unconfirmed", "{said:?}");
    assert!(said[0].2.contains(&new[1]), "{said:?}");
    r.at(61 * DAY).await;
    assert_eq!(asked()[1..], [old.to_vec()], "renewed as confirmed");

    // Names that are neither the location's nor the confirmed ones are refused.
    let mut other = entry.clone();
    other["names"] = json!(["*.pins.example.org", "pins.example.org"]);
    let (s, _, v) = r.h.call("PUT", uri, Some(&other)).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    // An admin may change something else and leave the names as they are.
    other["names"] = json!(old);
    let (s, _, v) = r.h.call("PUT", uri, Some(&other)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    r.at(61 * DAY + 10).await;
    assert_eq!(asked().len(), 2);
    other["names"] = json!(new);
    let (s, _, v) = r.h.call("PUT", uri, Some(&other)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    r.at(61 * DAY + 20).await;
    assert_eq!(asked()[2..], [new.to_vec()], "an admin's yes orders them");
    assert_eq!(r.health(61 * DAY + 20), Vec::new());
}

/// An entry in a file is ordered only when it has its names, and "renew now" does not stand in for them.
#[tokio::test]
async fn cld_903_an_entry_in_a_file_without_names_is_not_ordered() {
    let r = rig("bare", LIVE).await;
    r.change(|c| c.certificate[0].names.clear());
    r.at(0).await;
    assert_eq!(r.ca.orders().len(), 0);
    assert_eq!(r.health(0)[0].1, "certificate_unconfirmed");
    let e = r.renew(false, 0).unwrap_err();
    assert!(e.detail.contains("confirmed"), "{}", e.detail);
}

/// A restored node may be the second of its kind: it orders nothing, and does not even make an account,
/// until an admin orders on it. A node that has the account key follows a cluster, and one without an
/// entry has nothing to ask.
#[tokio::test]
async fn cld_903_a_restored_node_waits_for_an_admin() {
    // What a real restore leaves in the data directory.
    let old = tempfile::tempdir().unwrap();
    let data = old.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("anomaly.json"), b"{\"v\":1}").unwrap();
    let conf = old.path().join("wrendns.toml");
    let text = format!("[node]\nname = \"n\"\ndata_dir = '{}'\n", data.display());
    std::fs::write(&conf, &text).unwrap();
    let cfg = wrendns_config::Loader::new()
        .file(&conf)
        .load()
        .unwrap()
        .config;
    let out = old.path().join("b.ttbk");
    crate::backup::create(&[conf], &cfg, false, &out).unwrap();
    let new = old.path().join("new");
    crate::backup::restore(&out, Some(&new.join("data")), Some(&new.join("etc")), false).unwrap();
    let note = "certificates.restored";
    assert!(new.join("data").join(note).exists());

    let r = rig("back", LIVE).await;
    let here = r.h.dir_path().join(note);
    std::fs::copy(new.join("data").join(note), &here).unwrap();
    for t in [0, 30 * DAY] {
        r.at(t).await;
        super::restored::settle(&r.h.src);
    }
    assert_eq!((r.ca.accounts(), r.fake.calls().len()), (0, 0));
    let s = r.state(0);
    assert!(s["waits"].as_str().unwrap().contains("restored"), "{s}");
    assert_eq!(r.health(0)[0].1, "certificate_unconfirmed");
    r.renew(true, 0).unwrap();
    assert!(here.exists(), "a dry run is no yes");
    r.renew(false, 0).unwrap();
    assert!(!here.exists());
    r.at(0).await;
    assert_eq!(r.state(0)["state"], "valid", "{}", r.state(0));
    assert_eq!(r.state(0)["waits"], Value::Null);

    // It has the account key: nothing is asked.
    super::restored::mark(r.h.dir_path()).unwrap();
    assert_eq!(super::restored::asks(&r.h.src), None);
    super::restored::settle(&r.h.src);
    assert!(!here.exists());
    // Stored entries that can't be used leave none in the configuration: the note stays.
    let r = rig("back3", LIVE).await;
    r.change(|c| c.certificate.clear());
    let state = r.h.auth.state();
    let kind = crate::managed::CERTIFICATE;
    state
        .put_managed(kind, "back3", "?", None, None, 1, "x")
        .unwrap();
    super::restored::mark(r.h.dir_path()).unwrap();
    super::restored::settle(&r.h.src);
    assert!(r.h.dir_path().join(note).exists());
    // No entry: the note is of no use.
    let r = rig("back2", LIVE).await;
    r.change(|c| c.certificate.clear());
    super::restored::mark(r.h.dir_path()).unwrap();
    super::restored::settle(&r.h.src);
    assert!(!r.h.dir_path().join(note).exists());
}

/// A provider in dry run writes nothing, so nothing is ordered with it and "renew now" says why.
#[tokio::test]
async fn cld_903_a_provider_in_dry_run_orders_nothing() {
    let r = rig("dry", LIVE).await;
    r.change(|c| c.dns_provider[0].dry_run = true);
    let e = r.renew(false, 0).unwrap_err();
    assert!(e.detail.contains("dry run"), "{}", e.detail);
    r.at(0).await;
    assert_eq!(r.fake.writes(), 0);
    assert!(r.stored().is_none());
    // An entry that is off is not ordered, not even by an admin.
    r.change(|c| c.certificate[0].enabled = false);
    let e = r.renew(false, 0).unwrap_err();
    assert!(e.detail.contains("is off"), "{}", e.detail);
    let n = r.ca.orders().len();
    r.at(30 * DAY).await;
    assert_eq!(r.ca.orders().len(), n);
    assert_eq!(r.state(0)["state"], "off");
}

/// The proof of a delegated location goes into the validation zone, and nothing into the public one.
#[tokio::test]
async fn cld_903_a_delegated_zone_is_proved_in_the_validation_zone() {
    let text = toml("deleg", LIVE)
        .replace("zone = \"example.net\"", "zone = \"acme.example.org\"")
        .replace(
            "[[listen]]",
            "[[dns_provider]]\nname = \"byhand\"\nkind = \"delegated\"\nzone = \"example.net\"\ndelegated_to = \"fake-deleg\"\n[[listen]]",
        )
        .replace("provider = \"fake-deleg\"\nagree", "provider = \"byhand\"\nagree");
    let h = harness(&text);
    store_secret(&h).await;
    let ca = fake_ca::start("fake-deleg", "acme.example.org").await;
    fake_ca::also("byhand", &ca);
    let to = wrendns_config::challenge_target("deleg", "acme.example.org");
    ca.set(|k| {
        k.cname
            .insert("_acme-challenge.deleg.example.net".to_owned(), to.clone());
        k.stale_nonces = 2;
        k.processing = 2;
    });
    let w = Worker::default();
    w.tick(&h.src, unix_now()).await;
    assert_eq!(ca.faults(), Vec::<String>::new());
    assert!(store::stored_chain(&h.src, "deleg").is_some());
    let fake = fake::for_entry("fake-deleg", "acme.example.org");
    let names: Vec<_> = fake.calls().into_iter().filter_map(|c| c.name).collect();
    assert!(
        !names.is_empty() && names.iter().all(|n| *n == to),
        "{names:?}"
    );
}

/// One issuer: the primary with its lease. A replica, an emergency primary and a primary that lost its
/// lease order nothing, and "renew now" there says why.
#[tokio::test]
async fn cld_903_only_the_primary_with_its_lease_orders() {
    use wrendns_cluster::node::Role as Node;
    let (cluster, _dir) = lone_primary("api");
    let h = harness_in(&toml("roles", LIVE), Some(Arc::clone(&cluster)));
    store_secret(&h).await;
    let r = rig_on("roles", h).await;
    for role in [Node::Replica, Node::Emergency] {
        cluster.set_role(role, cluster.role().1 + 1).unwrap();
        r.at(0).await;
        let e = r.renew(false, 0).unwrap_err();
        assert_eq!(e.code, Code::Conflict, "{role:?}");
        assert!(e.detail.contains("primary"), "{}", e.detail);
        assert_eq!((r.ca.accounts(), r.fake.calls().len()), (0, 0), "{role:?}");
    }
    cluster
        .set_role(Node::Primary, cluster.role().1 + 1)
        .unwrap();
    r.at(0).await;
    assert!(r.stored().is_some(), "{}", r.state(0));

    let (c, _dir) = crate::secrets_api_tests::primary_without_a_lease();
    let r = rig_on("lease", harness_in(&toml("lease", LIVE), Some(c))).await;
    r.at(0).await;
    let e = r.renew(true, 0).unwrap_err();
    assert!(e.detail.contains("lost touch"), "{}", e.detail);
    assert_eq!((r.ca.accounts(), r.fake.calls().len()), (0, 0));
}

/// An order takes minutes: when the entry or the role changed meanwhile, its result is not stored.
#[tokio::test]
async fn cld_903_a_change_during_the_order_keeps_its_result_out() {
    let r = rig("midway", LIVE).await;
    r.fake.set_latency(Duration::from_millis(150));
    tokio::join!(r.at(0), async {
        while r.fake.writes() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        r.change(|c| c.certificate.clear());
    });
    assert!(r.stored().is_none());
    assert_eq!(r.zone(), None, "the proof is taken away all the same");
    assert!(
        r.h.audit_text().contains("changed while"),
        "{}",
        r.h.audit_text()
    );
}

/// A primary that is replaced while its order runs stops there: it writes no other proof, does not
/// tell the authority that one is ready, and takes nothing away, because what stands at the name can
/// be the new primary's.
#[tokio::test]
async fn cld_903_a_node_that_lost_its_role_stops_and_deletes_no_proof() {
    use wrendns_cluster::node::Role as Node;
    // Demoted after `writes` of the two proofs.
    for writes in [1, 2] {
        let (cluster, _dir) = lone_primary("api");
        let slug = format!("lost{writes}");
        let h = harness_in(&toml(&slug, LIVE), Some(Arc::clone(&cluster)));
        store_secret(&h).await;
        let r = rig_on(&slug, h).await;
        r.change(|c| {
            c.certificate[0].name = wrendns_config::SafeString::new("cluster").unwrap();
            c.certificate[0].names = ["a.example.net", "b.example.net"]
                .map(|n| wrendns_config::SafeString::new(n).unwrap())
                .to_vec();
        });
        r.fake.set_latency(Duration::from_millis(100));
        tokio::join!(r.at(0), async {
            while r.fake.writes() < writes {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            cluster
                .set_role(Node::Replica, cluster.role().1 + 1)
                .unwrap();
        });
        let ops: Vec<_> = (r.fake.calls().iter())
            .filter(|c| c.op != "list")
            .map(|c| c.op)
            .collect();
        assert_eq!(ops, vec!["ensure"; writes], "{writes}");
        let there = |n: &str| {
            r.fake
                .get(&format!("_acme-challenge.{n}.example.net"), RecordType::Txt)
                .is_some()
        };
        assert_eq!((there("a"), there("b")), (true, writes == 2));
        r.ca.set(|k| assert_eq!(k.told, 0, "{writes}"));
        assert!(!r.h.src.secrets.exists("cert.cluster.chain"));
        let log = r.h.audit_text();
        assert!(log.contains("only the cluster's primary"), "{log}");
        // The primary again: the next order replaces what stayed, and takes it away.
        cluster
            .set_role(Node::Primary, cluster.role().1 + 1)
            .unwrap();
        r.fake.set_latency(Duration::ZERO);
        r.at(DAY + HOUR).await;
        assert!(r.h.src.secrets.exists("cert.cluster.chain"), "{writes}");
        assert!(!there("a") && !there("b"));
    }
}

/// What a member does with the stored pair: a file only it can read while a listener names the entry,
/// nothing of half a renewal, and no file once no listener does.
#[tokio::test]
async fn cld_920_a_member_keeps_the_key_only_while_a_listener_uses_it() {
    let r = rig("member", LIVE).await;
    r.at(0).await;
    let file = store::file(r.h.dir_path(), "member");
    let first = std::fs::read_to_string(&file).unwrap();
    assert!(first.contains("PRIVATE KEY"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // Another key without its chain has arrived: the pair in use stays.
    let key = rcgen::KeyPair::generate().unwrap();
    store::put(
        &r.h.src,
        "cert.member.key".to_owned(),
        zeroize::Zeroizing::new(key.serialize_pem()),
    )
    .await
    .unwrap();
    store::install(&r.h.src, r.t0);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), first);
    assert!(store::serving("member").is_loaded());
    r.change(|c| c.listen.clear());
    store::install(&r.h.src, r.t0);
    assert!(!file.exists());
}

/// A member looks at a stored pair itself before it serves it: one with another entry's names, one that
/// has ended or one that does not count yet replaces nothing, though its key fits.
#[tokio::test]
async fn cld_920_a_member_judges_a_stored_pair_before_it_serves_it() {
    let r = rig("judged", LIVE).await;
    r.at(0).await;
    let file = store::file(r.h.dir_path(), "judged");
    let have = std::fs::read_to_string(&file).unwrap();
    let time = |s: i64| time::OffsetDateTime::from_unix_timestamp(r.t0 + s).unwrap();
    let own = ["*.judged.example.net", "judged.example.net"];
    let elsewhere = ["*.judged.example.org", "judged.example.org"];
    let cases: [(&[&str], i64, i64, bool); 6] = [
        (&["nas.judged.example.net"], -HOUR, DAY, false),
        (
            &["*.other.example.net", "other.example.net"],
            -HOUR,
            DAY,
            false,
        ),
        (&own, -2 * DAY, -DAY, false),
        (&own, DAY, 2 * DAY, false),
        (&own, -HOUR, DAY, true),
        // The location had another domain when it was ordered.
        (&elsewhere, -HOUR, DAY, true),
    ];
    let mut last = have;
    for (names, from, to, taken) in cases {
        let key = rcgen::KeyPair::generate().unwrap();
        let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
        let mut p = rcgen::CertificateParams::new(names).unwrap();
        (p.not_before, p.not_after) = (time(from), time(to));
        let chain = p.self_signed(&key).unwrap().pem();
        store::keep(&r.h.src, "judged", &chain, &key).await.unwrap();
        store::install(&r.h.src, r.t0);
        let now = std::fs::read_to_string(&file).unwrap();
        assert_eq!(now != last, taken, "{:?} {from} {to}", p.subject_alt_names);
        let said = r
            .health(0)
            .into_iter()
            .find(|x| x.1 == "certificate_refused");
        assert_eq!(said.is_none(), taken, "{said:?}");
        if from == DAY {
            assert!(said.unwrap().2.contains("clock"));
        }
        last = now;
    }
}

/// A listener can be added in the UI once the node has the certificate it names, and not before: it is
/// tried before it is kept, and one without a certificate would refuse everybody. It has the
/// certificate at once, though no listener named it until then; changing only the certificate counts
/// as a change.
#[tokio::test(flavor = "multi_thread")]
async fn cld_903_a_listener_added_in_the_ui_has_the_certificate_at_once() {
    use crate::guarded::listen;
    let r = rig("added", LIVE).await;
    r.change(|c| c.listen.clear());
    let want =
        |tls: Value| json!({"listeners": [{"proto": "dot", "addr": "127.0.0.1:8853", "tls": tls}]});
    let ours = want(json!({"certificate": "added"}));
    let list = listen::parse(&ours).unwrap();
    assert_eq!(list[0].certificate.as_ref().unwrap().as_str(), "added");
    assert_eq!(
        listen::to_value(&list)["listeners"][0]["tls"],
        json!({"certificate": "added"})
    );
    assert!(
        listen::parse(&want(
            json!({"certificate": "added", "cert": "/a", "key": "/b"})
        ))
        .is_err()
    );
    let judge = |r: &Rig| {
        let cfg = r.h.src.config.load();
        listen::evaluate(&cfg, "n", &ours, &[], "n", &listen::Env::read(), None)
    };
    let e = judge(&r).err().unwrap();
    assert!(
        e.detail.contains("no certificate `added` yet"),
        "{}",
        e.detail
    );
    // The same listener with another certificate is a changed one, not one that is kept as it is.
    r.change(|c| {
        c.listen.clone_from(&list);
        c.listen[0].certificate = Some(wrendns_config::SafeString::new("another").unwrap());
    });
    let e = judge(&r).err().unwrap();
    assert!(
        e.detail.contains("no certificate `added` yet"),
        "{}",
        e.detail
    );
    r.change(|c| c.listen.clear());
    r.at(0).await;
    judge(&r).unwrap();
    let mut cfg = (*r.h.src.config.load_full()).clone();
    cfg.listen.clone_from(&list);
    let (_run, _, [port, ..]) = crate::server::tests::listeners_without_files(&cfg).await;
    dial(&r.ca, "added", port).await.unwrap();
    assert!(
        !store::file(r.h.dir_path(), "added").exists(),
        "no listener is kept yet"
    );
}

/// An entry that is gone leaves its pair until the certificate has ended; then the key is deleted too.
#[tokio::test]
async fn cld_920_an_ended_certificate_of_a_removed_entry_is_deleted_with_its_key() {
    let r = rig("gone", LIVE).await;
    r.at(0).await;
    let there = |n: &str| r.h.src.secrets.exists(n);
    r.ca.set(|k| k.hidden = true);
    r.at(100 * DAY).await;
    assert!(there("cert.gone.key"), "an entry's stays, ended or not");
    let r = rig("gone2", LIVE).await;
    r.at(0).await;
    let there = |n: &str| r.h.src.secrets.exists(n);
    r.change(|c| c.certificate.clear());
    r.at(89 * DAY).await;
    assert!(there("cert.gone2.key") && there("cert.gone2.chain"));
    r.at(90 * DAY).await;
    assert!(!there("cert.gone2.key") && !there("cert.gone2.chain"));
    assert!(there(store::ACCOUNT), "the account stays");
}

/// Admin only and never an agent, on every write route; everyone signed in sees the state.
#[tokio::test]
async fn cld_903_writes_are_admin_only_and_never_an_agents() {
    let r = rig("authz", LIVE).await;
    let h = &r.h;
    let every: Vec<&str> = auth::agent::SCOPES.iter().map(|(n, _)| *n).collect();
    let agent = token(h, "bot-cert", Role::Admin, Some(&every.join(" ")));
    let op = token(h, "olive-cert", Role::Operator, None);
    let viewer = token(h, "vic-cert", Role::Viewer, None);
    let body = json!({"provider": "fake-authz", "agree_terms": true});
    for (who, bearer, code) in [
        ("operator", &op, "forbidden"),
        ("viewer", &viewer, "forbidden"),
        ("agent", &agent, "agent_not_allowed"),
    ] {
        for (m, uri, b) in [
            ("PUT", "/api/v1/certificates/authz", Some(&body)),
            ("PUT", "/api/v1/certificates/authz?dryRun=true", Some(&body)),
            ("DELETE", "/api/v1/certificates/authz", None),
            ("POST", "/api/v1/certificates/authz/renew", None),
            ("POST", "/api/v1/certificates/authz/renew?dryRun=true", None),
        ] {
            let (s, _, v) = json_of(h, req_from(bearer, [127, 0, 0, 1], m, uri, b)).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{who} {m} {uri}: {v}");
            assert_eq!(v["code"], code, "{who} {m} {uri}: {v}");
        }
        let get = req_from(bearer, [127, 0, 0, 1], "GET", "/api/v1/certificates", None);
        let (s, _, v) = json_of(h, get).await;
        assert_eq!(s, StatusCode::OK, "{who}: {v}");
        assert_eq!(v["items"][0]["name"], "authz");
        assert_eq!(v["items"][0]["state"]["state"], "waiting", "{v}");
        assert_eq!(v["items"][0]["listeners"], json!(["dot://127.0.0.1:8853"]));
    }
    // The plan checks the role itself, for a write that another node forwards.
    for (role, agent, code) in [
        (Some(Role::Operator), None, Code::Forbidden),
        (None, None, Code::UpgradeRequired),
        (Some(Role::Admin), Some("bot"), Code::AgentNotAllowed),
    ] {
        let w = wrendns_api::ManagedWrite {
            session: false,
            kind: wrendns_api::ManagedKind::Certificate,
            name: "authz".into(),
            body: None,
            dry_run: true,
            expect: None,
            by: "x".into(),
            simulate: None,
            role,
            role_name: None,
            agent: agent.map(str::to_owned),
            origin: None,
            node_view: None,
        };
        let e = super::settings::plan(&h.src, h.auth.state(), &w)
            .err()
            .unwrap();
        assert_eq!(e.code, code);
    }
}

/// The entry through the API: a dry run changes nothing, a write is stored and audited, a bad one names
/// the field, the agreement is needed, and a file's entry is read-only.
#[tokio::test]
async fn cld_903_the_entry_is_a_managed_audited_write() {
    let text = toml("api", "");
    let (base, _) = text.split_once("[[certificate]]").unwrap();
    let h = harness(base);
    store_secret(&h).await;
    let uri = "/api/v1/certificates/api";
    let good = json!({"provider": "fake-api", "agree_terms": true});
    let (s, _, v) = h
        .call("PUT", &format!("{uri}?dryRun=true"), Some(&good))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let says = v["impact"].as_str().unwrap();
    assert!(
        says.contains("*.api.example.net") && says.contains("public for ever"),
        "{says}"
    );
    assert_eq!(h.src.config.load().certificate, []);
    for (bad, says) in [
        (
            json!({"provider": "fake-api", "agree_terms": false}),
            "agree",
        ),
        (json!({"provider": "nobody", "agree_terms": true}), "nobody"),
        (
            json!({"provider": "fake-api", "agree_terms": true, "names": ["a.example.net"]}),
            "names",
        ),
        (
            json!({"provider": "fake-api", "agree_terms": true, "key": "x"}),
            "key",
        ),
    ] {
        let (s, _, v) = h.call("PUT", uri, Some(&bad)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad}: {v}");
        assert!(v["detail"].as_str().unwrap().contains(says), "{v}");
    }
    let (s, _, v) = h.call("PUT", uri, Some(&good)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let live = h.src.config.load_full();
    assert!(live.certificate[0].staging, "staging first");
    // A change without `names` keeps the ones confirmed, whatever the location has now.
    let mut moved = (*h.src.file_config.load_full()).clone();
    moved.location[0].domain = Some(wrendns_config::SafeString::new("example.org").unwrap());
    let was = live.certificate[0].order_names();
    let file = h.src.file_config.load_full();
    h.src.file_config.store(Arc::new(moved));
    let (s, _, v) = h
        .call("PUT", &format!("{uri}?dryRun=true"), Some(&good))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["after"]["names"], json!(was), "{v}");
    h.src.file_config.store(file);
    assert!(h.audit_text().contains("certificate"));
    let (s, _, v) = h.call("DELETE", uri, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(h.src.config.load().certificate, []);
    let (s, _, _) = h.call("DELETE", uri, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let h = harness(&toml("filed", ""));
    let (s, _, v) = h.call("DELETE", "/api/v1/certificates/filed", None).await;
    assert_eq!(
        (s, &v["code"]),
        (StatusCode::CONFLICT, &json!("set_by_file"))
    );
}

/// AC 5, CLD-920: no key (the account's or a certificate's) is in any answer of the API, an MCP result,
/// an audit entry, a health reason, a support package or what `ctl` prints, and no route offers one.
#[tokio::test]
async fn cld_920_no_key_is_in_any_answer() {
    let r = rig("keys", LIVE).await;
    r.at(0).await;
    let h = &r.h;
    let mut keys = Vec::new();
    for name in [store::ACCOUNT, "cert.keys.key"] {
        let pem = h.src.secrets.get_pem(name).unwrap().expose().to_owned();
        // Lines of the key's base64, wherever a text breaks them.
        let lines: Vec<String> = (pem.lines())
            .filter(|l| !l.starts_with("-----") && l.len() > 30)
            .map(|l| l[..30].to_owned())
            .collect();
        assert_ne!(lines, Vec::<String>::new());
        keys.extend(lines);
    }
    let mut seen = vec![h.audit_text(), format!("{:?}", r.health(89 * DAY))];
    let doc: Value = serde_json::from_str(wrendns_api::openapi_document()).unwrap();
    let mut asked = 0;
    for (path, item) in doc["paths"].as_object().unwrap() {
        if item.get("get").is_none() || path.contains("stream") {
            continue;
        }
        for name in ["keys", "cert.keys.key", store::ACCOUNT] {
            let uri = path
                .split('/')
                .map(|p| if p.starts_with('{') { name } else { p })
                .collect::<Vec<_>>()
                .join("/");
            let (_, _, text) = h.send(h.request("GET", &uri, None)).await;
            seen.push(format!("{uri}: {text}"));
            asked += 1;
            if uri == *path {
                break;
            }
        }
        assert!(
            !path.contains("certificates/") || !path.contains("key"),
            "{path}"
        );
    }
    assert!(asked > 100, "{asked}");
    let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "get_certificate_status", "arguments": {}}});
    let (s, _, text) = h.send(h.request("POST", "/mcp", Some(&call))).await;
    assert!(s == StatusCode::OK && text.contains("keys"), "{s} {text}");
    seen.push(text);
    // `wrendns ctl` against the running API, as text and as JSON.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let app = (h.app.clone()).into_make_service_with_connect_info::<std::net::SocketAddr>();
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    for json_out in [false, true] {
        use crate::ctl::{CtlCommand, SecretsCmd};
        let get = |path: &str| CtlCommand::Get {
            path: path.to_owned(),
            params: Vec::new(),
        };
        for (cmd, says) in [
            (CtlCommand::Status, ""),
            (CtlCommand::Secrets(SecretsCmd::List), "cert.keys.key"),
            (get("certificates"), "keys"),
            (get("secrets"), "cert.keys.key"),
            (get("config/entries"), ""),
        ] {
            let out = crate::ctl::run(&base, None, &h.bearer, cmd, json_out).await;
            let out = out.unwrap();
            assert!(out.contains(says), "{says}: {out}");
            seen.push(out);
        }
        for path in ["secrets/cert.keys.key", "certificates/keys/key"] {
            let out = crate::ctl::run(&base, None, &h.bearer, get(path), json_out).await;
            seen.push(out.unwrap_or_else(|e| e));
        }
    }
    server.abort();
    let req = wrendns_api::model::SupportPackageRequest {
        level: Some("none".into()),
        reveal: Vec::new(),
        query_sample: 0,
        keep_map: false,
        cluster: false,
    };
    let (pkg, _) = crate::support::offline(&h.src.config.load(), &req).unwrap();
    for f in wrendns_support::archive::read_tar_gz(&pkg.archive).unwrap() {
        seen.push(String::from_utf8_lossy(&f.data).into_owned());
    }
    for text in seen {
        assert!(!text.contains("PRIVATE KEY"), "{text}");
        for k in &keys {
            assert!(!text.contains(k.as_str()), "a key came back: {text}");
        }
    }
}

/// The first entry waits for every member's build, and so does an action on a mixed cluster.
#[tokio::test]
async fn cld_903_the_first_entry_waits_for_every_members_build() {
    use wrendns_cluster::gate::Feature;
    let after = crate::credential_tests::config(&toml("gate", LIVE));
    let mut before = after.clone();
    before.certificate.clear();
    let (alone, _dir) = lone_primary("api");
    crate::upgrade_gate::enforce_certificates(Some(&alone), &before, &after).unwrap();
    let known: Vec<String> = wrendns_cluster::gate::own_features()
        .into_iter()
        .filter(|f| f != "certificates")
        .collect();
    let old = crate::secrets_api_tests::pair_features("1.1.0", "1.1.0-edge.40", Some(known)).await;
    let primary = Arc::clone(&old.primary);
    let why =
        crate::upgrade_gate::enforce_certificates(Some(&primary), &before, &after).unwrap_err();
    assert!(why.contains("certificates"), "{why}");
    crate::upgrade_gate::enforce_certificates(Some(&primary), &after, &after).unwrap();
    // The issuer itself waits too, and so does an action that crosses the cluster.
    let h = harness_in(&toml("gate", LIVE), Some(Arc::clone(&primary)));
    assert!(super::issuer(&h.src).unwrap_err().contains("certificates"));
    let op = CertificateOp {
        action: CertificateAction::Status,
        by: "ada".to_owned(),
        remote: None,
        reason: None,
    };
    let e = crate::forward::certificate_op(primary, None, op)
        .await
        .unwrap_err();
    assert_eq!(e.code, Code::UpgradeRequired);
    // The start-up hold takes the certificates out with their table, the providers or the locations.
    for f in [
        Feature::Certificates,
        Feature::Locations,
        Feature::DnsProviders,
    ] {
        let mut held = after.clone();
        crate::upgrade_gate::strip(&mut held, f);
        assert_eq!(held.certificate.len(), 0, "{f:?}");
    }
    let dir = tempfile::tempdir().unwrap();
    before.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
    let cluster = wrendns_cluster::node::dir_of(dir.path());
    std::fs::create_dir_all(&cluster).unwrap();
    std::fs::write(
        cluster.join("published-config.json"),
        serde_json::to_vec(&json!({"certificate": after.certificate})).unwrap(),
    )
    .unwrap();
    assert!(crate::replication::published_features(&before).contains(&Feature::Certificates));
}

/// No build that runs tests can reach Let's Encrypt: an entry without a fake authority gets an address
/// that nothing answers.
#[tokio::test]
async fn cld_903_no_test_build_can_reach_the_real_authority() {
    let h = harness(&toml("alone", LIVE));
    store_secret(&h).await;
    let e = h.src.config.load().certificate[0].clone();
    assert_eq!(super::ca(&e).directory, "https://127.0.0.1:1/dir");
    let w = Worker::default();
    w.tick(&h.src, unix_now()).await;
    assert!(store::stored_chain(&h.src, "alone").is_none());
}

/// A resolver that gives these addresses for every name.
struct Fixed(Vec<std::net::IpAddr>);

impl wrendns_filter::fetch::Resolve for Fixed {
    fn resolve<'a>(
        &'a self,
        _: &'a str,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<Vec<std::net::IpAddr>, String>> + Send + 'a>>
    {
        Box::pin(async { Ok(self.0.clone()) })
    }
}

/// The authority's answers name the next address. The node calls it at the directory's own origin, or over
/// HTTPS at a public host, and nowhere else: not a machine in the home network, and nothing in clear.
#[tokio::test]
async fn cld_903_the_authority_can_send_the_node_to_public_hosts_only() {
    use super::order::{PublicOnly, elsewhere};
    use wrendns_filter::fetch::Resolve;
    let uri = |s: &str| s.parse::<axum::http::Uri>().unwrap();
    let see = |to: &str| elsewhere(&uri("https://ca.example.net/dir"), &uri(to));
    assert_eq!(see("https://ca.example.net/order/1"), Ok(false));
    assert_eq!(see("https://CA.example.net:443/order/1"), Ok(false));
    for other in [
        "https://ca.example.net:8443/x",
        "https://other.example.net/x",
    ] {
        assert_eq!(see(other), Ok(true), "{other}");
    }
    for bad in [
        "http://ca.example.net/order/1",
        "http://other.example.net/x",
        "https://192.0.2.1/x",
        "https://127.0.0.1/x",
        "https://[::1]/x",
        "/order/1",
    ] {
        assert!(see(bad).is_err(), "{bad}");
    }
    // A name counts by the addresses it has.
    let home: std::net::IpAddr = "192.0.2.1".parse().unwrap();
    let public: std::net::IpAddr = "1.1.1.1".parse().unwrap();
    let e = PublicOnly(Arc::new(Fixed(vec![home]))).resolve("a").await;
    assert!(e.unwrap_err().contains("no public address"));
    let some = PublicOnly(Arc::new(Fixed(vec![home, public])))
        .resolve("a")
        .await;
    assert_eq!(some.unwrap(), [public]);

    // And in an order: the request for the certificate is not sent there.
    let r = rig("sent", LIVE).await;
    r.ca.set(|k| k.finalize_at = Some("https://192.0.2.1/finalize".to_owned()));
    r.at(0).await;
    let s = r.state(0);
    assert!(
        s["reason"]
            .as_str()
            .unwrap()
            .contains("not a public address"),
        "{s}"
    );
    assert_eq!(r.zone(), None, "the proof is taken away");
}

/// Every name server has to show every value, with authority.
#[test]
fn cld_903_the_proof_is_waited_for_at_every_name_server() {
    use super::order::judge;
    use crate::authoritative::{LookupError, Reply, ServerReport};
    // The wire form of an answer with the TXT records `values` at `a.example`.
    let reply = |aa: bool, values: &[&str]| {
        let name = b"\x01a\x07example\x00";
        let mut m = vec![
            0,
            1,
            0x84,
            0,
            0,
            1,
            0,
            u8::try_from(values.len()).unwrap(),
            0,
            0,
            0,
            0,
        ];
        m.extend(name);
        m.extend([0, 16, 0, 1]);
        for v in values {
            let n = u8::try_from(v.len()).unwrap();
            m.extend(name);
            m.extend([0, 16, 0, 1, 0, 0, 0, 60, 0, n + 1, n]);
            m.extend(v.as_bytes());
        }
        Ok(Reply::of(aa, m))
    };
    let at = |server: &str, outcome| ServerReport {
        server: server.to_owned(),
        addr: "192.0.2.53".parse().unwrap(),
        outcome,
    };
    let want = ["x".to_owned(), "y".to_owned()];
    let see = |r: &[ServerReport]| judge(r, "a.example", &want);
    let good = || at("ns1", reply(true, &["y", "other", "x"]));
    assert_eq!(see(&[good(), at("ns2", reply(true, &["x", "y"]))]), Ok(()));
    // One address of a server may be out of reach, not all of them.
    let gone = || Err(LookupError::Timeout);
    assert_eq!(see(&[good(), at("ns1", gone())]), Ok(()));
    for bad in [
        gone(),
        reply(true, &["x"]),
        reply(true, &[]),
        reply(false, &["x", "y"]),
    ] {
        let e = see(&[good(), at("ns2", bad)]).unwrap_err();
        assert!(e.contains("ns2") && !e.contains("ns1"), "{e}");
    }
    let e = see(&[good(), at("ns1", reply(true, &["x"]))]).unwrap_err();
    assert!(e.contains("ns1"), "one of its addresses is behind: {e}");
    assert!(see(&[]).is_err(), "nobody was asked");
}

// REQ: API-918 (design `companion-certificates`, sections 3 to 6) - the order with a companion's
// request, and the revocation.

/// The companion's name, in the rig's zone.
const FILMS: &str = "films.example.net";

/// The caller's say in an order: refuses at one step, and keeps what it was asked and given.
#[derive(Default)]
struct Say {
    refuse: Option<Step>,
    /// It can't keep the order's address.
    forgetful: bool,
    asked: std::sync::Mutex<Vec<Step>>,
    sent: std::sync::Mutex<Vec<String>>,
    signed: std::sync::Mutex<Vec<String>>,
    /// Where to look for the proof when the chain arrives, and what was there.
    zone: Option<Arc<FakeProvider>>,
    proved: std::sync::Mutex<Vec<bool>>,
}

impl Guard for Say {
    fn check(&self, step: Step) -> Result<(), String> {
        self.asked.lock().unwrap().push(step);
        if self.refuse == Some(step) {
            return Err("the right was taken away".to_owned());
        }
        Ok(())
    }

    fn sent(&self, order: &str) -> Result<(), String> {
        if self.forgetful {
            return Err("it can't be noted".to_owned());
        }
        self.sent.lock().unwrap().push(order.to_owned());
        Ok(())
    }

    fn signed(&self, chain: &str) {
        if let Some(zone) = &self.zone {
            let name = format!("_acme-challenge.{FILMS}");
            let there = zone.get(&name, RecordType::Txt).is_some();
            self.proved.lock().unwrap().push(there);
        }
        self.signed.lock().unwrap().push(chain.to_owned());
    }
}

/// A new key of a companion's, and its request for `name` (under 126 characters).
fn request_for(name: &str) -> Csr {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p = rcgen::CertificateParams::default();
    p.distinguished_name = rcgen::DistinguishedName::new();
    // `subjectAltName`, not critical: SEQUENCE { dNSName }.
    let len = u8::try_from(name.len()).unwrap();
    let names = [&[0x30, len + 2, 0x82, len], name.as_bytes()].concat();
    let extension = rcgen::CustomExtension::from_oid_content(&[2, 5, 29, 17], names);
    p.custom_extensions.push(extension);
    let der = p.serialize_request(&key).unwrap().der().to_vec();
    super::csr::check(&der, name).unwrap()
}

fn companion() -> Csr {
    request_for(FILMS)
}

impl Rig {
    fn entry(&self) -> wrendns_config::CertificateConfig {
        self.h.src.config.load().certificate[0].clone()
    }

    async fn account(&self) -> instant_acme::Account {
        let ca = super::ca(&self.entry());
        super::account(&self.h.src, &ca).await.unwrap()
    }

    /// Another account at the same authority, as a node that was rebuilt has one.
    async fn other_account(&self) -> instant_acme::Account {
        let key = super::order::account_key().unwrap();
        let directory = super::ca(&self.entry()).directory;
        super::order::account(&directory, &key).await.unwrap()
    }

    async fn order_of(
        &self,
        account: &instant_acme::Account,
        finish: Finish<'_>,
        replaces: Option<Old<'_>>,
        say: &Say,
    ) -> Result<Got, String> {
        let (cfg, e) = (self.h.src.config.load_full(), self.entry());
        let names = [FILMS.to_owned()];
        let place = |d: &str| e.challenge(&cfg, d);
        let order = Order {
            src: &self.h.src,
            account,
            names: &names,
            replaces,
            finish,
            guard: say,
            who: Who::System {
                cause: "a companion's certificate".to_owned(),
            },
            place: &place,
        };
        order.run(&mut || Ok(())).await
    }

    /// An order for the companion that has to give a chain.
    async fn films(&self, account: &instant_acme::Account, csr: &Csr) -> String {
        let got = self
            .order_of(account, Finish::Theirs(csr), None, &Say::default())
            .await;
        match got {
            Ok(Got::Theirs { chain }) => chain,
            Ok(_) => panic!("not a companion's certificate"),
            Err(e) => panic!("{e}"),
        }
    }

    fn films_proof(&self) -> Option<RecordSet> {
        self.fake
            .get(&format!("_acme-challenge.{FILMS}"), RecordType::Txt)
    }

    fn told(&self) -> usize {
        let mut n = 0;
        self.ca.set(|k| n = k.told);
        n
    }

    fn judged(&self, chain: &str, csr: &Csr, name: &str) -> Result<store::Facts, String> {
        store::judge(
            chain,
            csr.spki(),
            &[name.to_owned()],
            unix_now(),
            false,
            &self.ca.roots(),
        )
    }
}

/// The companion's request goes to the authority as it is: no key is made or stored, the caller is
/// asked before the proof and before the request, and has the chain.
#[tokio::test]
async fn api_918_an_order_sends_the_companions_request_and_makes_no_key() {
    let r = rig("theirs", LIVE).await;
    let (account, csr) = (r.account().await, companion());
    let say = Say {
        zone: Some(Arc::clone(&r.fake)),
        ..Say::default()
    };
    let got = r.order_of(&account, Finish::Theirs(&csr), None, &say).await;
    let Ok(Got::Theirs { chain }) = got else {
        panic!("no chain without a key");
    };
    assert_eq!(r.ca.requests(), [csr.der().to_vec()], "sent unchanged");
    assert_eq!(*say.proved.lock().unwrap(), [true], "before the clean-up");
    assert_eq!(say.sent.lock().unwrap().len(), 1);
    let steps = [Step::Write, Step::Announce, Step::Send];
    assert_eq!(*say.asked.lock().unwrap(), steps);
    assert_eq!(*say.signed.lock().unwrap(), std::slice::from_ref(&chain));
    let f = r.judged(&chain, &csr, FILMS).unwrap();
    assert_eq!(Some(f.leaf), store::leaf_of(&chain));
    let e = r.judged(&chain, &companion(), FILMS).unwrap_err();
    assert!(e.contains("another key"), "{e}");
    let e = r.judged(&chain, &csr, "other.example.net").unwrap_err();
    assert!(e.contains("exactly the names"), "{e}");
    assert_eq!(store::stored(&r.h.src), Vec::<String>::new());
    assert_eq!(r.films_proof(), None);
    assert_eq!(r.ca.faults(), Vec::<String>::new());
}

/// The grant removed, the right taken or the request changed before the request is sent: nothing is
/// signed, and the proof does not stay.
#[tokio::test]
async fn api_918_nothing_is_signed_when_the_caller_says_no() {
    for (slug, step, told) in [
        ("first", Step::Write, 0),
        ("before", Step::Announce, 0),
        ("atlast", Step::Send, 1),
    ] {
        let r = rig(slug, LIVE).await;
        let (account, csr) = (r.account().await, companion());
        let say = Say {
            refuse: Some(step),
            ..Say::default()
        };
        let got = r.order_of(&account, Finish::Theirs(&csr), None, &say).await;
        let why = got.err().unwrap();
        assert!(why.contains("the right was taken away"), "{slug}: {why}");
        assert_eq!(r.told(), told, "{slug}");
        assert!(r.ca.signed().is_empty(), "{slug}");
        assert!(say.sent.lock().unwrap().is_empty(), "{slug}");
        assert!(say.signed.lock().unwrap().is_empty(), "{slug}");
        assert_eq!(r.films_proof(), None, "{slug}");
    }
}

/// An order whose address can't be kept sends no request: its certificate could never be found.
#[tokio::test]
async fn api_918_an_order_that_cannot_be_noted_signs_nothing() {
    let r = rig("unnoted", LIVE).await;
    let (account, csr) = (r.account().await, companion());
    let say = Say {
        forgetful: true,
        ..Say::default()
    };
    let got = r.order_of(&account, Finish::Theirs(&csr), None, &say).await;
    assert_eq!(got.err().unwrap(), "it can't be noted");
    assert_eq!(r.ca.requests(), Vec::<Vec<u8>>::new());
    assert_eq!(r.ca.signed(), Vec::<Vec<u8>>::new());
    assert_eq!(r.films_proof(), None);
}

/// With a proof that the authority still holds there is nothing to announce, and the last look is
/// still made.
#[tokio::test]
async fn api_918_the_last_look_is_made_without_a_new_proof_too() {
    let r = rig("held", LIVE).await;
    r.ca.set(|k| k.reuse = true);
    let (account, csr) = (r.account().await, companion());
    r.films(&account, &csr).await;
    let say = Say {
        refuse: Some(Step::Send),
        ..Say::default()
    };
    let got = r.order_of(&account, Finish::Theirs(&csr), None, &say).await;
    assert_eq!(got.err().unwrap(), "the right was taken away");
    assert_eq!(*say.asked.lock().unwrap(), [Step::Send]);
    assert_eq!(r.ca.signed().len(), 1);
}

/// The request is out and the order fails: the authority may have signed all the same, and the
/// caller can read the order later.
#[tokio::test]
async fn api_918_a_certificate_signed_in_a_failed_order_can_be_read_later() {
    for slug in ["slow", "lost", "nochain"] {
        let r = rig(slug, LIVE).await;
        r.ca.set(|k| match slug {
            "slow" => k.processing = usize::MAX,
            "lost" => k.lost_answer = true,
            _ => k.no_chain = true,
        });
        let (account, csr, say) = (r.account().await, companion(), Say::default());
        let got = r.order_of(&account, Finish::Theirs(&csr), None, &say).await;
        assert!(got.is_err(), "{slug}");
        assert!(say.signed.lock().unwrap().is_empty(), "{slug}");
        let at = say.sent.lock().unwrap()[0].clone();
        if slug != "nochain" {
            if slug == "slow" {
                let still = late_chain(&account, &at).await;
                assert!(matches!(still, Ok(Late::Pending)), "{still:?}");
            }
            r.ca.finish();
        }
        r.ca.set(|k| k.no_chain = false);
        let late = late_chain(&account, &at).await;
        let Ok(Late::Signed(chain)) = late else {
            panic!("{slug}: {late:?}");
        };
        assert_eq!(store::leaf_of(&chain).unwrap(), r.ca.signed()[0], "{slug}");
    }
}

/// A request that never arrived signed nothing.
#[tokio::test]
async fn api_918_an_order_whose_request_did_not_arrive_signed_nothing() {
    let r = rig("unsent", LIVE).await;
    r.ca.set(|k| k.finalize_at = Some("http://192.0.2.1/finalize".to_owned()));
    let (account, csr, say) = (r.account().await, companion(), Say::default());
    let got = r.order_of(&account, Finish::Theirs(&csr), None, &say).await;
    assert!(got.is_err());
    let at = say.sent.lock().unwrap()[0].clone();
    r.ca.set(|k| k.finalize_at = None);
    let late = late_chain(&account, &at).await;
    assert!(matches!(late, Ok(Late::Nothing)), "{late:?}");
    assert_eq!(r.ca.signed(), Vec::<Vec<u8>>::new());
}

/// The certificate is noted also when the rest of the chain is no chain.
#[tokio::test]
async fn api_918_the_certificate_is_read_from_a_chain_that_is_refused() {
    let r = rig("tail", LIVE).await;
    let (account, csr) = (r.account().await, companion());
    let chain = r.films(&account, &csr).await;
    let leaf = store::leaf_of(&chain).unwrap();
    let broken = "-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n";
    for odd in [format!("{chain}{broken}"), chain.repeat(8)] {
        assert_eq!(store::leaf_of(&odd), Some(leaf.clone()));
        assert!(r.judged(&odd, &csr, FILMS).is_err());
    }
}

/// A request for one name never goes into an order for another.
#[tokio::test]
async fn api_918_the_orders_name_is_the_requests() {
    let r = rig("mixed", LIVE).await;
    let account = r.account().await;
    let csr = request_for("a.example.net");
    let got = r
        .order_of(&account, Finish::Theirs(&csr), None, &Say::default())
        .await;
    assert!(got.err().unwrap().contains("another name"));
    assert_eq!((r.ca.orders().len(), r.fake.writes()), (0, 0));
}

/// Whatever the authority signed reaches the caller before it is judged, so that one which is not
/// kept can be noted and revoked. A life of 45 days is judged like any other.
#[tokio::test]
async fn api_918_a_signed_chain_reaches_the_caller_before_it_is_judged() {
    for (slug, says) in [("wrongkey", "another key"), ("over", "not valid now")] {
        let r = rig(slug, LIVE).await;
        let (account, csr, say) = (r.account().await, companion(), Say::default());
        r.ca.set(|k| (k.other_key, k.ended) = (slug == "wrongkey", slug == "over"));
        let got = r.order_of(&account, Finish::Theirs(&csr), None, &say).await;
        let Ok(Got::Theirs { chain }) = got else {
            panic!("{slug}: no chain");
        };
        assert_eq!(say.signed.lock().unwrap().len(), 1, "{slug}");
        let e = r.judged(&chain, &csr, FILMS).unwrap_err();
        assert!(e.contains(says), "{slug}: {e}");
        assert_eq!(r.films_proof(), None, "{slug}");
    }
    let r = rig("short", LIVE).await;
    r.ca.set(|k| k.days = 45);
    let csr = companion();
    let chain = r.films(&r.account().await, &csr).await;
    let f = r.judged(&chain, &csr, FILMS).unwrap();
    assert_eq!(f.not_after - f.not_before, 45 * DAY);
}

/// A renewal names the certificate it replaces only when the account that ordered that one is the
/// present one: the authority refuses it from another.
#[tokio::test]
async fn api_918_the_old_certificate_is_named_only_by_its_own_account() {
    let r = rig("renew", LIVE).await;
    // With renewal information: without it nothing is named at all.
    r.ca.set(|k| k.window = Some((r.t0 + DAY, r.t0 + 2 * DAY)));
    let (account, csr) = (r.account().await, companion());
    let chain = r.films(&account, &csr).await;
    let leaf = store::leaf_of(&chain).unwrap();
    let old = |by| Some(Old { leaf: &leaf, by });
    let say = Say::default();

    let ours = old(Some(account.id()));
    r.order_of(&account, Finish::Theirs(&csr), ours, &say)
        .await
        .map(|_| ())
        .unwrap();
    assert!(r.ca.orders()[1].1.is_some());

    let new = r.other_account().await;
    let unknown = r
        .order_of(&new, Finish::Theirs(&csr), old(None), &say)
        .await;
    assert!(unknown.is_err(), "the authority refuses another account's");
    r.order_of(&new, Finish::Theirs(&csr), old(Some(account.id())), &say)
        .await
        .map(|_| ())
        .unwrap();
    assert_eq!(r.ca.orders()[2].1, None, "an ordinary order");
}

/// The account that ordered a certificate revokes it. Another one has to prove the name first, in an
/// order that asks for nothing.
#[tokio::test]
async fn api_918_a_revocation_by_another_account_works_after_the_proof() {
    let r = rig("revoke", LIVE).await;
    let (account, csr) = (r.account().await, companion());
    let first = store::leaf_of(&r.films(&account, &csr).await).unwrap();
    let second = store::leaf_of(&r.films(&account, &csr).await).unwrap();
    let src = &r.h.src;

    revoke(src, &account, &first, Why::KeyCompromise)
        .await
        .unwrap();
    revoke(src, &account, &first, Why::KeyCompromise)
        .await
        .expect("revoked already is done");
    assert_eq!(r.ca.revoked(), [(first.clone(), 1)]);

    let new = r.other_account().await;
    let e = revoke(src, &new, &second, Why::Superseded).await;
    assert!(
        matches!(&e, Err(Unrevoked::NotAllowed(why)) if why.contains("did not order")),
        "{e:?}"
    );
    let say = Say::default();
    let got = r.order_of(&new, Finish::ProofOnly, None, &say).await;
    assert!(matches!(got, Ok(Got::Proved)));
    assert_eq!(*say.asked.lock().unwrap(), [Step::Write, Step::Announce]);
    assert_eq!(r.ca.signed().len(), 2, "nothing more is signed");
    assert_eq!(r.films_proof(), None);
    revoke(src, &new, &second, Why::Cessation).await.unwrap();
    assert_eq!(r.ca.revoked()[1], (second, 5));
    assert_eq!(r.ca.faults(), Vec::<String>::new());

    let e = revoke(src, &new, b"no certificate", Why::Superseded).await;
    assert!(
        matches!(&e, Err(Unrevoked::Failed(why)) if why.contains("Let's Encrypt")),
        "{e:?}"
    );
}
