// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-929 (T36.7; ADR-1183) — the certificate watch, with certificates made here and a search that
//! runs on this machine. Nothing here asks the real one.

#![allow(clippy::unwrap_used)] // test assertions

use std::collections::VecDeque;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use wrendns_api::Backend as _;

use super::super::binding::{BindingFile, LinkBinding};
use super::super::hosted_cert::tests::{Ca, SITE, ca};
use super::super::sync::identity_of;
use super::*;
use crate::credential_tests::{Harness, harness_in};
use crate::secrets::value::{Kind, SecretValue};
use crate::secrets_api_tests::pair;

const UI: &str = "example.wrendns.net";
const LINKED: u64 = 1_700_000_000;
const KEY: &str = "a-key-of-the-admin";

/// A certificate for `names` that is good from `from` to `to`, DER.
fn made(ca: &Ca, names: &[&str], from: u64, to: u64) -> Vec<u8> {
    let at = |t: u64| time::OffsetDateTime::from_unix_timestamp(t.cast_signed()).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    ca.chain(&key, |p| {
        p.subject_alt_names = (names.iter())
            .map(|n| rcgen::SanType::DnsName((*n).try_into().unwrap()))
            .collect();
        (p.not_before, p.not_after) = (at(from), at(to));
    })
    .remove(0)
}

fn seen(der: &[u8], first_seen: u64) -> CloudCtCertificate {
    CloudCtCertificate {
        first_seen,
        ..read(der).unwrap()
    }
}

fn home<'a>(own: &'a [CloudCertificate], away: &'a [String], resolver: bool) -> Home<'a> {
    Home {
        slug: "example",
        suffix: "wrendns.net",
        linked_at: LINKED,
        own,
        recorded_since: 0,
        away,
        resolver,
    }
}

fn own(c: &CloudCtCertificate, removed: bool) -> CloudCertificate {
    CloudCertificate {
        node_id: "00000000000000aa".into(),
        node: Some("pi-a".into()),
        removed,
        site: SITE.into(),
        key_sha256: c.key_sha256.clone(),
        ..CloudCertificate::default()
    }
}

// Each row of the table of ADR-1183 point 6 as it holds before the cloud's signed log exists.
#[test]
fn cld_929_each_certificate_is_judged_by_its_own_names_key_and_dates() {
    let ca = ca();
    let later = LINKED + 30 * DAY;
    let wild = format!("*.{SITE}");
    let cert = |names: &[&str]| seen(&made(&ca, names, later, later + 90 * DAY), later);
    let says = |c: &CloudCtCertificate, h: &Home<'_>| {
        let (level, reason, _) = judge(c, h, later);
        (level, reason)
    };
    let alone = home(&[], &[], false);
    let site = cert(&[SITE, &wild]);
    assert_eq!(says(&site, &alone), ("severe", "unexplained"));
    assert_eq!(
        says(&site, &home(&[], &[], true)),
        ("warning", "resolver_expected")
    );
    let (mine, gone) = ([own(&site, false)], [own(&site, true)]);
    assert_eq!(says(&site, &home(&mine, &[], false)), ("known", "member"));
    assert_eq!(
        says(&site, &home(&gone, &[], false)),
        ("known", "removed_node")
    );
    for names in [
        &[UI][..],
        &["*.example.wrendns.net"],
        &[SITE, "pi.example.wrendns.net"],
    ] {
        let c = cert(names);
        for resolver in [false, true] {
            assert_eq!(
                says(&c, &home(&[], &[], resolver)),
                ("alarm", "ui_name"),
                "{names:?}"
            );
        }
    }
    // Good for others too: an alarm, also with a member's key and from before the link.
    for names in [
        &["*.wrendns.net"][..],
        &["wrendns.net"],
        &[SITE, "other-dns.wrendns.net"],
        &[UI, "www.example.org"],
        &["notexample.wrendns.net"],
        &["example-dns.wrendns.net.example.org"],
    ] {
        let c = seen(&made(&ca, names, LINKED - DAY, later), LINKED);
        assert_eq!(
            says(&c, &home(&[own(&c, false)], &[], false)),
            ("alarm", "other_names"),
            "{names:?}"
        );
    }
    // From before the link: a warning, the web UI's name included, if it is found within two days.
    let old = |found| seen(&made(&ca, &[UI], LINKED - DAY, later), found);
    assert_eq!(
        says(&old(LINKED + 2 * DAY), &alone),
        ("warning", "before_link")
    );
    assert_eq!(
        says(&old(LINKED + 2 * DAY + 1), &alone),
        ("alarm", "ui_name")
    );
    // A member that can't be asked holds it up for a day; what covers others waits for nobody.
    let away = ["pi-b".to_owned()];
    let h = home(&[], &away, false);
    assert_eq!(judge(&site, &h, later + DAY - 1).0, "waiting");
    assert_eq!(judge(&site, &h, later + DAY).0, "severe");
    assert_eq!(
        says(&cert(&["*.wrendns.net"]), &h),
        ("alarm", "other_names")
    );
}

// An acknowledgement covers one certificate at the level that it had, and news are told once.
#[test]
fn cld_929_an_acknowledgement_covers_one_certificate_at_its_level() {
    let ca = ca();
    let now = LINKED + 30 * DAY;
    let der = || made(&ca, &[SITE], now, now + 90 * DAY);
    let mut all = Vec::new();
    take(&mut all, vec![read(&der()).unwrap()], now);
    let expected = home(&[], &[], true);
    assert_eq!(judge_all(&mut all, &expected, now).len(), 1);
    assert_eq!(judge_all(&mut all, &expected, now).len(), 0, "told once");
    (all[0].acknowledged_at, all[0].acknowledged_level) = (Some(now), Some("warning".into()));
    assert!(!needs(&all[0]));
    // The same certificate again keeps it, another one has none.
    let again = CloudCtCertificate {
        acknowledged_at: None,
        ..all[0].clone()
    };
    take(&mut all, vec![again, read(&der()).unwrap()], now + 1);
    assert_eq!(judge_all(&mut all, &expected, now).len(), 1);
    assert_eq!(all.iter().filter(|c| needs(c)).count(), 1);
    assert!(needs(&all[0]), "the open one comes first");
    // Without the resolver both are severe, so both need somebody.
    let new = judge_all(&mut all, &home(&[], &[], false), now);
    assert_eq!((new.len(), all.iter().filter(|c| needs(c)).count()), (2, 2));
    // They stay for a week after the end.
    let end = now + 90 * DAY;
    judge_all(&mut all, &expected, end + 7 * DAY);
    assert_eq!(all.len(), 2);
    judge_all(&mut all, &expected, end + 7 * DAY + 1);
    assert_eq!(all.len(), 0);
}

fn b64(der: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(der)
}

fn body(entries: &[(&str, &[u8])]) -> String {
    let all: Vec<_> = (entries.iter())
        .map(|(id, der)| {
            serde_json::json!({"id": id, "cert_der": b64(der),
                "dns_names": ["a-lie.example.org"], "pubkey_sha256": "00"})
        })
        .collect();
    serde_json::to_string(&all).unwrap()
}

// The certificate itself is read, not the fields beside it, and a page with something unreadable is no
// answer.
#[test]
fn cld_929_the_certificate_itself_is_read() {
    let ca = ca();
    let der = made(&ca, &[SITE], LINKED, LINKED + DAY);
    let (found, last) = page(body(&[("7", &der)]).as_bytes()).unwrap();
    assert_eq!(
        (found[0].names.as_slice(), last.as_deref()),
        (&[SITE.to_owned()][..], Some("7"))
    );
    assert_eq!(found[0].certificate_sha256, sha256(&der));
    let older = serde_json::json!([{"id": "8", "cert": {"type": "cert", "data": b64(&der)}}]);
    assert_eq!(page(older.to_string().as_bytes()).unwrap().0, found);
    assert_eq!(page(b"[]").unwrap(), (vec![], None));
    for bad in [
        "{}".to_owned(),
        r#"[{"id":"9","dns_names":["example.wrendns.net"]}]"#.to_owned(),
        r#"[{"id":"9","cert_der":"!"}]"#.to_owned(),
        r#"[{"id":"9","cert_der":"AAAA"}]"#.to_owned(),
    ] {
        assert!(page(bad.as_bytes()).is_err(), "{bad}");
    }
}

/// A search on this machine: it gives its answers in turn, `[]` when it has none left, and keeps what it
/// was asked.
struct Search {
    base: String,
    asked: Arc<Mutex<Vec<String>>>,
    answers: Arc<Mutex<VecDeque<(String, String)>>>,
}

impl Search {
    async fn start() -> Self {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/v1/issuances", l.local_addr().unwrap());
        let (asked, answers) = (Arc::default(), Arc::default());
        let s = Self {
            base,
            asked,
            answers,
        };
        let (asked, answers) = (Arc::clone(&s.asked), Arc::clone(&s.answers));
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = l.accept().await {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(sock.read_u8().await.unwrap());
                }
                asked.lock().unwrap().push(String::from_utf8(head).unwrap());
                let next = answers.lock().unwrap().pop_front();
                let (status, body) = next.unwrap_or_else(|| ("200 OK".into(), "[]".into()));
                let text = format!(
                    "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(text.as_bytes()).await;
            }
        });
        s
    }

    fn will_say(&self, status: &str, body: impl Into<String>) {
        (self.answers.lock().unwrap()).push_back((status.into(), body.into()));
    }

    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut *self.asked.lock().unwrap())
    }
}

fn client() -> Client {
    Client::new(crate::node_resolver::shared(), &[]).unwrap()
}

/// Links `h` as `example`, a month ago.
fn linked(h: &Harness, c: &Cluster) {
    let id = identity_of(&h.src, c).unwrap();
    super::super::identity::create_dir(id.dir()).unwrap();
    let state = CloudState {
        binding: LinkBinding {
            tenant_id: "11".repeat(16),
            slug: "example".into(),
            suffix: "wrendns.net".into(),
            tunnel_host: "tunnel.wrendns.net".into(),
            issuer_url: "https://issuer.example/".into(),
        },
        portal_base: None,
        linked_at: unix_now() - 30 * DAY,
        linked_by: c.identity.meta.node_id.clone(),
        needs_new_key: vec![],
        removals: vec![],
        names_seq: 0,
        names_result: None,
        unlink: None,
        key_statements: Vec::new(),
        cluster_key: None,
        device_keys: None,
        view: None,
    };
    id.save_binding(&BindingFile::new(1, 1, state)).unwrap();
}

fn give_key(h: &Harness) {
    let v = SecretValue::new(Kind::Text, KEY.to_owned().into()).unwrap();
    let name = wrendns_api::secrets_api::CT_SEARCH_KEY;
    (h.src.secrets)
        .put(name, Kind::Text, &v, 1, "admin", "cluster", unix_now())
        .unwrap();
}

/// Lets the next pass ask again without waiting for an hour.
fn hour_passes(h: &Harness) {
    let dir = data_dir(&h.src);
    let mut k = load(&dir).unwrap();
    k.not_before = k.not_before.min(1);
    store(&dir, &k);
}

fn blocked(h: &Harness) -> bool {
    h.src.auth.get().unwrap().ct_alert_active()
}

// The whole way over the channel of two nodes: nobody is asked without a key; an alarm blocks remote
// sign-in on both; an acknowledgement given at the replica frees both and covers no other certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)] // one watch's life, told in order
async fn cld_929_an_alarm_blocks_every_member_until_an_admin_acknowledges_it() {
    let p = pair(crate::build_info::VERSION, crate::build_info::VERSION).await;
    let ph = harness_in("", Some(Arc::clone(&p.primary)));
    crate::http::serve_peers(&ph.src);
    let rh = harness_in("", Some(Arc::clone(&p.replica)));
    crate::http::serve_peers(&rh.src);
    let (search, client, ca) = (Search::start().await, client(), ca());
    let primary = || pass(&ph.src, &p.primary, &client, &search.base);
    let replica = || pass(&rh.src, &p.replica, &client, &search.base);

    // Not linked, and then linked without a key: no question, and health says that it is off.
    primary().await;
    assert_eq!(view(&ph.src), CloudCtWatch::default());
    assert_eq!(view(&rh.src), CloudCtWatch::default());
    linked(&ph, &p.primary);
    linked(&rh, &p.replica);
    primary().await;
    assert_eq!(search.asked(), Vec::<String>::new());
    assert_eq!(view(&ph.src).state, "off");
    assert_eq!(health(&view(&ph.src), unix_now())[0].code, "ct_watch_off");

    give_key(&ph);
    assert_eq!(view(&ph.src).state, "waiting");
    let now = unix_now();
    let first = made(&ca, &[UI], now, now + 90 * DAY);
    search.will_say("200 OK", body(&[("41", &first)]));
    primary().await;
    let asked = search.asked();
    assert_eq!(
        asked.len(),
        3,
        "two pages of the first name, one of the second"
    );
    assert!(asked[0].starts_with(&format!(
        "GET /v1/issuances?domain={UI}&include_subdomains=true"
    )));
    assert!(asked[1].contains("&after=41"), "{}", asked[1]);
    assert!(
        asked[2].contains(&format!("domain={SITE}&")),
        "{}",
        asked[2]
    );
    for a in &asked {
        assert!(a.contains("match_wildcards=true") && a.contains(&format!("Bearer {KEY}")));
    }
    let w = view(&ph.src);
    assert_eq!(
        (w.state.as_str(), w.certificates[0].level.as_str()),
        ("on", "alarm")
    );
    assert!(blocked(&ph) && !blocked(&rh));
    replica().await;
    assert!(blocked(&rh), "a member copies it from the primary");
    assert_eq!(
        search.asked(),
        Vec::<String>::new(),
        "a replica asks nobody"
    );
    primary().await;
    assert_eq!(search.asked(), Vec::<String>::new(), "once an hour");
    // The key is in nothing that is stored beside it or shown.
    for h in [&ph, &rh] {
        let text = std::fs::read_to_string(path(&data_dir(&h.src))).unwrap();
        assert!(!text.contains(KEY) && !format!("{:?}", view(&h.src)).contains(KEY));
    }

    // Through the replica, as its web UI does it.
    let local: wrendns_api::Shared = Arc::new(crate::api_backend::ApiBackend {
        src: Arc::clone(&rh.src),
    });
    let fed =
        crate::federated::Federated::new(local, Arc::clone(&p.replica), Arc::clone(&rh.src.cmdb));
    let ack = |ids: &[&str]| CtWatchAck {
        ids: ids.iter().map(|s| (*s).to_owned()).collect(),
        by: "alice".into(),
    };
    assert!(fed.ct_watch_ack(ack(&["nothing"])).await.is_err());
    assert!(blocked(&ph));
    let w = fed
        .ct_watch_ack(ack(&[&w.certificates[0].id]))
        .await
        .unwrap();
    let by = w.certificates[0].acknowledged_by.as_deref().unwrap();
    assert!(by.starts_with("alice via "), "{by}");
    assert!(!blocked(&ph) && blocked(&rh));
    replica().await;
    assert!(!blocked(&rh));

    // It is listed again and is no news; another one is an alarm.
    hour_passes(&ph);
    let second = made(&ca, &["*.wrendns.net"], now, now + 90 * DAY);
    search.will_say("200 OK", body(&[("42", &first), ("43", &second)]));
    primary().await;
    assert!(
        search.asked()[0].contains("&after=41"),
        "it goes on where it was"
    );
    assert!(blocked(&ph));
    assert_eq!(view(&ph.src).certificates.len(), 2);
    assert_eq!(view(&ph.src).certificates[0].reason, "other_names");

    // An alarm of something else is not the watch's to end, and an unlink ends its own.
    let id = identity_of(&ph.src, &p.primary).unwrap();
    let mut b = id.load_binding().unwrap().unwrap();
    b.seq += 1;
    b.state.unlink = Some(super::super::binding::UnlinkMarker {
        reason: super::super::binding::UnlinkReason::Unlink,
    });
    id.save_binding(&b).unwrap();
    primary().await;
    assert!(!blocked(&ph) && !path(&data_dir(&ph.src)).exists());
    let auth = ph.src.auth.get().unwrap();
    auth.raise_ct_alert("by hand", now).unwrap();
    apply(&ph.src, &CloudCtWatch::default(), true, now);
    assert!(blocked(&ph));
}

// What the search refuses is said, asked again in time, and never blocks anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_929_a_search_that_fails_is_a_warning_after_a_day_and_blocks_nothing() {
    let p = pair(crate::build_info::VERSION, crate::build_info::VERSION).await;
    let h = harness_in("", Some(Arc::clone(&p.primary)));
    let (search, client) = (Search::start().await, client());
    let go = || pass(&h.src, &p.primary, &client, &search.base);
    let waits = || load(&data_dir(&h.src)).unwrap().not_before - unix_now();
    linked(&h, &p.primary);
    give_key(&h);
    for (status, body, why, wait) in [
        ("401 Unauthorized", KEY, "refuses the API key", KEY_REFUSED),
        (
            "429 Too Many Requests\r\nretry-after: 7200",
            "",
            "limit",
            7200,
        ),
        ("429 Too Many Requests\r\nretry-after: 1", "", "limit", HOUR),
        ("503 Service Unavailable", "", "HTTP 503", HOUR),
        ("200 OK", "<html>", "can't be read", HOUR),
        (
            "200 OK",
            r#"[{"id":"a&b=c","cert_der":""}]"#,
            "can't be",
            HOUR,
        ),
    ] {
        search.will_say(status, body);
        go().await;
        let w = view(&h.src);
        let said = w.last_error.clone().unwrap();
        assert!(said.contains(why) && !said.contains(KEY), "{said}");
        assert_eq!((w.state.as_str(), w.last_answer), ("failing", None));
        assert!(
            waits() <= wait && waits() + 10 > wait,
            "{status}: {}",
            waits()
        );
        assert_eq!(search.asked().len(), 1, "the second name is not asked for");
        let since = w.since.unwrap();
        assert_eq!(health(&w, since + DAY - 1).len(), 0);
        assert_eq!(health(&w, since + DAY)[0].code, "ct_watch_failing");
        assert!(!blocked(&h));
        hour_passes(&h);
    }
    go().await;
    assert_eq!(
        (view(&h.src).state, view(&h.src).last_error),
        ("on".into(), None)
    );
    // A key that was cleared stops it, and the next one is used at once.
    let name = wrendns_api::secrets_api::CT_SEARCH_KEY;
    search.asked();
    h.src.secrets.delete(name, 1, "admin", unix_now()).unwrap();
    go().await;
    assert_eq!(
        (view(&h.src).state.as_str(), search.asked().len()),
        ("off", 0)
    );
    give_key(&h);
    go().await;
    assert_eq!(search.asked().len(), 2);
}

// A free account has 10 of these questions an hour (ADR-1183): the hour is taken before the first one, so a
// node that stops in the middle of a round, and a member that is promoted, wait for the rest of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_929_neither_a_restart_nor_a_failover_asks_twice_in_an_hour() {
    let p = pair(crate::build_info::VERSION, crate::build_info::VERSION).await;
    let ph = harness_in("", Some(Arc::clone(&p.primary)));
    crate::http::serve_peers(&ph.src);
    let rh = harness_in("", Some(Arc::clone(&p.replica)));
    crate::http::serve_peers(&rh.src);
    let (search, client, ca) = (Search::start().await, client(), ca());
    let primary = || pass(&ph.src, &p.primary, &client, &search.base);
    let replica = || pass(&rh.src, &p.replica, &client, &search.base);
    for (h, c) in [(&ph, &p.primary), (&rh, &p.replica)] {
        linked(h, c);
        give_key(h);
    }

    // It stops after its first question, before anything that it found is stored.
    tokio::select! {
        () = primary() => panic!("the round was to be cut off"),
        () = async {
            while search.asked.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        } => {}
    }
    assert_eq!(search.asked().len(), 1);
    primary().await;
    assert_eq!(search.asked().len(), 0, "the hour is taken");

    // The most that one round asks: 4 pages of each name, with a pause between them.
    hour_passes(&ph);
    let now = unix_now();
    let der = made(&ca, &[UI], now, now + 90 * DAY);
    for id in 41..49 {
        search.will_say("200 OK", body(&[(&id.to_string(), &der)]));
    }
    let began = std::time::Instant::now();
    primary().await;
    assert_eq!(search.asked().len(), 2 * PAGES);
    assert!(began.elapsed() >= APART * 8);

    // The member copies the hour with the watch, and keeps to it as the new primary.
    replica().await;
    p.replica
        .set_role(wrendns_cluster::node::Role::Primary, 2)
        .unwrap();
    assert!(p.replica.is_primary() && p.replica.may_publish());
    replica().await;
    assert_eq!(search.asked().len(), 0, "the hour goes on after a failover");
    hour_passes(&rh);
    replica().await;
    let asked = search.asked();
    assert_eq!(asked.len(), 2);
    assert!(!asked[0].contains("&after="), "it reads from the start");
}

// Without a place to write that the hour is taken, every pass would ask again: then nobody is asked.
#[test]
fn cld_929_an_hour_that_cannot_be_stored_is_not_taken() {
    let dir = tempfile::tempdir().unwrap();
    assert!(!take_the_hour(dir.path(), UI, 1000));
    std::fs::create_dir(path(dir.path()).parent().unwrap()).unwrap();
    assert!(take_the_hour(dir.path(), UI, 1000));
    let k = load(dir.path()).unwrap();
    assert_eq!((k.home.as_str(), k.not_before), (UI, 1000 + HOUR));
    assert_eq!(k.watch.last_try, Some(1000));
}

// Only the watch reads the key: a credential field that names it gets nothing.
#[tokio::test(flavor = "multi_thread")]
async fn cld_929_the_key_goes_to_the_search_only() {
    let p = pair(crate::build_info::VERSION, crate::build_info::VERSION).await;
    let h = harness_in("", Some(Arc::clone(&p.primary)));
    give_key(&h);
    let name = wrendns_api::secrets_api::CT_SEARCH_KEY;
    assert!(h.src.secrets.get(name).is_err() && h.src.secrets.readable(name).is_err());
    assert_eq!(h.src.secrets.get_ct_search_key().unwrap().expose(), KEY);
}

// Two levels for the DNS site while there is no signed log; neither blocks, and both name the certificate.
#[test]
fn cld_929_health_names_what_nobody_acknowledged() {
    let ca = ca();
    let now = LINKED + 30 * DAY;
    let mut w = CloudCtWatch {
        state: "on".into(),
        last_answer: Some(now),
        ..CloudCtWatch::default()
    };
    take(
        &mut w.certificates,
        vec![read(&made(&ca, &[SITE], now, now + 90 * DAY)).unwrap()],
        now,
    );
    for (resolver, level, text) in [
        (true, crate::health::DEGRADED, "to be expected"),
        (
            false,
            crate::health::SEVERE,
            "can pose as this home's DNS site",
        ),
    ] {
        judge_all(&mut w.certificates, &home(&[], &[], resolver), now);
        let r = health(&w, now);
        assert_eq!((r.len(), r[0].level.as_str()), (1, level));
        let c = &w.certificates[0];
        assert!(r[0].summary.contains(text) && r[0].summary.contains(&c.certificate_sha256));
        assert!(r[0].summary.contains(SITE) && r[0].summary.contains(&days(c)));
    }
    w.certificates[0].acknowledged_at = Some(now);
    assert_eq!(health(&w, now).len(), 0);
}

/// Links a pair, gives the primary a key and lets the search find a certificate for the web UI's name.
async fn alarmed(
    ph: &Harness,
    rh: &Harness,
    p: &crate::secrets_api_tests::Pair,
    search: &Search,
    client: &Client,
) {
    linked(ph, &p.primary);
    linked(rh, &p.replica);
    give_key(ph);
    let now = unix_now();
    let der = made(&ca(), &[UI], now, now + 90 * DAY);
    search.will_say("200 OK", body(&[("41", &der)]));
    pass(&ph.src, &p.primary, client, &search.base).await;
    pass(&rh.src, &p.replica, client, &search.base).await;
    assert!(blocked(ph) && blocked(rh));
}

// What can't be read ends nothing: with a damaged link, a damaged watch or a damaged record the block and
// what is known stay on both nodes, and a real unlink still ends both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cld_929_what_cannot_be_read_ends_no_alarm() {
    let p = pair(crate::build_info::VERSION, crate::build_info::VERSION).await;
    let ph = harness_in("", Some(Arc::clone(&p.primary)));
    crate::http::serve_peers(&ph.src);
    let rh = harness_in("", Some(Arc::clone(&p.replica)));
    crate::http::serve_peers(&rh.src);
    let (search, client) = (Search::start().await, client());
    let both = async || {
        pass(&ph.src, &p.primary, &client, &search.base).await;
        pass(&rh.src, &p.replica, &client, &search.base).await;
    };
    alarmed(&ph, &rh, &p, &search, &client).await;
    let file = |h: &Harness| path(&data_dir(&h.src));
    let is = |h: &Harness| std::fs::read(file(h)).unwrap();
    let (at_primary, at_replica) = (is(&ph), is(&rh));
    let binding = |h: &Harness| data_dir(&h.src).join("cloud").join("binding.json");

    // The link: damaged on one node and then on the other, or not readable at all.
    for h in [&ph, &rh] {
        let good = std::fs::read(binding(h)).unwrap();
        std::fs::write(binding(h), b"{ damaged").unwrap();
        both().await;
        assert_eq!(
            (view(&h.src).state.as_str(), view(&h.src).home.as_str()),
            ("unreadable", "")
        );
        std::fs::remove_file(binding(h)).unwrap();
        std::fs::create_dir(binding(h)).unwrap();
        both().await;
        std::fs::remove_dir(binding(h)).unwrap();
        std::fs::write(binding(h), good).unwrap();
        assert!(blocked(&ph) && blocked(&rh));
        assert_eq!((is(&ph), is(&rh)), (at_primary.clone(), at_replica.clone()));
    }

    // The home's own record and the watch's file: no question is asked and nothing is judged.
    hour_passes(&ph);
    search.asked();
    let own = own_certs::path(&data_dir(&ph.src));
    let _ = std::fs::remove_file(&own);
    std::fs::create_dir(&own).unwrap();
    both().await;
    std::fs::remove_dir(&own).unwrap();
    let kept = is(&ph);
    std::fs::remove_file(file(&ph)).unwrap();
    std::fs::create_dir(file(&ph)).unwrap();
    both().await;
    assert_eq!(view(&ph.src).state, "unreadable");
    std::fs::remove_dir(file(&ph)).unwrap();
    assert_eq!(search.asked().len(), 0);
    assert!(blocked(&ph) && blocked(&rh));

    // A damaged watch begins anew. While the search fails it knows nothing, and ends nothing.
    std::fs::write(file(&ph), b"{ damaged").unwrap();
    search.will_say("503 Service Unavailable", "");
    both().await;
    assert_eq!(view(&ph.src).certificates.len(), 0);
    assert!(blocked(&ph) && blocked(&rh));
    std::fs::write(file(&ph), kept).unwrap();

    // A real unlink, on each node by its own copy.
    for (h, c) in [(&ph, &p.primary), (&rh, &p.replica)] {
        let id = identity_of(&h.src, c).unwrap();
        let mut b = id.load_binding().unwrap().unwrap();
        b.seq += 1;
        b.state.unlink = Some(super::super::binding::UnlinkMarker {
            reason: super::super::binding::UnlinkReason::Unlink,
        });
        id.save_binding(&b).unwrap();
        pass(&h.src, c, &client, &search.base).await;
        assert!(!blocked(h) && !file(h).exists());
    }
}

// A home that was linked before it kept a record finds its own older certificate for the DNS site: it is
// not excused, and the text says what it may be. That is never said of the web UI's name.
#[test]
fn cld_929_a_certificate_from_before_the_record_says_so() {
    let ca = ca();
    let began = LINKED + 60 * DAY;
    let h = Home {
        recorded_since: began,
        ..home(&[], &[], false)
    };
    let mut w = CloudCtWatch {
        state: "on".into(),
        ..CloudCtWatch::default()
    };
    let cert = |name: &str, from| read(&made(&ca, &[name], from, from + 90 * DAY)).unwrap();
    let found = vec![
        cert(SITE, began - 1),
        cert(SITE, began),
        cert(UI, began - 1),
    ];
    take(&mut w.certificates, found, began);
    judge_all(&mut w.certificates, &h, began);
    let said: Vec<_> = (w.certificates.iter())
        .map(|c| (c.reason.as_str(), c.not_before < began, c.before_record))
        .collect();
    assert!(said.contains(&("unexplained", true, true)), "{said:?}");
    assert!(said.contains(&("unexplained", false, false)), "{said:?}");
    assert!(said.contains(&("ui_name", true, false)), "{said:?}");
    let texts: Vec<_> = health(&w, began).into_iter().map(|r| r.summary).collect();
    let own = texts
        .iter()
        .filter(|t| t.contains("may be this home's own"));
    assert_eq!((texts.len(), own.count()), (2, 1));
}

// CLD-922: while the cloud has this home's policy, its resolver can have a certificate for the DNS site; the
// watch reads that from the cluster's cloud state.
#[tokio::test]
async fn cld_929_the_resolvers_certificate_is_expected_while_the_policy_is_in_the_cloud() {
    use super::super::binding::ViewState;
    let (client, ca) = (client(), ca());
    let now = unix_now();
    for on in [false, true] {
        let p = pair(crate::build_info::VERSION, crate::build_info::VERSION).await;
        let h = harness_in("", Some(Arc::clone(&p.primary)));
        // The other member answers, so that no judgement waits for it.
        let r = harness_in("", Some(Arc::clone(&p.replica)));
        crate::http::serve_peers(&h.src);
        crate::http::serve_peers(&r.src);
        let search = Search::start().await;
        linked(&h, &p.primary);
        linked(&r, &p.replica);
        let id = identity_of(&h.src, &p.primary).unwrap();
        let mut state = id.load_binding().unwrap().unwrap().state;
        state.view = on.then(|| ViewState {
            generation: 1,
            ..ViewState::default()
        });
        id.save_binding(&BindingFile::new(1, 2, state)).unwrap();
        give_key(&h);
        let der = made(&ca, &[SITE], now, now + 90 * DAY);
        search.will_say("200 OK", body(&[("41", &der)]));
        pass(&h.src, &p.primary, &client, &search.base).await;
        let w = view(&h.src);
        assert_eq!(
            w.certificates[0].reason == "resolver_expected",
            on,
            "{:?}",
            w.certificates
        );
    }
}
