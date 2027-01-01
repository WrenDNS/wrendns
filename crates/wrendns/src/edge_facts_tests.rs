// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-921, CLU-010 (issue #630, ADR-1254) - the port forwards of the gateway for a paired
//! companion: how each form is read, what an odd entry and a failed read come to, who has the right,
//! and what a replica and an older member do. Fixtures only.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use wrendns_api::companions_api::CompanionPatch;
use wrendns_api::edge_facts::{
    EdgeFactsSetting, EdgePortForward, EdgePortProtocol as Proto, EdgeReadSource as Source,
    EdgeReadState as State, EdgeSourceKind as By,
};
use wrendns_api::problem::Code;
use wrendns_cluster::gate::{Feature, own_features};
use wrendns_config::{CompanionConfig, Config, RouterKind};

use super::*;
use crate::companions_tests::{Fixture, admin_caller, sample_companion_json};
use crate::credential_tests::harness;
use crate::secrets_api_tests::{GATE, pair_both_features, pair_features};

const AT: u64 = 1_800_000_000;

/// A row as a real controller sends it, with documentation addresses.
fn row() -> Value {
    json!({
        "_id": "abc", "site_id": "def", "name": "web", "enabled": true, "proto": "tcp_udp",
        "dst_port": "443", "fwd": "192.0.2.10", "fwd_port": "8443", "src": "any",
        "src_limiting_enabled": false, "src_limiting_type": "ip", "destination_ip": "any",
        "destination_ips": [], "pfwd_interface": "wan", "log": false
    })
}

fn with(changes: &[(&str, Value)]) -> EdgePortForward {
    let mut v = row();
    for (k, value) in changes {
        if value.is_null() {
            v.as_object_mut().unwrap().remove(*k);
        } else {
            v[*k] = value.clone();
        }
    }
    entry_of(&v)
}

fn ranges(r: Option<Vec<EdgePortRange>>) -> Option<Vec<(u16, u16)>> {
    r.map(|r| r.iter().map(|p| (p.from, p.to)).collect())
}

fn answer(rows: &[Value]) -> Value {
    json!({"meta": {"rc": "ok"}, "data": rows})
}

/// REQ: API-921 - a single port, a range and a list, and what isn't one of them.
#[test]
fn api_921_each_form_of_a_port() {
    for (text, want) in [
        ("443", vec![(443, 443)]),
        ("8000-8010", vec![(8000, 8010)]),
        ("80,443", vec![(80, 80), (443, 443)]),
        ("80, 8000-8010", vec![(80, 80), (8000, 8010)]),
        ("1-65535", vec![(1, 65535)]),
    ] {
        let e = with(&[("dst_port", json!(text)), ("fwd_port", json!(text))]);
        assert_eq!(ranges(e.outside_ports), Some(want.clone()), "{text}");
        assert_eq!(ranges(e.inside_ports), Some(want), "{text}");
        assert!(!e.unclear, "{text}");
    }
    let long = vec!["1"; MAX_PORT_RANGES + 1].join(",");
    for text in [
        "", "0", "65536", "9-8", "80,", "http", "+80", "1-2-3", "80:90", &long,
    ] {
        let e = with(&[("dst_port", json!(text))]);
        assert_eq!(e.outside_ports, None, "{text}");
        assert!(e.unclear, "{text}");
        assert_eq!(ranges(e.inside_ports), Some(vec![(8443, 8443)]), "{text}");
    }
}

/// REQ: API-921 - the whole of an ordinary entry, and a disabled one.
#[test]
fn api_921_an_ordinary_and_a_disabled_entry() {
    let e = entry_of(&row());
    assert_eq!(e.name.as_deref(), Some("web"));
    assert_eq!(e.enabled, Some(true));
    assert_eq!(e.protocol, Some(Proto::TcpUdp));
    assert_eq!(e.inside_address.as_deref(), Some("192.0.2.10"));
    assert_eq!(e.interface.as_deref(), Some("wan"));
    assert_eq!(e.sources.limited, Some(false));
    assert!(!e.unclear);
    let off = with(&[("enabled", json!(false)), ("proto", json!("udp"))]);
    assert_eq!((off.enabled, off.protocol), (Some(false), Some(Proto::Udp)));
    assert!(!off.unclear);
}

/// REQ: API-921 - a limit to sources: an address, a firewall group, none, and fields that don't agree.
#[test]
fn api_921_source_limits() {
    let on = ("src_limiting_enabled", json!(true));
    let from = ("src", json!("198.51.100.0/24"));
    let e = with(&[on.clone(), from.clone()]);
    assert_eq!(e.sources.limited, Some(true));
    assert_eq!(e.sources.by, Some(By::Address));
    assert_eq!(e.sources.value.as_deref(), Some("198.51.100.0/24"));
    assert!(!e.unclear);

    let group = with(&[on.clone(), ("src_limiting_type", json!("firewall_group"))]);
    assert_eq!(group.sources.by, Some(By::FirewallGroup));
    assert_eq!(
        (group.sources.limited, group.sources.value),
        (Some(true), None)
    );
    assert!(!group.unclear);

    // An older gateway has no switch: `src` alone says it.
    let old = with(&[("src_limiting_enabled", Value::Null), from.clone()]);
    assert_eq!(old.sources.limited, Some(true));
    let open = with(&[("src_limiting_enabled", Value::Null)]);
    assert_eq!((open.sources.limited, open.unclear), (Some(false), false));

    for (what, changes) in [
        ("switched off but named", vec![from.clone()]),
        (
            "no switch and no src",
            vec![("src_limiting_enabled", Value::Null), ("src", Value::Null)],
        ),
        ("odd switch", vec![("src_limiting_enabled", json!("yes"))]),
        ("odd src", vec![("src", json!(5))]),
    ] {
        let e = with(&changes);
        assert_eq!((e.sources.limited, e.unclear), (None, true), "{what}");
    }
    let other = with(&[on.clone(), ("src_limiting_type", json!("country"))]);
    assert_eq!((other.sources.by, other.unclear), (Some(By::Other), true));
    let unnamed = with(&[on]);
    assert_eq!(
        (unnamed.sources.limited, unnamed.unclear),
        (Some(true), true)
    );
}

/// REQ: API-921 - an odd entry stays in the list with what is known; an answer without a list is a
/// failed read and not an empty list; the list and its texts are bounded.
#[test]
fn api_921_odd_entries_and_bounds() {
    for (key, value) in [
        ("name", Value::Null),
        ("enabled", json!("true")),
        ("proto", json!("sctp")),
        ("fwd", json!("nas.example.net")),
        ("fwd_port", Value::Null),
        ("pfwd_interface", json!(3)),
    ] {
        let e = with(&[(key, value)]);
        assert!(e.unclear, "{key}");
        assert_eq!(ranges(e.outside_ports), Some(vec![(443, 443)]), "{key}");
    }
    // An older gateway names no interface.
    let e = with(&[("pfwd_interface", Value::Null)]);
    assert_eq!((e.interface, e.unclear), (None, false));
    let e = with(&[("name", json!(format!("a\n{}", "b".repeat(500))))]);
    assert_eq!(e.name.unwrap().chars().count(), MAX_NAME);

    let (list, cut) = parse(&answer(&[json!("text"), row()])).unwrap();
    assert_eq!((list.len(), cut), (2, false));
    assert!(list[0].unclear && list[0].name.is_none() && !list[1].unclear);

    let (list, cut) = parse(&answer(&vec![row(); MAX_PORT_FORWARDS + 1])).unwrap();
    assert_eq!((list.len(), cut), (MAX_PORT_FORWARDS, true));

    assert_eq!(parse(&answer(&[])), Some((Vec::new(), false)));
    for bad in [
        json!({}),
        json!(null),
        json!({"data": {}}),
        json!({"meta": {"rc": "error"}, "data": []}),
    ] {
        assert_eq!(parse(&bad), None, "{bad}");
    }
}

/// REQ: API-921 - a failed read keeps the last list with its time; without one there is no list; an
/// old list is not given; other kinds of router are not supported.
#[test]
fn api_921_the_state_of_a_read() {
    let of = |held: &Held, now| view("gw", RouterKind::Unifi, held, true, now).port_forwards;
    let mut held = Held::default();
    assert_eq!(of(&held, AT).state, State::NotReadYet);
    held.apply(None, AT);
    let never = of(&held, AT);
    assert_eq!((never.state, never.entries), (State::Failed, None));

    held.apply(parse(&answer(&[row()])), AT);
    let good = of(&held, AT + 60);
    assert_eq!(good.state, State::Ok);
    assert_eq!(good.read_time.as_deref(), Some("2027-01-15T08:00:00Z"));
    held.apply(None, AT + 300);
    let failed = of(&held, AT + 300);
    assert_eq!(failed.state, State::Failed);
    assert_eq!(failed.entries, good.entries);
    assert_eq!(failed.read_time, good.read_time);

    let old = of(&held, AT + MAX_AGE_SECS + 1);
    assert_eq!((old.state, old.entries), (State::Failed, None));
    assert_eq!(old.read_time, good.read_time);

    for kind in [RouterKind::Opnsense, RouterKind::HomeAssistant] {
        let r = view("o", kind, &held, true, AT).port_forwards;
        assert_eq!((r.readable, r.state), (false, State::NotSupported));
        assert_eq!((r.entries, r.read_time), (None, None));
    }
}

/// REQ: API-921, CLU-010 - a replica gives the primary's read with the same times, or says that it has
/// none; what it reads itself stays its own.
#[test]
fn api_921_a_replica_gives_the_primarys_read() {
    let mut held = Held::default();
    held.apply(parse(&answer(&[row()])), AT);
    let primary = vec![view("gw", RouterKind::Unifi, &held, true, AT)];
    let replica = || vec![view("gw", RouterKind::Unifi, &Held::default(), false, AT)];

    let mut got = replica();
    merge(&mut got, &primary);
    let r = &got[0].port_forwards;
    assert_eq!((r.source, r.state), (Source::Primary, State::Ok));
    assert_eq!(r.entries, primary[0].port_forwards.entries);
    assert_eq!(r.read_time, primary[0].port_forwards.read_time);

    for theirs in [Vec::new(), replica()] {
        let mut got = replica();
        merge(&mut got, &theirs);
        let r = &got[0].port_forwards;
        assert_eq!((r.source, r.state), (Source::None, State::NotReadYet));
        assert_eq!(r.entries, None);
    }
    let mut own = vec![view("gw", RouterKind::Unifi, &Held::default(), true, AT)];
    merge(&mut own, &primary);
    assert_eq!(own[0].port_forwards.source, Source::ThisNode);
}

fn entry_json(id: &str, edge_facts: Option<&str>) -> Value {
    let mut v = sample_companion_json(id, &format!("{id}.home.example.net"), "192.0.2.20");
    v["label"] = json!(format!("App {id}"));
    if let Some(n) = edge_facts {
        v["edge_facts"] = json!(n);
    }
    v
}

fn entries(list: &[Value]) -> Vec<CompanionConfig> {
    list.iter()
        .map(|v| serde_json::from_value(v.clone()).unwrap())
        .collect()
}

fn with_auth(dir: &std::path::Path) -> Sources {
    let src = crate::http::tests::sources_in(dir);
    let state = Arc::new(wrendns_store::state::State::open(&dir.join("state.db")).unwrap());
    let auth = Arc::new(wrendns_api::auth::Auth::new(
        state,
        wrendns_api::auth::Settings::default(),
    ));
    let _ = src.auth.set(auth);
    src
}

/// REQ: API-921 - on by default for `xdr` only; off, another companion, a link and an unknown one are
/// refused; the port forwards are read only while a companion that is switched on has the right.
#[tokio::test]
async fn api_921_who_may_read_the_edge_facts() {
    let dir = tempfile::tempdir().unwrap();
    let src = Arc::new(with_auth(dir.path()));
    let mut link = json!({
        "id": "films", "label": "Films", "upstream": "https://films.home.example.net",
        "address": ["192.0.2.50"], "link": true
    });
    let set = |list: &[Value]| {
        src.config.store(Arc::new(Config {
            companion: entries(list),
            ..(**src.config.load()).clone()
        }));
    };
    set(&[
        entry_json("xdr", None),
        entry_json("cmdb", None),
        entry_json("hub", Some("on")),
        link.clone(),
    ]);
    for (id, allowed) in [("xdr", true), ("cmdb", false), ("hub", true)] {
        let got = build(&src, id, true).await;
        assert_eq!(got.is_ok(), allowed, "{id}: {got:?}");
        if !allowed {
            assert_eq!(got.unwrap_err().code, Code::CompanionEdgeFactsOff);
        }
        assert!(build(&src, id, false).await.is_ok(), "{id}");
    }
    let code = |e: Result<_, Problem>| e.map(|_| ()).unwrap_err().code;
    assert_eq!(
        code(build(&src, "films", true).await),
        Code::CompanionRemoved
    );
    assert_eq!(
        code(build(&src, "nobody", false).await),
        Code::CompanionNotFound
    );

    set(&[entry_json("xdr", Some("off")), entry_json("cmdb", None)]);
    assert_eq!(
        code(build(&src, "xdr", true).await),
        Code::CompanionEdgeFactsOff
    );
    assert!(!any_allowed(&src));
    let mut disabled = entry_json("xdr", None);
    disabled["enabled"] = json!(false);
    set(&[disabled]);
    assert!(!any_allowed(&src));
    set(&[entry_json("xdr", None)]);
    assert!(any_allowed(&src));

    link["edge_facts"] = json!("on");
    let cfg = Config {
        companion: entries(&[link]),
        ..Config::default()
    };
    let problems = wrendns_config::companion::problems(&cfg);
    assert!(
        problems.iter().any(|(p, _)| p == "companion[0].edge_facts"),
        "{problems:?}"
    );
}

fn patch(setting: EdgeFactsSetting) -> CompanionPatch {
    CompanionPatch {
        edge_facts: Some(setting),
        ..CompanionPatch::default()
    }
}

/// REQ: API-921, API-902 - off is simple, a new right goes through the guarded change and is in the
/// audit log.
#[tokio::test]
async fn api_921_turning_it_on_is_guarded_and_off_is_simple() {
    let _turn = GATE.lock().await;
    let f = Fixture::new(|_, _| {});
    let _ = f.src.guarded.set(Arc::clone(&f.engine));
    let caller = admin_caller();
    let xdr = entry_json("xdr", None);
    let mut hub = entry_json("hub", None);
    hub["address"] = json!(["192.0.2.21"]);
    let pv = f
        .put(&caller, vec![xdr.clone(), hub.clone()])
        .await
        .unwrap();
    assert!(pv.effect.contains("port forwards: yes"), "{}", pv.effect);
    assert!(pv.effect.contains("port forwards: no"), "{}", pv.effect);
    let lines: Vec<&String> = pv
        .warnings
        .iter()
        .filter(|w| w.contains("opens to the internet"))
        .collect();
    assert!(
        lines.len() == 1 && lines[0].contains("`xdr`"),
        "{:?}",
        pv.warnings
    );

    let change = |id: &'static str, setting| {
        crate::companions::patch_companion(
            &f.src,
            id.to_owned(),
            patch(setting),
            None,
            "admin".into(),
        )
    };
    let off = change("xdr", EdgeFactsSetting::Off).await.unwrap();
    assert_eq!(off.edge_facts, Some(EdgeFactsSetting::Off));
    assert_eq!(off.edge_facts_allowed, Some(false));
    // The node facts are their own right.
    assert_eq!(off.node_facts_allowed, Some(true));
    for (id, setting) in [
        ("xdr", EdgeFactsSetting::On),
        ("xdr", EdgeFactsSetting::Automatic),
        ("hub", EdgeFactsSetting::On),
    ] {
        let why = change(id, setting).await.unwrap_err();
        assert_eq!(why.code, Code::WeakeningNeedsGuarded, "{id} {setting:?}");
    }
    let mut hub_on = hub.clone();
    hub_on["edge_facts"] = json!("on");
    let pv = f.put(&caller, vec![xdr, hub_on]).await.unwrap();
    assert!(pv.weakening, "a new right is a weakening");
    let state = f.src.auth.get().unwrap().state();
    let log = format!("{:?}", state.audit_page(None, 100, None, None));
    assert!(log.contains("companion.edge_facts"), "{log}");
}

/// REQ: API-921, CLU-010 - an older member: an explicit value waits for it, what is not set doesn't,
/// the default gives nothing, and a start-up hold takes only the key.
#[tokio::test]
async fn api_921_an_older_member() {
    let _turn = GATE.lock().await;
    let older: Vec<String> = own_features()
        .into_iter()
        .filter(|f| f != Feature::CompanionEdgeFacts.name())
        .collect();
    let mixed = pair_features("1.2.0", "1.1.1", Some(older.clone())).await;
    let old_primary = pair_both_features("1.1.1", "1.2.0", Some(older), None).await;
    let same = pair_features("1.2.0", "1.2.0", None).await;
    let cfg = |edge_facts| Config {
        companion: entries(&[entry_json("xdr", edge_facts)]),
        ..Config::default()
    };
    let gate = |before: &Config, after: &Config| {
        crate::upgrade_gate::enforce_companions(Some(&mixed.primary), before, after)
    };
    assert_eq!(gate(&cfg(None), &cfg(None)), Ok(()));
    let why = gate(&cfg(None), &cfg(Some("off"))).unwrap_err();
    assert!(
        why.contains("port forwards") && why.contains("1.1.1"),
        "{why}"
    );
    assert_eq!(gate(&cfg(Some("off")), &cfg(None)), Ok(()));
    let text = serde_json::to_string(&cfg(None).companion).unwrap();
    assert!(!text.contains("edge_facts"), "{text}");

    for (cluster, known) in [
        (&mixed.primary, false),
        (&old_primary.replica, false),
        (&same.primary, true),
        (&same.replica, true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut src = crate::http::tests::sources_in(dir.path());
        src.cluster = Some(Arc::clone(cluster));
        src.config = arc_swap::ArcSwap::from_pointee(Config {
            companion: entries(&[entry_json("xdr", None), entry_json("hub", Some("on"))]),
            ..Config::default()
        });
        let right = |id: &str| allowed(&src, &entry(&src, id).unwrap());
        assert_eq!(right("xdr"), known);
        assert!(right("hub"));
    }

    let hold = crate::upgrade_gate::Hold::new();
    let mut served = cfg(Some("off"));
    assert!(hold.at_start_for(&mut served, true, &[Feature::Companions]));
    assert_eq!(hold.held_features(), [Feature::CompanionEdgeFacts]);
    let text = serde_json::to_string(&served.companion).unwrap();
    assert!(!text.contains("edge_facts"), "{text}");
}

/// REQ: API-921, CLU-010 - during a start-up hold another edit keeps a stored `off`, and a change of the
/// setting itself waits.
#[tokio::test]
async fn api_921_a_start_up_hold_keeps_a_stored_off() {
    let _turn = GATE.lock().await;
    let f = Fixture::new(|_, _| {});
    let _ = f.src.guarded.set(Arc::clone(&f.engine));
    f.put(&admin_caller(), vec![entry_json("xdr", Some("off"))])
        .await
        .unwrap();
    let mut served = (**f.src.config.load()).clone();
    f.src.unheld.store(Some(Arc::new(served.clone())));
    let hold = &crate::upgrade_gate::HOLD;
    assert!(hold.at_start_for(&mut served, true, &[Feature::Companions]));
    f.src.config.store(Arc::new(served.clone()));
    let change = |patch| {
        crate::companions::patch_companion(&f.src, "xdr".to_owned(), patch, None, "admin".into())
    };
    let simple = change(CompanionPatch {
        header_timeout_s: Some(20),
        ..CompanionPatch::default()
    })
    .await;
    f.src.config.store(Arc::new(served));
    let auto = change(patch(EdgeFactsSetting::Automatic)).await;
    hold.clear();

    let simple = simple.unwrap();
    assert_eq!(simple.edge_facts, Some(EdgeFactsSetting::Off));
    assert_eq!(simple.edge_facts_allowed, Some(false));
    assert_eq!(auto.unwrap_err().code, Code::UpgradeRequired);
    let state = Arc::clone(f.src.auth.get().unwrap().state());
    let stored = crate::managed::entries(&state).companions;
    assert_eq!(stored[0].1.edge_facts.as_str(), "off");
}

/// A fake UniFi console: `rest/portforward` answers the fixture, or HTTP 500 while `fail` is set, and
/// is counted; every other read is an empty list.
async fn console(fail: Arc<AtomicBool>, reads: Arc<AtomicUsize>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let (fail, reads) = (Arc::clone(&fail), Arc::clone(&reads));
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let mut status = "200 OK";
                let mut body = r#"{"meta":{"rc":"ok"},"data":[]}"#.to_owned();
                if head.starts_with("GET /proxy/network/api/s/default/rest/portforward ") {
                    reads.fetch_add(1, Ordering::SeqCst);
                    if fail.load(Ordering::SeqCst) {
                        status = "500 Internal Server Error";
                    } else {
                        let mut secret = row();
                        secret["name"] = json!("PRIVATE-NAME");
                        body = answer(&[secret]).to_string();
                    }
                }
                let resp = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl io::Write for Log {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

async fn within(mut f: impl FnMut() -> bool) -> bool {
    let until = Instant::now() + Duration::from_secs(25);
    while Instant::now() < until {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    f()
}

/// REQ: API-921 - through the poll loop: nothing is read while nobody may see it; with the right the
/// list is read; a failed read after a good one keeps it; when the right goes it is dropped; the log
/// has nothing of it.
#[tokio::test]
async fn api_921_the_poll_reads_keeps_and_drops_the_list() {
    let log = Log::default();
    let writer = log.clone();
    let sub = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || writer.clone())
        .finish();
    let _capture = tracing::subscriber::set_default(sub);

    let fail = Arc::new(AtomicBool::new(false));
    let reads = Arc::new(AtomicUsize::new(0));
    let addr = console(Arc::clone(&fail), Arc::clone(&reads)).await;
    let h = harness(&format!(
        "[[router]]\nname = \"gw\"\ntype = \"unifi\"\nurl = \"http://{addr}\"\napi_key_ref = \"k\"\ninterval_secs = 30\n"
    ));
    let key = zeroize::Zeroizing::new("tok-planted".to_owned());
    let kind = crate::secrets::value::Kind::Text;
    let value = crate::secrets::SecretValue::new(kind, key).unwrap();
    h.src
        .secrets
        .put("k", kind, &value, 0, "root", "local", 1)
        .unwrap();
    let set = |list: &[Value]| {
        h.src.config.store(Arc::new(Config {
            companion: entries(list),
            ..(**h.src.config.load()).clone()
        }));
        h.src.routers_changed.notify_one();
    };
    let forwards = || own(&h.src, false)[0].port_forwards.clone();
    set(&[entry_json("cmdb", None)]);
    let (stop, stop_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(crate::routers::run(Arc::clone(&h.src), stop_rx));
    assert!(
        within(|| h
            .src
            .routers
            .snapshot()
            .get("gw")
            .is_some_and(|s| s.state == "ok"))
        .await
    );
    assert_eq!(reads.load(Ordering::SeqCst), 0, "read without the right");
    assert_eq!(forwards().state, State::NotReadYet);

    set(&[entry_json("xdr", None)]);
    assert!(within(|| forwards().state == State::Ok).await);
    let good = forwards();
    assert_eq!(good.entries.as_ref().unwrap().len(), 1);

    fail.store(true, Ordering::SeqCst);
    // A wake reads a router with a stored credential again.
    h.src.routers_changed.notify_one();
    assert!(within(|| forwards().state == State::Failed).await);
    assert_eq!(forwards().entries, good.entries);
    assert_eq!(forwards().read_time, good.read_time);

    set(&[entry_json("xdr", Some("off"))]);
    assert!(within(|| h.src.routers.forwards("gw").entries.is_none()).await);
    assert_eq!(forwards().state, State::NotReadYet);

    // An administrator who looks has it read again.
    fail.store(false, Ordering::SeqCst);
    let (status, _, body) = h
        .call("GET", "/api/v1/routers/gw/port-forwards", None)
        .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    h.src.routers_changed.notify_one();
    assert!(within(|| forwards().state == State::Ok).await);
    let (_, _, body) = h
        .call("GET", "/api/v1/routers/gw/port-forwards", None)
        .await;
    assert_eq!(body["port_forwards"]["entries"][0]["name"], "PRIVATE-NAME");
    assert!(!body.to_string().contains("tok-planted"));
    let _ = stop.send(true);

    let text = String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned();
    assert!(text.contains("rest/portforward"), "the failure is logged");
    // The port as a number of its own: its digits can stand in a timestamp.
    assert!(
        !text
            .split(|c: char| !c.is_ascii_digit())
            .any(|d| d == "8443"),
        "{text}"
    );
    for secret in ["PRIVATE-NAME", "192.0.2.10", "tok-planted"] {
        assert!(!text.contains(secret), "{secret} in the log: {text}");
    }
}

// REQ: API-921 - text of the gateway loses bidirectional and invisible characters.
#[test]
fn api_921_invisible_format_characters_go() {
    let v = serde_json::json!({ "name": "we\u{202E}b\u{200B}\u{2066}\u{FEFF}", "src": "192.0.2.7\u{200F}" });
    let e = super::entry_of(&v);
    assert_eq!(e.name.as_deref(), Some("web"));
    assert_eq!(e.sources.value.as_deref(), Some("192.0.2.7"));
}

// REQ: API-921 - a read of the primary that does not arrive keeps the last list and says `failed`.
#[test]
fn api_921_a_replica_keeps_the_list_when_the_primarys_answer_does_not_arrive() {
    use wrendns_api::edge_facts::{EdgeReadSource as Source, EdgeReadState as State};
    let now = 1_800_000_000;
    let mut held = super::Held::default();
    held.apply(Some((Vec::new(), false)), now);
    let kind = wrendns_config::RouterKind::Unifi;
    let primary = vec![super::view("gw", kind, &held, true, now)];
    let own = || vec![super::view("gw", kind, &super::Held::default(), false, now)];
    let mut kept = None;

    let mut got = own();
    super::from_primary(&mut got, None, &mut kept, now);
    let r = &got[0].port_forwards;
    assert_eq!((r.source, r.state), (Source::None, State::Failed));

    let mut got = own();
    super::from_primary(&mut got, Some(primary.clone()), &mut kept, now);
    assert_eq!(got[0].port_forwards.state, State::Ok);

    let mut got = own();
    super::from_primary(&mut got, None, &mut kept, now + 60);
    let r = &got[0].port_forwards;
    assert_eq!((r.source, r.state), (Source::Primary, State::Failed));
    assert_eq!(r.entries, primary[0].port_forwards.entries);

    let mut got = own();
    super::from_primary(&mut got, None, &mut kept, now + super::MAX_AGE_SECS + 1);
    assert_eq!(got[0].port_forwards.entries, None);
    assert_eq!(kept, None);
}

// REQ: API-921 - routers after the sixteenth are said to be left out.
#[tokio::test]
async fn api_921_more_routers_than_an_answer_holds_is_said() {
    let toml = (0..17).fold(String::new(), |mut t, n| {
        use std::fmt::Write as _;
        let _ = write!(
            t,
            "[[router]]\nname = \"gw{n}\"\ntype = \"unifi\"\nurl = \"http://192.0.2.1\"\napi_key_ref = \"k\"\n"
        );
        t
    });
    let h = harness(&toml);
    h.src.config.store(Arc::new(Config {
        companion: entries(&[entry_json("xdr", None)]),
        ..(**h.src.config.load()).clone()
    }));
    let got = super::build(&h.src, "xdr", true).await.unwrap();
    assert_eq!((got.routers.len(), got.truncated), (16, true));
}
