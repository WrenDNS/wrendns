// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-920, CLU-010 (issue #612, ADR-1248) - what a node tells a paired companion of itself:
//! only protocol, host and port of an upstream, only the node's own facts, who has the right, the
//! bounds, and an older member.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Arc;

use serde_json::{Value, json};
use wrendns_api::companions_api::CompanionPatch;
use wrendns_api::node_facts::{
    CompanionNodeFacts, NodeFactsListenerProtocol as Listen, NodeFactsPlannedKind,
    NodeFactsSetting, NodeFactsTrafficKind as Kind, NodeFactsUpstreamProtocol as Proto,
};
use wrendns_api::problem::Code;
use wrendns_cluster::gate::{Feature, own_features};
use wrendns_config::{CompanionConfig, Config};
use wrendns_net::IfAddr;

use super::*;
use crate::companions_tests::{Fixture, admin_caller, sample_companion_json};
use crate::secrets_api_tests::{GATE, pair_both_features, pair_features};

const ISSUER: &str = "wrendns:reg:test";
const NOW: u64 = 1_800_000_000;

fn load(toml: &str) -> Config {
    wrendns_config::Loader::new()
        .toml_str("t.toml", toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config
}

/// A node that runs the configuration `toml`.
fn node(dir: &std::path::Path, toml: &str) -> Arc<Sources> {
    let src = Arc::new(crate::http::tests::sources_in(dir));
    apply(&src, toml);
    src
}

/// What a reload does with `toml`.
fn apply(src: &Sources, toml: &str) {
    let mut cfg = load(toml);
    cfg.node.data_dir = src.config.load().node.data_dir.clone();
    let (local, _) = wrendns_policy::LocalData::from_config(&cfg);
    let router = Router::from_config(&cfg).unwrap();
    src.pipeline.reload(
        Arc::new(router),
        crate::pipeline::Policy::from_config(&cfg, local),
    );
    src.config.store(Arc::new(cfg));
}

fn iface(name: &str, ip: &str) -> IfAddr {
    IfAddr {
        iface: name.to_owned(),
        ip: ip.parse().unwrap(),
        prefix: 24,
        up: true,
    }
}

fn facts(src: &Sources, interfaces: &[IfAddr]) -> CompanionNodeFacts {
    assemble(src, interfaces, false, ISSUER.to_owned(), NOW)
}

fn entry_json(id: &str, node_facts: Option<&str>) -> Value {
    let mut v = sample_companion_json(id, &format!("{id}.home.example.net"), "192.0.2.20");
    v["label"] = json!(format!("App {id}"));
    if let Some(n) = node_facts {
        v["node_facts"] = json!(n);
    }
    v
}

fn entries(list: &[Value]) -> Vec<CompanionConfig> {
    list.iter()
        .map(|v| serde_json::from_value(v.clone()).unwrap())
        .collect()
}

/// REQ: API-920 - a host name that may hold an account ID is cut to its registrable domain; the public
/// resolvers and ordinary names are given as they are.
#[test]
fn api_920_a_host_that_may_hold_an_account_id_is_shortened() {
    for whole in [
        "dns.google",
        "one.one.one.one",
        "security.cloudflare-dns.com",
        "dns10.quad9.net",
        "family-filter-dns.cleanbrowsing.org",
        "p0.freedns.controld.com",
        "dns.nextdns.io",
        "doh.familyshield.opendns.com",
        "dns.home.example.net",
        "example.net",
        "resolver",
    ] {
        assert_eq!(shown_host(whole), (whole.to_owned(), false), "{whole}");
    }
    for (host, base) in [
        ("abc123.dns.nextdns.io", "nextdns.io"),
        ("Laptop-abc123.DNS.NextDNS.io.", "nextdns.io"),
        ("abcdef.cloudflare-gateway.com", "cloudflare-gateway.com"),
        ("0123abcd.d.adguard-dns.com", "adguard-dns.com"),
        ("abcd1234ef.dns.controld.com", "controld.com"),
        ("dns123456.example.net", "example.net"),
        ("qzrtk.dns.example.co.uk", "example.co.uk"),
    ] {
        assert_eq!(shown_host(host), (base.to_owned(), true), "{host}");
    }
}

/// REQ: API-920 - of an upstream only the protocol, the host and the port leave: no path, query or user
/// part, no account ID in a host, no header, no TLS name, no proxy address.
#[test]
fn api_920_only_protocol_host_and_port_of_an_upstream_leave() {
    let dir = tempfile::tempdir().unwrap();
    let src = node(
        dir.path(),
        r#"
[[upstream]]
name = "doh-path"
url = "https://dns.example.net:8443/dns-query/PATHID111?account=QUERYID222"
bootstrap = ["192.0.2.53"]
headers = { "x-profile" = "HEADERID333" }

[[upstream]]
name = "dot-host"
url = "tls://hostid444.dns.nextdns.io"
bootstrap = ["192.0.2.53"]

[[upstream]]
name = "dot-sni"
url = "tls://192.0.2.60"
tls_server_name = "sniid555.dns.nextdns.io"

[[upstream]]
name = "proxied"
url = "https://dns.example.org/dns-query"
proxy = "socks5://192.0.2.70:1080"

[[upstream_group]]
name = "default"
members = ["doh-path", "dot-host", "dot-sni", "proxied"]
"#,
    );
    let got = facts(&src, &[]);
    let text = serde_json::to_string(&got).unwrap();
    for hidden in [
        "PATHID111",
        "QUERYID222",
        "HEADERID333",
        "hostid444",
        "sniid555",
        "192.0.2.70",
        "dns-query",
    ] {
        assert!(!text.contains(hidden), "{hidden} in {text}");
    }
    let by = |name: &str| got.upstreams.iter().find(|u| u.name == name).unwrap();
    let doh = by("doh-path");
    assert_eq!(
        (doh.protocol, doh.host.as_deref(), doh.port),
        (Proto::Https, Some("dns.example.net"), 8443)
    );
    let dot = by("dot-host");
    assert_eq!(dot.host.as_deref(), Some("nextdns.io"));
    assert!(dot.host_shortened);
    assert_eq!((dot.protocol, dot.port), (Proto::Tls, 853));
    assert_eq!(by("dot-sni").addresses, ["192.0.2.60"]);
    let proxied = by("proxied");
    assert!(proxied.through_proxy && proxied.addresses.is_empty());
    // A URL with a user part is no upstream at all.
    assert!(Endpoint::parse("https://USERID@dns.example.net/dns-query").is_err());
    // The host name's servers are said, so that the lookup is expected.
    let lookup = got
        .dns_traffic
        .iter()
        .find(|t| t.kind == Kind::NameLookup)
        .unwrap();
    assert!(lookup.servers.iter().any(|s| s.host == "192.0.2.53"));
}

/// REQ: API-920 - a node that resolves from the root servers says so; a resolver of one stub zone only
/// doesn't. A reload with other upstreams is what the next answer says.
#[test]
fn api_920_resolving_from_the_root_servers_and_a_reload() {
    let dir = tempfile::tempdir().unwrap();
    let src = node(
        dir.path(),
        r#"
[[upstream]]
name = "own"
url = "recursive://"

[[upstream_group]]
name = "default"
members = ["own"]
"#,
    );
    let got = facts(&src, &[]);
    assert!(got.resolves_from_root);
    assert_eq!(got.upstreams.len(), 1);
    let own = &got.upstreams[0];
    assert_eq!(
        (own.protocol, own.host.as_deref(), own.port),
        (Proto::Recursive, None, 53)
    );
    assert!(got.dns_traffic.iter().all(|t| t.kind != Kind::RootZoneCopy));

    apply(
        &src,
        r#"
[[upstream]]
name = "plain"
url = "udp://192.0.2.1"

[[upstream]]
name = "stub"
url = "recursive://"
recursive = { stub_zone = "corp.example.net", stub_servers = ["192.0.2.80"] }

[[upstream]]
name = "unused"
url = "udp://192.0.2.99"

[[upstream_group]]
name = "default"
members = ["plain"]

[[upstream_group]]
name = "corp"
members = ["stub"]
"#,
    );
    let got = facts(&src, &[]);
    assert!(!got.resolves_from_root);
    let names: Vec<&str> = got.upstreams.iter().map(|u| u.name.as_str()).collect();
    assert_eq!(names, ["plain", "stub"], "an unused one isn't asked");
    assert_eq!(got.upstreams[1].addresses, ["192.0.2.80"]);

    apply(
        &src,
        r#"
[[upstream]]
name = "own"
url = "recursive://"
recursive = { local_root = true }

[[upstream_group]]
name = "default"
members = ["own"]
"#,
    );
    let got = facts(&src, &[]);
    let copy = got
        .dns_traffic
        .iter()
        .find(|t| t.kind == Kind::RootZoneCopy)
        .unwrap();
    assert!(!copy.servers.is_empty() && copy.servers.iter().all(|s| s.port == 53));
}

/// REQ: API-920 - the node's own addresses and listeners, and the shared address with whether this node
/// holds it now.
#[test]
fn api_920_own_addresses_listeners_and_the_shared_address() {
    let dir = tempfile::tempdir().unwrap();
    let src = node(
        dir.path(),
        r#"
[[listen]]
proto = "udp"
addr = "0.0.0.0:53"

[[listen]]
proto = "tcp"
addr = "[::]:53"

[[listen]]
proto = "udp"
addr = "127.0.0.1:5353"

[cloud]
home_addresses = ["192.0.2.10"]

[local]
device_domain = "home.example.net"
shared_name = "dns.home.example.net"

[[record]]
name = "dns.home.example.net"
type = "AAAA"
value = "2001:db8::10"

[[upstream]]
name = "plain"
url = "udp://192.0.2.1"

[[upstream_group]]
name = "default"
members = ["plain"]
"#,
    );
    let mut down = iface("eth1", "198.51.100.9");
    down.up = false;
    let interfaces = [
        iface("lo", "127.0.0.1"),
        iface("eth0", "192.0.2.11"),
        iface("eth0", "192.0.2.10"),
        iface("eth0", "2001:db8::11"),
        iface("eth0", "fe80::11"),
        iface("docker0", "172.17.0.1"),
        down,
    ];
    let got = facts(&src, &interfaces);
    assert_eq!(got.schema, "wrendns.companion.node-facts/1");
    assert_eq!(got.valid_for_s, 300);
    assert_eq!(got.time, "2027-01-15T08:00:00Z");
    assert!(got.dns_server);
    assert_eq!(got.addresses, ["192.0.2.10", "192.0.2.11", "2001:db8::11"]);
    let listeners: Vec<(Listen, u16, Vec<String>)> = got
        .listeners
        .iter()
        .map(|l| (l.protocol, l.port, l.addresses.clone()))
        .collect();
    assert_eq!(
        listeners,
        [
            (
                Listen::Udp,
                53,
                vec!["192.0.2.10".to_owned(), "192.0.2.11".to_owned()]
            ),
            (Listen::Tcp, 53, got.addresses.clone()),
        ],
        "a listener on loopback isn't one for the network"
    );
    let shared: Vec<(&str, bool)> = got
        .shared_addresses
        .iter()
        .map(|s| (s.address.as_str(), s.held))
        .collect();
    assert_eq!(shared, [("192.0.2.10", true), ("2001:db8::10", false)]);
    assert_eq!(got.links, [], "not linked: no tunnel");
    assert_eq!(got.planned, []);

    // In a container's own network the interfaces say nothing of the home.
    let got = assemble(&src, &interfaces, true, ISSUER.to_owned(), NOW);
    assert!(got.addresses.is_empty(), "{:?}", got.addresses);
}

/// REQ: API-920 - the other DNS traffic that is configured, and a rollout that runs.
#[test]
fn api_920_other_dns_traffic_and_planned_work() {
    let dir = tempfile::tempdir().unwrap();
    let src = node(
        dir.path(),
        r#"
[probe]
targets = ["https://192.0.2.90:443/dns-query/PROBEID"]

[[upstream]]
name = "plain"
url = "udp://192.0.2.1"

[[upstream_group]]
name = "default"
members = ["plain"]
"#,
    );
    let got = facts(&src, &[]);
    let of = |k: Kind| got.dns_traffic.iter().find(|t| t.kind == k);
    let probe = of(Kind::ListenerProbe).unwrap();
    assert_eq!(probe.servers[0].addresses, ["192.0.2.90"]);
    assert!(of(Kind::CertificateCheck).is_none() && of(Kind::NetworkDnsCheck).is_none());
    assert!(!serde_json::to_string(&got).unwrap().contains("PROBEID"));

    // An update rollout that runs.
    crate::update_rollout::hub(&src).driver.lock().unwrap().rec =
        Some(wrendns_cluster::wire::UpdateRolloutMsg {
            state: "running".to_owned(),
            started_s: NOW - 60,
            ..Default::default()
        });
    let got = facts(&src, &[]);
    assert_eq!(got.planned.len(), 1);
    assert_eq!(got.planned[0].kind, NodeFactsPlannedKind::UpdateRollout);
    assert_eq!(
        got.planned[0].start.as_deref(),
        Some("2027-01-15T07:59:00Z")
    );
    assert_eq!(got.planned[0].end, None);
}

/// REQ: API-920 - the checks and updates at a DNS provider, with the name servers only when the node has
/// found them before; no credential and no key name.
#[test]
fn api_920_dns_provider_traffic() {
    let cfg = load(
        r#"
[[dns_provider]]
name = "cloudflare"
kind = "cloudflare"
zone = "validation.known.example.org"
credential_ref = "providercred"

[[dns_provider]]
name = "manual"
kind = "delegated"
zone = "known.example.net"
delegated_to = "cloudflare"

[[dns_provider]]
name = "bind"
kind = "rfc2136"
zone = "facts.example.net"
credential_ref = "providercred"
server = "ns1.facts.example.net"
key_name = "nodekeyname"
"#,
    );
    let mut before = Vec::new();
    provider_traffic(&mut before, &cfg);
    let of = |list: &[NodeFactsTraffic], k: Kind| list.iter().find(|t| t.kind == k).cloned();
    let check = of(&before, Kind::RecordCheck).unwrap();
    assert_eq!(check.zones, ["known.example.net"]);
    assert!(check.servers.is_empty(), "nothing is looked up for this");
    let update = of(&before, Kind::DnsUpdate).unwrap();
    assert_eq!(update.zones, ["facts.example.net"]);
    assert_eq!(
        (update.servers[0].host.as_str(), update.servers[0].port),
        ("ns1.facts.example.net", 53)
    );
    let text = serde_json::to_string(&before).unwrap();
    assert!(
        !text.contains("providercred") && !text.contains("nodekeyname"),
        "{text}"
    );

    crate::authoritative::remember(
        "Known.example.net",
        &[crate::authoritative::Server {
            name: "ns1.host.example.org".to_owned(),
            addrs: vec!["198.51.100.53".parse().unwrap()],
        }],
    );
    let mut after = Vec::new();
    provider_traffic(&mut after, &cfg);
    let check = of(&after, Kind::RecordCheck).unwrap();
    assert_eq!(check.servers[0].host, "ns1.host.example.org");
    assert_eq!(check.servers[0].addresses, ["198.51.100.53"]);
}

/// REQ: API-920 - the lists are bounded.
#[test]
fn api_920_the_answer_is_bounded() {
    let mut toml = String::new();
    let mut members = Vec::new();
    for i in 0..70 {
        let _ = write!(
            toml,
            "[[upstream]]\nname = \"u{i}\"\nurl = \"udp://198.51.100.{i}\"\n\n"
        );
        members.push(format!("\"u{i}\""));
    }
    for port in 5300..5320 {
        let _ = write!(
            toml,
            "[[listen]]\nproto = \"udp\"\naddr = \"0.0.0.0:{port}\"\n\n"
        );
    }
    let _ = write!(
        toml,
        "[[upstream_group]]\nname = \"default\"\nmembers = [{}]\n",
        members.join(", ")
    );
    let dir = tempfile::tempdir().unwrap();
    let src = node(dir.path(), &toml);
    let interfaces: Vec<IfAddr> = (1..40)
        .map(|i| iface("eth0", &format!("192.0.2.{i}")))
        .collect();
    let got = facts(&src, &interfaces);
    assert_eq!(got.upstreams.len(), 64);
    assert_eq!(got.addresses.len(), 16);
    assert_eq!(got.listeners.len(), 16);
    assert!(got.listeners.iter().all(|l| l.addresses.len() == 16));
}

/// REQ: API-920 - on by default for `xdr` only; `on`, `off` and a link; an administrator sees the answer
/// also without the right.
#[tokio::test]
async fn api_920_who_may_read_the_node_facts() {
    let dir = tempfile::tempdir().unwrap();
    let mut src = crate::http::tests::sources_in(dir.path());
    let state = Arc::new(wrendns_store::state::State::open(&dir.path().join("state.db")).unwrap());
    let auth = Arc::new(wrendns_api::auth::Auth::new(
        state,
        wrendns_api::auth::Settings::default(),
    ));
    let _ = src.auth.set(auth);
    let mut link = json!({
        "id": "films", "label": "Films", "upstream": "https://films.home.example.net",
        "address": ["192.0.2.50"], "link": true
    });
    let mut cfg = Config {
        companion: entries(&[
            entry_json("xdr", None),
            entry_json("cmdb", None),
            entry_json("hub", Some("on")),
            link.clone(),
        ]),
        ..Config::default()
    };
    src.config = arc_swap::ArcSwap::from_pointee(cfg.clone());
    let src = Arc::new(src);

    for (id, allowed) in [("xdr", true), ("cmdb", false), ("hub", true)] {
        let got = build(&src, id, true).await;
        assert_eq!(got.is_ok(), allowed, "{id}: {got:?}");
        if !allowed {
            assert_eq!(got.unwrap_err().code, Code::CompanionNodeFactsOff);
        }
        assert!(
            build(&src, id, false).await.is_ok(),
            "{id}: the admin sees it"
        );
    }
    assert_eq!(
        build(&src, "films", true).await.unwrap_err().code,
        Code::CompanionRemoved
    );
    assert_eq!(
        build(&src, "nobody", false).await.unwrap_err().code,
        Code::CompanionNotFound
    );

    cfg.companion = entries(&[entry_json("xdr", Some("off"))]);
    src.config.store(Arc::new(cfg.clone()));
    assert_eq!(
        build(&src, "xdr", true).await.unwrap_err().code,
        Code::CompanionNodeFactsOff
    );

    // A link can't have the setting at all.
    link["node_facts"] = json!("on");
    cfg.companion = entries(&[link]);
    let problems = wrendns_config::companion::problems(&cfg);
    assert!(
        problems.iter().any(|(p, _)| p == "companion[0].node_facts"),
        "{problems:?}"
    );
}

fn patch(setting: NodeFactsSetting) -> CompanionPatch {
    CompanionPatch {
        node_facts: Some(setting),
        ..CompanionPatch::default()
    }
}

/// REQ: API-920, API-902 - off is simple, a new right goes through the guarded change and is in the audit
/// log; an entry that is there needs no migration.
#[tokio::test]
async fn api_920_turning_it_on_is_guarded_and_off_is_simple() {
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
    assert!(pv.effect.contains("node facts: yes"), "{}", pv.effect);
    assert!(pv.effect.contains("node facts: no"), "{}", pv.effect);
    // The right that the default gives has a line of its own, for `xdr` only.
    let lines: Vec<&String> = pv
        .warnings
        .iter()
        .filter(|w| w.contains("which DNS servers it asks"))
        .collect();
    assert!(
        lines.len() == 1 && lines[0].contains("`xdr`"),
        "{:?}",
        pv.warnings
    );
    let allowed = |id: &str| entry(&f.src, id).unwrap().node_facts_allowed();
    assert!(allowed("xdr") && !allowed("hub"));

    let change = |id: &'static str, setting| {
        crate::companions::patch_companion(
            &f.src,
            id.to_owned(),
            patch(setting),
            None,
            "admin".into(),
        )
    };
    let off = change("xdr", NodeFactsSetting::Off).await.unwrap();
    assert_eq!(off.node_facts, Some(NodeFactsSetting::Off));
    assert_eq!(off.node_facts_allowed, Some(false));
    assert!(!allowed("xdr"));
    for (id, setting) in [
        ("xdr", NodeFactsSetting::On),
        ("xdr", NodeFactsSetting::Automatic),
        ("hub", NodeFactsSetting::On),
    ] {
        let why = change(id, setting).await.unwrap_err();
        assert_eq!(why.code, Code::WeakeningNeedsGuarded, "{id} {setting:?}");
    }
    // `off` for one that hasn't the right gives nothing, so it is taken.
    change("hub", NodeFactsSetting::Off).await.unwrap();

    let mut hub_on = hub.clone();
    hub_on["node_facts"] = json!("on");
    let pv = f.put(&caller, vec![xdr, hub_on]).await.unwrap();
    assert!(pv.weakening, "a new right is a weakening");
    assert!(allowed("xdr") && allowed("hub"));
    let log = f
        .src
        .auth
        .get()
        .unwrap()
        .state()
        .audit_page(None, 100, None, None);
    let log = format!("{log:?}");
    assert!(log.contains("companion.node_facts"), "{log}");
}

/// REQ: API-920, CLU-010 - a member that doesn't know the setting: an explicit value waits for it, what
/// is not set doesn't.
#[tokio::test]
async fn api_920_an_explicit_value_waits_for_an_older_member() {
    let _turn = GATE.lock().await;
    let older: Vec<String> = own_features()
        .into_iter()
        .filter(|f| f != Feature::CompanionNodeFacts.name())
        .collect();
    let nodes = pair_features("1.2.0", "1.1.1", Some(older)).await;
    let cfg = |node_facts| Config {
        companion: entries(&[entry_json("xdr", node_facts)]),
        ..Config::default()
    };
    let gate = |before: &Config, after: &Config| {
        crate::upgrade_gate::enforce_companions(Some(&nodes.primary), before, after)
    };
    assert_eq!(gate(&cfg(None), &cfg(None)), Ok(()));
    let why = gate(&cfg(None), &cfg(Some("off"))).unwrap_err();
    assert!(why.contains("node facts") && why.contains("1.1.1"), "{why}");
    assert_eq!(gate(&cfg(Some("off")), &cfg(None)), Ok(()));
    // Not set, nothing is written that the older member would refuse.
    let text = serde_json::to_string(&cfg(None).companion).unwrap();
    assert!(!text.contains("node_facts"), "{text}");

    // The start-up hold takes the key out of what is published, and only the key.
    let hold = crate::upgrade_gate::Hold::new();
    let mut served = cfg(Some("off"));
    assert!(hold.at_start_for(&mut served, true, &[Feature::Companions]));
    assert_eq!(hold.held_features(), [Feature::CompanionNodeFacts]);
    assert_eq!(served.companion.len(), 1);
    let text = serde_json::to_string(&served.companion).unwrap();
    assert!(!text.contains("node_facts"), "{text}");
}

/// REQ: API-920, CLU-010 - while a member doesn't know the setting, the default gives nothing on a
/// primary or a replica; a value that is set counts.
#[tokio::test]
async fn api_920_no_default_right_while_a_member_does_not_know_it() {
    let _turn = GATE.lock().await;
    let older: Vec<String> = own_features()
        .into_iter()
        .filter(|f| f != Feature::CompanionNodeFacts.name())
        .collect();
    let mixed = pair_features("1.2.0", "1.1.1", Some(older.clone())).await;
    let old_primary = pair_both_features("1.1.1", "1.2.0", Some(older), None).await;
    let same = pair_features("1.2.0", "1.2.0", None).await;
    for (cluster, known) in [
        (&mixed.primary, false),
        (&old_primary.replica, false),
        (&same.primary, true),
        (&same.replica, true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut src = crate::http::tests::sources_in(dir.path());
        src.cluster = Some(Arc::clone(cluster));
        let cfg = Config {
            companion: entries(&[entry_json("xdr", None), entry_json("hub", Some("on"))]),
            ..Config::default()
        };
        src.config = arc_swap::ArcSwap::from_pointee(cfg);
        let right = |id: &str| allowed(&src, &entry(&src, id).unwrap());
        assert_eq!(right("xdr"), known);
        assert!(right("hub"));
    }
}

/// REQ: API-920, CLU-010 - during a start-up hold, another edit keeps a stored `off`, and a change of
/// the setting itself waits.
#[tokio::test]
async fn api_920_a_start_up_hold_keeps_a_stored_off() {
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
    // The reload of the hold leaves the key out again.
    f.src.config.store(Arc::new(served));
    let auto = change(patch(NodeFactsSetting::Automatic)).await;
    hold.clear();

    let simple = simple.unwrap();
    assert_eq!(simple.node_facts, Some(NodeFactsSetting::Off));
    assert_eq!(simple.node_facts_allowed, Some(false));
    assert_eq!(auto.unwrap_err().code, Code::UpgradeRequired);
    let state = Arc::clone(f.src.auth.get().unwrap().state());
    let stored = crate::managed::entries(&state).companions;
    assert_eq!(stored[0].1.header_timeout_s, 20);
    assert_eq!(stored[0].1.node_facts.as_str(), "off");
}

/// Publishes `list` in a guarded change and starts a hold on it, as a primary's start-up does.
async fn held(f: &Fixture, list: Vec<Value>) {
    let _ = f.src.guarded.set(Arc::clone(&f.engine));
    f.put(&admin_caller(), list).await.unwrap();
    let mut served = (**f.src.config.load()).clone();
    f.src.unheld.store(Some(Arc::new(served.clone())));
    let hold = &crate::upgrade_gate::HOLD;
    assert!(hold.at_start_for(&mut served, true, &[Feature::Companions]));
    f.src.config.store(Arc::new(served));
}

fn stored(f: &Fixture) -> Vec<CompanionConfig> {
    let state = Arc::clone(f.src.auth.get().unwrap().state());
    let entries = crate::managed::entries(&state).companions;
    entries.into_iter().map(|(_, c)| c).collect()
}

/// REQ: API-920, CLU-010 - during a start-up hold an entry with a stored value can become a link: the
/// write succeeds and the stored row has no `node_facts`.
#[tokio::test]
async fn api_920_a_held_entry_can_become_a_link() {
    let _turn = GATE.lock().await;
    let f = Fixture::new(|_, _| {});
    held(&f, vec![entry_json("xdr", Some("off"))]).await;
    let link = json!({
        "id": "xdr", "label": "App xdr", "upstream": "https://xdr.home.example.net",
        "address": ["192.0.2.20"], "link": true
    });
    let got = f.put(&admin_caller(), vec![link]).await;
    crate::upgrade_gate::HOLD.clear();

    got.unwrap();
    let rows = stored(&f);
    assert!(rows[0].link, "{rows:?}");
    let text = serde_json::to_string(&rows).unwrap();
    assert!(!text.contains("node_facts"), "{text}");
}

/// REQ: API-920, API-902, CLU-010 - during a start-up hold a guarded change that has another value
/// than the stored one is refused: in both directions, to `automatic` (what the switch of `xdr`
/// sends) and without the key, which is `automatic` in a whole list. One with the stored value is
/// applied.
#[tokio::test]
async fn api_920_a_held_value_is_not_changed_by_a_guarded_change() {
    let _turn = GATE.lock().await;
    for (was, to) in [
        ("off", Some("on")),
        ("off", Some("automatic")),
        ("off", None),
        ("on", Some("off")),
        ("on", Some("automatic")),
        ("on", None),
    ] {
        let f = Fixture::new(|_, _| {});
        held(&f, vec![entry_json("xdr", Some(was))]).await;
        let served = f.src.config.load_full();
        let refused = f.put(&admin_caller(), vec![entry_json("xdr", to)]).await;
        f.src.config.store(served);
        let mut renamed = entry_json("xdr", Some(was));
        renamed["label"] = json!("Renamed");
        let kept = f.put(&admin_caller(), vec![renamed]).await;
        crate::upgrade_gate::HOLD.clear();

        let code = refused.map(|_| ()).map_err(|p| p.code);
        assert_eq!(code, Err(Code::UpgradeRequired), "{was} to {to:?}");
        kept.unwrap();
        let rows = stored(&f);
        assert_eq!(rows[0].label.as_str(), "Renamed");
        assert_eq!(rows[0].node_facts.as_str(), was);
    }
}

/// REQ: API-920, CLU-010 - a member that this node has no connection to is not called too old.
#[test]
fn api_920_a_member_without_a_connection_is_not_called_too_old() {
    use wrendns_cluster::gate::check_members;
    let refused =
        check_members(&[], &["node-c".to_owned()], Feature::CompanionNodeFacts).unwrap_err();
    let reason = |primary| crate::companions::unseen_members_reason(&refused, primary).unwrap();
    let replica = reason(false);
    assert!(
        replica.contains("no connection to node node-c"),
        "{replica}"
    );
    assert!(replica.contains("on the primary"), "{replica}");
    assert!(!replica.contains("upgrade"), "{replica}");
    let primary = reason(true);
    assert!(!primary.contains("on the primary"), "{primary}");

    let none: Vec<String> = Vec::new();
    let old = wrendns_cluster::gate::check(
        [("node-b", "1.1.1", none.as_slice())],
        Feature::CompanionNodeFacts,
    )
    .unwrap_err();
    assert_eq!(crate::companions::unseen_members_reason(&old, false), None);
}

/// REQ: API-920 - the judgement of the members is kept for a few seconds; a change of the member list
/// counts at once, and any other change when that time has passed.
#[test]
fn api_920_the_judgement_is_kept_until_the_member_list_changes() {
    let cache = KnownCache::default();
    let t0 = Instant::now();
    let one = vec![("node-b".to_owned(), "1.2.0".to_owned(), own_features())];
    let mut two = one.clone();
    two.push(("node-c".to_owned(), "1.1.1".to_owned(), Vec::new()));
    let soon = t0 + KNOWN_FOR / 2;
    assert!(cache.get(one.clone(), t0, || true));
    assert!(cache.get(one.clone(), soon, || panic!("judged again")));
    assert!(!cache.get(two.clone(), soon, || false));
    assert!(!cache.get(two.clone(), soon, || panic!("judged again")));
    assert!(cache.get(one.clone(), soon, || true));
    assert!(!cache.get(one, soon + KNOWN_FOR, || false));
}

/// REQ: API-920 - the addresses of a cluster URL are taken as they are; a name is not looked up.
#[test]
fn api_920_advertised_addresses() {
    let ip = |s: &str| s.parse::<IpAddr>().ok();
    assert_eq!(advertised_ip("https://192.0.2.11:8054"), ip("192.0.2.11"));
    assert_eq!(advertised_ip("[2001:db8::11]:8054"), ip("2001:db8::11"));
    assert_eq!(advertised_ip("https://pi-01.example.net:8054"), None);
}
