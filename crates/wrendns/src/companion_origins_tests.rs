// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906 (issue 310; owner decision 2026-12-08) - the origins of a member's `api` list in the
//! companion pairing bundle: a one-label wildcard SAN expanded with the node's own name, the node-local
//! `[api] companion_origins` list first, and the fixed order of the tiers under the cap of four.

use std::sync::Arc;

use wrendns_api::auth::Auth;
use wrendns_config::{ApiTls, Config, SafeString};

use crate::companion_keys::{
    NodeKeySnapshot, local_node_snapshot, own_origins_first, shell_origins_of,
};
use crate::http::Sources;

const NOW: u64 = 1_800_000_000;

/// A node whose API certificate carries `sans`, with `edit` applied to the configuration. With
/// `cluster` its cluster node ID is a hex string, as in a real cluster.
fn node(
    dir: &std::path::Path,
    sans: &[&str],
    cluster: bool,
    edit: impl FnOnce(&mut Config),
) -> Arc<Sources> {
    let mut src = crate::http::tests::sources_in(dir);
    let cert = rcgen::generate_simple_self_signed(
        sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
    )
    .expect("a certificate");
    let cert_path = dir.join("api-cert.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    let mut cfg = (*src.config.load_full()).clone();
    cfg.api.tls = Some(ApiTls {
        self_signed: false,
        cert: Some(SafeString::new(cert_path.to_str().unwrap()).unwrap()),
        key: Some(SafeString::new("/unused/key.pem").unwrap()),
    });
    cfg.api.listen = "0.0.0.0:443".parse().unwrap();
    edit(&mut cfg);
    src.config.store(Arc::new(cfg));
    if cluster {
        let id = wrendns_cluster::node::Identity::init(
            &dir.join("cluster"),
            "home",
            vec!["https://127.0.0.1:1".into()],
            "site",
        )
        .unwrap();
        src.cluster = Some(wrendns_cluster::net::Cluster::new(id, "0.8.0"));
    }
    let state =
        Arc::new(wrendns_store::state::State::open(&dir.join("state.db")).expect("a state store"));
    let _ = src.auth.set(Arc::new(Auth::new(
        state,
        wrendns_api::auth::Settings::default(),
    )));
    Arc::new(src)
}

fn named(cfg: &mut Config, name: &str) {
    cfg.node.name = SafeString::new(name).unwrap();
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

/// This node's snapshot with its `api` as a companion gets it from a node on its own.
fn snapshot(src: &Sources) -> NodeKeySnapshot {
    let mut snap = local_node_snapshot(src, NOW).unwrap();
    snap.api = own_origins_first(std::slice::from_ref(&snap)).remove(0);
    snap
}

/// REQ: API-906 - a single node with a wildcard certificate and the apex: its own name under the
/// wildcard comes first, then the apex, then `<name>.local`; the expansion is not a launch origin.
#[test]
fn api_906_wildcard_san_expands_with_the_node_name() {
    let dir = tempfile::tempdir().unwrap();
    let src = node(
        dir.path(),
        &["*.home.example", "home.example"],
        false,
        |c| {
            named(c, "node-a");
        },
    );
    let snap = snapshot(&src);
    assert_eq!(
        snap.api,
        strs(&[
            "https://node-a.home.example",
            "https://home.example",
            "https://node-a.local"
        ])
    );
    assert_eq!(
        snap.launch_origins,
        strs(&["https://home.example", "https://node-a.local"])
    );
}

/// REQ: API-906 - in a cluster the node ID is a hex string with no record: the expansion uses the
/// node's own name (`[node] name`), not the ID the bundle calls the member by.
#[test]
fn api_906_wildcard_expansion_uses_the_name_not_the_cluster_node_id() {
    let dir = tempfile::tempdir().unwrap();
    let src = node(dir.path(), &["*.home.example", "home.example"], true, |c| {
        named(c, "node-b");
    });
    let snap = snapshot(&src);
    assert_ne!(
        snap.node, "node-b",
        "the member is called by its cluster node ID"
    );
    assert_eq!(snap.api[0], "https://node-b.home.example");
    assert!(
        !snap
            .api
            .iter()
            .any(|o| o.starts_with(&format!("https://{}.home.example", snap.node))),
        "{:?}",
        snap.api
    );
}

/// REQ: API-906 - the API's port stays on the expanded origin.
#[test]
fn api_906_wildcard_expansion_keeps_the_port() {
    let dir = tempfile::tempdir().unwrap();
    let src = node(dir.path(), &["*.home.example"], false, |c| {
        named(c, "node-a");
        c.api.listen = "0.0.0.0:8443".parse().unwrap();
    });
    let snap = snapshot(&src);
    assert_eq!(snap.api[0], "https://node-a.home.example:8443");
}

/// REQ: API-906 - only a wildcard whose `*` is the whole left-most label over a name of at least two
/// labels is expanded.
#[test]
fn api_906_invalid_wildcards_expand_to_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let src = node(
        dir.path(),
        &[
            "*.com",
            "f*.example.com",
            "*.*.example.com",
            "a.*.example.com",
            "*",
        ],
        false,
        |c| named(c, "node-a"),
    );
    let snap = snapshot(&src);
    assert_eq!(snap.api, strs(&["https://node-a.local"]), "{:?}", snap.api);
    // A nested wildcard name is fine: `*.lab.home.example` covers `node-a.lab.home.example`.
    let dir = tempfile::tempdir().unwrap();
    let src = node(
        dir.path(),
        &["*.lab.home.example", "*.lab.home.example"],
        false,
        |c| {
            named(c, "node-a");
        },
    );
    let snap = snapshot(&src);
    assert_eq!(snap.api[0], "https://node-a.lab.home.example");
    assert_eq!(
        snap.api.len(),
        2,
        "a repeated wildcard is expanded once: {:?}",
        snap.api
    );
}

/// REQ: API-906 - a name that is not one valid LDH label is not expanded.
#[test]
fn api_906_an_invalid_node_name_is_not_expanded() {
    for bad in [
        "pi.lab",
        "pi_1",
        "-pi",
        "pi-",
        &"a".repeat(64),
        "pi 1",
        "caf\u{e9}",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let src = node(dir.path(), &["*.home.example"], false, |c| {
            // SafeString refuses control characters; every name here is accepted by it.
            c.node.name = SafeString::new(bad).unwrap();
        });
        let snap = snapshot(&src);
        assert!(
            !snap.api.iter().any(|o| o.ends_with(".home.example")),
            "{bad:?}: {:?}",
            snap.api
        );
    }
    // An upper-case name is lowered.
    let dir = tempfile::tempdir().unwrap();
    let src = node(dir.path(), &["*.home.example"], false, |c| {
        named(c, "Node-A");
    });
    assert_eq!(snapshot(&src).api[0], "https://node-a.home.example");
}

/// REQ: API-906 - `[api] companion_origins` come first, in file order, in their normal form, and are
/// not launch origins, shell origins or part of the certificate pins.
#[test]
fn api_906_companion_origins_come_first_and_are_api_only() {
    let dir = tempfile::tempdir().unwrap();
    let src = node(
        dir.path(),
        &["*.home.example", "home.example"],
        false,
        |c| {
            named(c, "node-a");
            c.api.public_url = Some(SafeString::new("https://pi-a.example.com").unwrap());
            c.api.companion_origins = vec![
                SafeString::new("https://192.0.2.11:443/").unwrap(),
                SafeString::new("https://DNS.example.net:8443").unwrap(),
            ];
        },
    );
    let snap = snapshot(&src);
    assert_eq!(
        snap.api,
        strs(&[
            "https://192.0.2.11",
            "https://dns.example.net:8443",
            "https://pi-a.example.com",
            "https://node-a.home.example",
        ])
    );
    for o in ["https://192.0.2.11", "https://dns.example.net:8443"] {
        assert!(
            !snap.launch_origins.iter().any(|l| l == o),
            "{o} is a launch origin"
        );
        assert!(
            !shell_origins_of(&src, true, false).iter().any(|l| l == o),
            "{o} is a shell origin"
        );
    }
    assert!(
        snap.launch_origins
            .contains(&"https://pi-a.example.com".to_owned())
    );
}

/// REQ: API-906 - under the cap of four the tiers keep their order: the node-local list, `public_url`,
/// the derived names, then the rest, where IP origins and `<name>.local` come last and are dropped first.
#[test]
fn api_906_the_cap_drops_the_last_tiers_first() {
    let dir = tempfile::tempdir().unwrap();
    let src = node(
        dir.path(),
        &["*.home.example", "home.example", "192.0.2.5"],
        false,
        |c| {
            named(c, "node-a");
            c.api.public_url = Some(SafeString::new("https://pi-a.example.com").unwrap());
            c.api.companion_origins = vec![SafeString::new("https://192.0.2.11").unwrap()];
            c.local.device_domain = Some(SafeString::new("lan.example").unwrap());
        },
    );
    let snap = snapshot(&src);
    assert_eq!(
        snap.api,
        strs(&[
            "https://192.0.2.11",
            "https://pi-a.example.com",
            "https://node-a.home.example",
            "https://node-a.lan.example",
        ])
    );
    // All four slots taken by the node-local list: nothing else fits.
    let dir = tempfile::tempdir().unwrap();
    let src = node(dir.path(), &["*.home.example"], false, |c| {
        named(c, "node-a");
        c.api.companion_origins = ["a", "b", "c", "d"]
            .iter()
            .map(|n| SafeString::new(format!("https://{n}.example.net")).unwrap())
            .collect();
    });
    let snap = snapshot(&src);
    assert_eq!(
        snap.api,
        strs(&[
            "https://a.example.net",
            "https://b.example.net",
            "https://c.example.net",
            "https://d.example.net"
        ])
    );
}

/// REQ: API-906 - an origin that two tiers produce is listed once, at its first tier.
#[test]
fn api_906_an_origin_from_two_tiers_is_listed_once() {
    let dir = tempfile::tempdir().unwrap();
    let src = node(
        dir.path(),
        &["*.home.example", "home.example"],
        false,
        |c| {
            named(c, "node-a");
            c.api.public_url = Some(SafeString::new("https://node-a.home.example").unwrap());
            c.api.companion_origins =
                vec![SafeString::new("https://Node-A.home.example:443").unwrap()];
            c.local.device_domain = Some(SafeString::new("home.example").unwrap());
        },
    );
    let snap = snapshot(&src);
    assert_eq!(
        snap.api,
        strs(&[
            "https://node-a.home.example",
            "https://home.example",
            "https://node-a.local"
        ])
    );
}

/// REQ: API-906 - with nothing new configured and no wildcard the same origins are listed as before,
/// in the owner's tier order (issue 310): `<name>.<device_domain>`, the other names, then IP origins,
/// then `<name>.local`. This differs from the earlier sorted order, in which IP origins came before
/// names; under the cap of four names now rank before IP origins.
#[test]
fn api_906_nothing_configured_keeps_the_existing_origins() {
    let dir = tempfile::tempdir().unwrap();
    let src = node(dir.path(), &["home.example", "192.0.2.5"], false, |c| {
        named(c, "node-a");
        c.api.listen = "192.0.2.9:8053".parse().unwrap();
        c.local.device_domain = Some(SafeString::new("lan.example").unwrap());
    });
    let snap = snapshot(&src);
    assert_eq!(
        snap.api,
        strs(&[
            "https://node-a.lan.example:8053",
            "https://home.example:8053",
            "https://192.0.2.5:8053",
            "https://192.0.2.9:8053",
        ])
    );
    assert_eq!(snap.launch_origins.len(), 5, "{:?}", snap.launch_origins);
    assert!(
        snap.launch_origins
            .contains(&"https://node-a.local:8053".to_owned())
    );
}

/// REQ: API-906 - in a cluster the `<node>.<device_domain>` origin in the API list uses the node's own
/// name, not the hex cluster node ID (which has no record); the ID name is not in the list.
#[test]
fn api_906_device_domain_origin_uses_the_name_not_the_cluster_node_id() {
    let dir = tempfile::tempdir().unwrap();
    let src = node(
        dir.path(),
        &["*.example.com", "nas.example.com", "192.0.2.10"],
        true,
        |c| {
            named(c, "node-a");
            c.api.public_url = Some(SafeString::new("https://dns.example.com").unwrap());
            c.local.device_domain = Some(SafeString::new("home.arpa").unwrap());
        },
    );
    let snap = snapshot(&src);
    assert_eq!(
        snap.api,
        strs(&[
            "https://dns.example.com",
            "https://node-a.example.com",
            "https://node-a.home.arpa",
            "https://nas.example.com",
        ])
    );
    assert!(
        !snap.api.iter().any(|o| o.contains(&snap.node)),
        "{:?}",
        snap.api
    );
}

/// REQ: API-906 - a node-local origin is advertised even with no API certificate configured, and an
/// IPv6 literal keeps its brackets and port; the empty-list fallback is not used.
#[test]
fn api_906_companion_origins_without_tls_and_with_ipv6() {
    let dir = tempfile::tempdir().unwrap();
    let src = node(dir.path(), &["home.example"], false, |c| {
        c.api.tls = None;
        c.api.companion_origins = vec![SafeString::new("https://[2001:db8::7]:8443").unwrap()];
    });
    let snap = snapshot(&src);
    assert_eq!(snap.api, strs(&["https://[2001:db8::7]:8443"]));
}

/// A member as [`own_origins_first`] sees it.
fn member(name: &str, api: &[&str]) -> NodeKeySnapshot {
    NodeKeySnapshot {
        node: format!("id-{name}"),
        keys: Vec::new(),
        api: strs(api),
        tls_pins: Vec::new(),
        launch_origins: Vec::new(),
        label: Some(name.to_owned()),
        tokens: None,
        primary: false,
        declared: Vec::new(),
        public: None,
    }
}

/// REQ: API-906 (issue 559; owner decision 2026-12-30) - in a cluster the shared `public_url` comes last
/// in what a node offers, and still last when the list is cut to four; the web UI's own origins stay as
/// they are. A node on its own keeps it in second place.
#[test]
fn api_906_a_shared_public_url_is_last() {
    let sources = |clustered: bool| {
        let dir = tempfile::tempdir().unwrap();
        let src = node(
            dir.path(),
            &["*.home.example", "dns.home.example", "192.0.2.5"],
            clustered,
            |c| {
                named(c, "node-a");
                c.api.public_url = Some(SafeString::new("https://dns.home.example").unwrap());
            },
        );
        (src, dir)
    };
    let (alone, _d1) = sources(false);
    let (src, _d2) = sources(true);
    let cluster = src.cluster.as_deref().unwrap();
    let mut nodes = cluster.identity.registry();
    let mut other = nodes[0].clone();
    other.node_id = "00ff".into();
    nodes.push(other);
    cluster.identity.save_registry(&nodes).unwrap();
    let (one, snap) = (
        local_node_snapshot(&alone, NOW).unwrap(),
        local_node_snapshot(&src, NOW).unwrap(),
    );
    let local = format!("https://{}.local", snap.node);
    assert_eq!(
        snap.api,
        strs(&[
            "https://node-a.home.example",
            "https://192.0.2.5",
            &local,
            "https://dns.home.example",
        ])
    );
    assert_eq!(one.api[0], "https://dns.home.example");
    let shell = |s: &NodeKeySnapshot| {
        let named = s.launch_origins.iter().filter(|o| !o.contains(".local"));
        named.cloned().collect::<Vec<_>>()
    };
    assert_eq!(shell(&one), shell(&snap));
}

/// REQ: API-906 (issue 559; owner decision 2026-12-30) - what two members list is shared and goes last,
/// wherever it came from: an equal entry in `companion_origins` too, and the first place that an older
/// build gives the `public_url`. A certificate with every node's name puts all of them on each member:
/// its own name is still its own.
#[test]
fn api_906_what_members_share_goes_last() {
    let lists = |members: &[NodeKeySnapshot]| own_origins_first(members);
    // `companion_origins` with the same entry on both, then the older build's order.
    for shared_at in [0, 1] {
        let mut a = vec!["https://a.home.example", "https://192.0.2.1"];
        let mut b = vec!["https://b.home.example", "https://192.0.2.2"];
        a.insert(shared_at, "https://dns.home.example");
        b.insert(shared_at, "https://dns.home.example");
        let got = lists(&[member("a", &a), member("b", &b)]);
        assert_eq!(
            got[1],
            strs(&[
                "https://b.home.example",
                "https://192.0.2.2",
                "https://dns.home.example"
            ])
        );
    }
    // One member's own entry in `companion_origins` stays first.
    let got = lists(&[
        member("a", &["https://192.0.2.1", "https://dns.home.example"]),
        member("b", &["https://b.home.example", "https://dns.home.example"]),
    ]);
    assert_eq!(
        got[0],
        strs(&["https://192.0.2.1", "https://dns.home.example"])
    );
    let every = [
        "https://a.home.example",
        "https://b.home.example",
        "https://dns.home.example",
    ];
    let got = lists(&[member("a", &every), member("b", &every)]);
    assert_eq!(got[1][0], "https://b.home.example");
    // Two nodes that have one name.
    let twins = ["https://a.home.example", "https://192.0.2.1"];
    let got_twins = lists(&[
        member("a", &twins),
        member("a", &["https://a.home.example", "https://192.0.2.2"]),
    ]);
    assert_eq!(got_twins[1][0], "https://192.0.2.2");
    assert_eq!(got[1].len(), 3);
}

/// [`member`] with `companion_origins` and a `public_url`.
fn set_member(
    name: &str,
    declared: &[&str],
    public: Option<&str>,
    api: &[&str],
) -> NodeKeySnapshot {
    NodeKeySnapshot {
        declared: strs(declared),
        public: public.map(str::to_owned),
        ..member(name, api)
    }
}

/// REQ: API-906 (issue 559) - the `public_url` keeps the last of the four places: `.local` gives way
/// first, then the last address or name that the node worked out. Only four origins that the
/// administrator set for companions leave no place for it.
#[test]
fn api_906_the_public_url_keeps_a_place() {
    let public = "https://dns.x";
    let with = |declared: &[&str], rest: &[&str]| {
        let api = [declared, rest, &[public]].concat();
        let a = set_member("a", declared, Some(public), &api);
        own_origins_first(&[
            a,
            set_member("b", &[], Some(public), &["https://b.x", public]),
        ])
        .remove(0)
    };
    let four = [
        "https://a.x",
        "https://a.y",
        "https://192.0.2.1",
        "https://a.local",
    ];
    assert_eq!(
        with(&[], &four),
        strs(&["https://a.x", "https://a.y", "https://192.0.2.1", public])
    );
    assert_eq!(
        with(&["https://c.x"], &four[..3]),
        strs(&["https://c.x", "https://a.x", "https://a.y", public])
    );
    let declared = [
        "https://c1.x",
        "https://c2.x",
        "https://c3.x",
        "https://c4.x",
    ];
    assert_eq!(with(&declared[..3], &four), {
        let mut want = strs(&declared[..3]);
        want.push(public.into());
        want
    });
    assert_eq!(with(&declared, &four), strs(&declared));
}

/// REQ: API-906 (issue 559) - what does not make a shared origin one member's own: a node called `dns`,
/// a node whose name is the first number of an address, and the other member's `public_url`. With the
/// names of all nodes in each certificate, the same rule still finds each node's own name.
#[test]
fn api_906_a_label_does_not_take_a_shared_origin() {
    let dns = "https://dns.home.example";
    for public in [None, Some(dns)] {
        let got = own_origins_first(&[
            set_member("dns", &[], public, &[dns, "https://192.0.2.1"]),
            set_member("b", &[], public, &["https://192.0.2.2", dns]),
        ]);
        assert_eq!(got[0], strs(&["https://192.0.2.1", dns]), "{public:?}");
    }
    let ip = "https://192.0.2.9";
    let got = own_origins_first(&[
        member("192", &[ip, "https://192.home.example"]),
        member("b", &["https://b.home.example", ip]),
    ]);
    assert_eq!(got[0], strs(&["https://192.home.example", ip]));
    let every = ["https://a.home.example", "https://b.home.example"];
    let of_b = Some("https://a.home.example");
    let got = own_origins_first(&[member("a", &every), set_member("b", &[], of_b, &every)]);
    assert_eq!(got[0][0], every[0], "both shared: the member's own order");
    let got = own_origins_first(&[member("a", &every), member("b", &every)]);
    assert_eq!(
        (got[0][0].as_str(), got[1][0].as_str()),
        (every[0], every[1])
    );
}

/// REQ: API-906 (issue 559) - an entry of `companion_origins` stays first though another member lists the
/// same, by its certificate or in its own `companion_origins`: only when all members set it is it shared.
#[test]
fn api_906_one_member_cannot_push_back_anothers_companion_origins() {
    let mine = "https://node-a.example.net";
    let a = || set_member("a", &[mine], None, &[mine, "https://a.x"]);
    let c = || member("c", &["https://c.x"]);
    let taken = set_member("b", &[mine], None, &[mine, "https://b.x"]);
    let got = own_origins_first(&[a(), taken.clone(), c()]);
    assert_eq!(got[0], strs(&[mine, "https://a.x"]));
    let got = own_origins_first(&[a(), member("b", &["https://b.x", mine])]);
    assert_eq!(got[0][0], mine);
    let got = own_origins_first(&[a(), taken]);
    assert_eq!(got[0], strs(&["https://a.x", mine]), "one name for all");
}
