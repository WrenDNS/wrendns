// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906 (issue 310; owner decision 2026-12-08) - the origins of a member's `api` list in the
//! companion pairing bundle: a one-label wildcard SAN expanded with the node's own name, the node-local
//! `[api] companion_origins` list first, and the fixed order of the tiers under the cap of four.

use std::sync::Arc;

use wrendns_api::auth::Auth;
use wrendns_config::{ApiTls, Config, SafeString};

use crate::companion_keys::{local_node_snapshot, shell_origins_of};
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
    let snap = local_node_snapshot(&src, NOW).unwrap();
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
    let snap = local_node_snapshot(&src, NOW).unwrap();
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
    let snap = local_node_snapshot(&src, NOW).unwrap();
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
    let snap = local_node_snapshot(&src, NOW).unwrap();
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
    let snap = local_node_snapshot(&src, NOW).unwrap();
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
        let snap = local_node_snapshot(&src, NOW).unwrap();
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
    assert_eq!(
        local_node_snapshot(&src, NOW).unwrap().api[0],
        "https://node-a.home.example"
    );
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
    let snap = local_node_snapshot(&src, NOW).unwrap();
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
    let snap = local_node_snapshot(&src, NOW).unwrap();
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
    let snap = local_node_snapshot(&src, NOW).unwrap();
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
    let snap = local_node_snapshot(&src, NOW).unwrap();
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
    let snap = local_node_snapshot(&src, NOW).unwrap();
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
    let snap = local_node_snapshot(&src, NOW).unwrap();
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
    let snap = local_node_snapshot(&src, NOW).unwrap();
    assert_eq!(snap.api, strs(&["https://[2001:db8::7]:8443"]));
}
