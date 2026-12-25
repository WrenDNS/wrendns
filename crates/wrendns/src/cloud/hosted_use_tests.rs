// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-903 (T36.7; ADR-1184) — the notes of the listeners as a list of devices.

#![allow(clippy::unwrap_used)] // test assertions

use super::*;

const NOW: u64 = 1_800_000_000;
const DAY: u64 = 86_400;
const KEY: &str = "abcdefghijklmnopqrstuvwxy2";

fn cfg(more: &str) -> Config {
    let clients = format!(
        "[[client]]\nname = \"phone\"\nid = \"dev_00000000000000000000000000000001\"\nmatch = [\"id:{KEY}\"]\n\
         [[client]]\nname = \"tablet\"\nmatch = [\"192.0.2.20\"]\n{more}"
    );
    wrendns_config::Loader::new()
        .toml_str("t.toml", &clients)
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config
}

fn seen(
    p: &Pipeline,
    c: &Config,
    peer: &str,
    key: Option<&str>,
    away: bool,
    at: u64,
) -> Option<CloudHostedDevice> {
    let u = HostedUser {
        peer: peer.parse().unwrap(),
        client_id: key.and_then(wrendns_net::ClientId::new),
        transport: wrendns_net::Transport::Dot,
        gated: away,
        relayed: away,
    };
    device(p, c, &u, at)
}

fn part(devices: Vec<CloudHostedDevice>, since: u64) -> HostedUse {
    HostedUse {
        known: true,
        since,
        devices,
    }
}

#[test]
fn cld_903_a_connection_becomes_the_device_that_its_queries_are_logged_for() {
    let c = cfg("");
    let p = crate::pipeline::tests_support::pipeline_from(&c);
    let tablet = seen(&p, &c, "192.0.2.20", None, false, 5).unwrap();
    assert_eq!(
        (tablet.key.as_str(), tablet.name.as_deref()),
        ("name:tablet", Some("tablet"))
    );
    assert_eq!(
        (
            tablet.address.as_deref(),
            tablet.last_at_home,
            tablet.last_away
        ),
        (Some("192.0.2.20"), Some(5), None)
    );

    // Away only the key says who it is. The address is the relay's claim, so it is not shown, and it
    // makes no other device of this home out of the phone.
    let away = seen(&p, &c, "192.0.2.20", Some(KEY), true, 6).unwrap();
    assert_eq!(away.key, "dev_00000000000000000000000000000001");
    assert_eq!(
        (away.address, away.last_at_home, away.last_away),
        (None, None, Some(6))
    );
    assert!(seen(&p, &c, "192.0.2.20", None, true, 6).is_none());
    assert!(
        seen(
            &p,
            &c,
            "192.0.2.20",
            Some("zzzzzzzzzzzzzzzzzzzzzzzzz2"),
            true,
            6
        )
        .is_none()
    );

    // One that is not in the registry is listed by its hardware address, or else by its IP address.
    let ip: IpAddr = "192.0.2.77".parse().unwrap();
    assert_eq!(
        seen(&p, &c, "192.0.2.77", None, false, 7).unwrap().key,
        "ip:192.0.2.77"
    );
    p.neighbors.replace([(ip, [2, 0, 0, 0, 0, 0x4d])]);
    let lease = crate::devices::Lease {
        mac: "02:00:00:00:00:4d".into(),
        ip: "192.0.2.77".parse().unwrap(),
        hostname: Some("guest-phone".into()),
        ..serde_json::from_str(r#"{"mac":"","ip":"192.0.2.77","expires":0}"#).unwrap()
    };
    p.dhcp_leases.store(Arc::new([(lease.ip, lease)].into()));
    let guest = seen(&p, &c, "192.0.2.77", None, false, 7).unwrap();
    assert_eq!(
        (guest.key.as_str(), guest.name.as_deref()),
        ("mac:02:00:00:00:00:4d", Some("guest-phone"))
    );
    assert!(
        seen(&p, &c, "127.0.0.1", None, false, 7).is_none(),
        "this node itself"
    );
}

#[test]
fn cld_903_the_clusters_list_has_each_device_once() {
    let d = |key: &str, home: Option<u64>, away: Option<u64>, address: Option<&str>| {
        CloudHostedDevice {
            key: key.into(),
            name: None,
            address: address.map(str::to_owned),
            last_at_home: home,
            last_away: away,
        }
    };
    let a = part(
        vec![
            d("a", Some(10), None, Some("192.0.2.1")),
            d("b", Some(5), None, None),
        ],
        3,
    );
    let b = part(vec![d("a", Some(20), Some(4), Some("192.0.2.9"))], 7);
    let all = merge([a.clone(), b]);
    assert_eq!(
        (all.known, all.since),
        (true, 7),
        "as far back as every member's"
    );
    assert_eq!(
        all.devices,
        vec![
            d("a", Some(20), Some(4), Some("192.0.2.9")),
            d("b", Some(5), None, None)
        ]
    );
    // A member that keeps nothing makes the whole list unknown, not short.
    let none = merge([a, HostedUse::default()]);
    assert_eq!((none.known, none.devices.len()), (false, 0));
    assert!(!merge([]).known);
}

#[test]
fn cld_903_the_list_is_kept_for_30_days_and_over_a_restart() {
    let c = cfg("");
    let p = crate::pipeline::tests_support::pipeline_from(&c);
    let state = State::in_memory().unwrap();
    let before = state.config_version().unwrap();
    let cert = HostedCert::default();
    let users = Users::default();
    users.collect(&cert, &p, &c, Some(&state), NOW);
    assert_eq!(users.list(&c, NOW), part(vec![], NOW));
    let tablet = seen(&p, &c, "192.0.2.20", None, false, NOW + DAY).unwrap();
    add(&mut users.inner().kept.devices, tablet.clone());
    users.inner().dirty = true;
    users.collect(&cert, &p, &c, Some(&state), NOW + DAY);
    assert_eq!(state.config_version().unwrap(), before);

    // After a restart the list is the same, and a device that got another name shows that one.
    let again = Users::default();
    let mut renamed = c.clone();
    renamed.client[0].name = wrendns_config::SafeString::new("old phone").unwrap();
    again.collect(&cert, &p, &renamed, Some(&state), NOW + 2 * DAY);
    assert_eq!(again.list(&renamed, NOW + 2 * DAY), part(vec![tablet], NOW));
    again.collect(&cert, &p, &c, Some(&state), NOW + 31 * DAY + 1);
    assert_eq!(
        again.list(&c, NOW + 31 * DAY + 1),
        part(vec![], NOW + DAY + 1)
    );
}

#[test]
fn cld_903_no_device_is_kept_at_privacy_level_1() {
    let c = cfg("");
    let p = crate::pipeline::tests_support::pipeline_from(&c);
    let state = State::in_memory().unwrap();
    let cert = HostedCert::default();
    let users = Users::default();
    users.collect(&cert, &p, &c, Some(&state), NOW);
    let tablet = seen(&p, &c, "192.0.2.20", None, false, NOW).unwrap();
    add(&mut users.inner().kept.devices, tablet);
    users.inner().dirty = true;
    users.collect(&cert, &p, &c, Some(&state), NOW + DAY);
    assert!(
        state
            .meta_get(META)
            .unwrap()
            .unwrap()
            .contains("192.0.2.20")
    );

    let private = cfg("[telemetry.qlog]\nprivacy_level = 1\n");
    // Also when the program was not running when the level went up.
    for users in [users, Users::default()] {
        users.collect(&cert, &p, &private, Some(&state), NOW + DAY);
        assert_eq!(state.meta_get(META).unwrap(), None);
        assert_eq!(users.list(&private, NOW + DAY), HostedUse::default());
        assert!(users.inner().kept.devices.is_empty());
    }
}
