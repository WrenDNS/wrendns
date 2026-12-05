//! Names devices have outside WrenDNS (REQ: API-010; T8.2, T8.3): the DHCP clients of
//! the routers (`[[router]]`) and the names devices announce over mDNS, by IPv4 address.
//! WrenDNS doesn't hand out addresses itself (ADR-091): the router's DHCP does.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// One device as a router or mDNS knows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Lease {
    /// Empty when unknown (mDNS).
    pub(crate) mac: String,
    pub(crate) ip: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) hostname: Option<String>,
    /// Unix seconds (0 when unknown).
    pub(crate) expires: u64,
    /// REQ: API-012 (T22.3) — the `[[router]]` whose answer named it (absent for mDNS and from
    /// older peers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) router: Option<String>,
    /// REQ: T8.2 (ADR-166) — a client the router remembers but doesn't see now (UniFi's offline
    /// clients): it names an address in the query log, but it isn't "seen", so device
    /// identification doesn't count it. Not written when false, so a node on an older build,
    /// which doesn't know the field, reads the same form as before.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) offline: bool,
    /// REQ: DNS-023 (T24.8, ADR-983) — the device's global IPv6 addresses as the router reports
    /// them (UniFi's `ipv6_addresses`), at most [`MAX_IPV6`], sorted. Not written when empty, and
    /// an older node ignores it, so the wire form is what it was for a device without one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) ipv6: Vec<Ipv6Addr>,
}

/// REQ: DNS-023 (T24.8, ADR-983) — most IPv6 addresses kept per device (privacy extensions make
/// a device carry several).
pub(crate) const MAX_IPV6: usize = 4;

/// REQ: DNS-023 (T24.8, ADR-983) — whether a router-reported IPv6 address may name a device in
/// DNS: a unicast address a neighbour could use, not link-local (`fe80::/10`, the same on every
/// link), unspecified, loopback, multicast or IPv4-mapped.
pub(crate) fn usable_ipv6(ip: &Ipv6Addr) -> bool {
    let link_local = ip.segments()[0] & 0xffc0 == 0xfe80;
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || link_local
        || ip.to_ipv4_mapped().is_some())
}

/// Devices by address.
pub(crate) type Leases = HashMap<Ipv4Addr, Lease>;

/// REQ: CLU-002, API-010 (ADR-125) — the device names other nodes know: the ones their
/// routers and mDNS saw. Only one node usually reads the router (the one holding its API
/// key), and a pod can't hear the LAN's mDNS, so without these a resolver pod's query-log
/// rows name a device by its address while the primary's rows name it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Names {
    pub(crate) routers: Leases,
    pub(crate) mdns: Leases,
    /// REQ: OPS-008, DNS-023 (T51.5) — own DHCPv4 leases at privacy levels 0 and 1 (absent from
    /// older peers and omitted when empty so the wire form stays backward-compatible).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub(crate) dhcp: Leases,
}

/// The cluster call that asks a peer for its own device names.
pub(crate) const KIND: &str = "devices.names";
/// How often a node asks its peers (routers are read every few minutes).
const EVERY: std::time::Duration = std::time::Duration::from_secs(60);
/// How long a peer has to answer.
const DEADLINE: std::time::Duration = std::time::Duration::from_secs(2);

/// What this node answers: only the names it learned itself, never ones it got from peers
/// (a name a router forgot doesn't keep circulating between nodes).
pub(crate) fn own(pipeline: &crate::pipeline::Pipeline) -> Result<Vec<u8>, String> {
    let names = Names {
        routers: (**pipeline.router_leases.load()).clone(),
        mdns: (**pipeline.mdns_names.load()).clone(),
        dhcp: (**pipeline.dhcp_leases.load()).clone(),
    };
    serde_json::to_vec(&names).map_err(|e| e.to_string())
}

/// The peers' answers as one table: the primary's first, then by node ID; the first node to
/// know an address names it.
fn merge(mut answers: Vec<(String, Names)>, primary: Option<&str>) -> Names {
    answers.sort_by(|a, b| {
        (Some(a.0.as_str()) != primary)
            .cmp(&(Some(b.0.as_str()) != primary))
            .then_with(|| a.0.cmp(&b.0))
    });
    let mut out = Names::default();
    for (_, n) in answers {
        for (ip, l) in n.routers {
            out.routers.entry(ip).or_insert(l);
        }
        for (ip, l) in n.mdns {
            out.mdns.entry(ip).or_insert(l);
        }
        for (ip, l) in n.dhcp {
            out.dhcp.entry(ip).or_insert(l);
        }
    }
    out
}

/// The task: every minute, ask every reachable peer for its device names. Off the DNS path;
/// a peer that doesn't answer (or is on an older build, "unknown call") is skipped, and when
/// none answer the last table stays.
pub(crate) async fn run(
    sources: std::sync::Arc<crate::http::Sources>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let Some(cluster) = sources.cluster.clone() else {
        return;
    };
    let mut tick = tokio::time::interval(EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tick.tick() => {}
        }
        let answers: Vec<(String, Names)> = cluster
            .call_all(KIND, &[], DEADLINE)
            .await
            .into_iter()
            .filter_map(|(peer, r)| {
                let body = r.ok()?;
                serde_json::from_slice(&body).ok().map(|n| (peer, n))
            })
            .collect();
        if answers.is_empty() {
            continue;
        }
        let primary = cluster.reachable_primary();
        let names = merge(answers, primary.as_deref());
        if **sources.pipeline.peer_names.load() != names {
            sources
                .pipeline
                .peer_names
                .store(std::sync::Arc::new(names));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lease(ip: [u8; 4], name: &str) -> Lease {
        Lease {
            mac: String::new(),
            ip: Ipv4Addr::from(ip),
            hostname: Some(name.into()),
            expires: 0,
            router: None,
            offline: false,
            ipv6: Vec::new(),
        }
    }

    fn names(routers: &[Lease], mdns: &[Lease]) -> Names {
        Names {
            routers: routers.iter().map(|l| (l.ip, l.clone())).collect(),
            mdns: mdns.iter().map(|l| (l.ip, l.clone())).collect(),
            dhcp: HashMap::new(),
        }
    }

    // REQ: CLU-002, API-010 — the primary's names win; others fill in what it doesn't know.
    #[test]
    fn clu_002_peer_names_merge_primary_first() {
        let a = names(&[lease([10, 0, 0, 2], "k8s-from-a")], &[]);
        let p = names(
            &[lease([10, 0, 0, 2], "k8s")],
            &[lease([10, 0, 0, 9], "printer")],
        );
        let z = names(&[lease([10, 0, 0, 3], "nas")], &[]);
        let m = merge(
            vec![("a".into(), a), ("z".into(), z), ("p".into(), p)],
            Some("p"),
        );
        let host =
            |t: &Leases, ip: [u8; 4]| t.get(&Ipv4Addr::from(ip)).and_then(|l| l.hostname.clone());
        assert_eq!(host(&m.routers, [10, 0, 0, 2]).as_deref(), Some("k8s"));
        assert_eq!(host(&m.routers, [10, 0, 0, 3]).as_deref(), Some("nas"));
        assert_eq!(host(&m.mdns, [10, 0, 0, 9]).as_deref(), Some("printer"));
    }

    // The wire form round-trips (addresses as map keys).
    #[test]
    fn clu_002_peer_names_wire_form() {
        let n = names(&[lease([10, 50, 5, 2], "k8s")], &[]);
        let back: Names = serde_json::from_slice(&serde_json::to_vec(&n).unwrap()).unwrap();
        assert_eq!(back, n);
    }

    // REQ: T8.2, CLU-002 (ADR-166) — the offline mark travels to peers that know it, and costs
    // nothing on the wire for a connected device: its form is what older nodes already read, and
    // an answer from an older node (no field) is a connected device.
    #[test]
    fn t8_2_offline_mark_is_compatible_on_the_wire() {
        let connected = serde_json::to_string(&lease([10, 0, 0, 2], "k8s")).unwrap();
        assert!(!connected.contains("offline"), "{connected}");
        let gone = Lease {
            offline: true,
            ipv6: Vec::new(),
            ..lease([10, 0, 0, 3], "old phone")
        };
        let text = serde_json::to_string(&gone).unwrap();
        assert!(text.contains("\"offline\":true"), "{text}");
        assert_eq!(serde_json::from_str::<Lease>(&text).unwrap(), gone);
        let older = r#"{"mac":"","ip":"10.0.0.2","hostname":"k8s","expires":0}"#;
        assert!(!serde_json::from_str::<Lease>(older).unwrap().offline);
    }

    // REQ: DNS-023, CLU-002 (T24.8, ADR-983) — IPv6 addresses travel to peers that know them and
    // cost nothing on the wire for a device without any; an answer from an older node (no field)
    // is a device with none.
    #[test]
    fn dns_023_ipv6_is_compatible_on_the_wire() {
        let plain = serde_json::to_string(&lease([10, 0, 0, 2], "k8s")).unwrap();
        assert!(!plain.contains("ipv6"), "{plain}");
        let with = Lease {
            ipv6: vec!["2001:db8::2".parse().unwrap()],
            ..lease([10, 0, 0, 3], "nas")
        };
        let text = serde_json::to_string(&with).unwrap();
        assert!(text.contains("\"ipv6\":[\"2001:db8::2\"]"), "{text}");
        assert_eq!(serde_json::from_str::<Lease>(&text).unwrap(), with);
        let older = r#"{"mac":"","ip":"10.0.0.2","hostname":"k8s","expires":0}"#;
        let none = serde_json::from_str::<Lease>(older).unwrap().ipv6;
        assert_eq!(none.len(), 0);
    }
}
