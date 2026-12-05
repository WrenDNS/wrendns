// SPDX-License-Identifier: AGPL-3.0-or-later
//! Pure switch-on guard (`docs/design/dhcp.md` section 6, ADR-1132 points 5, 6, 8 and 19).
//!
//! REQ: OPS-905, OPS-008. One pure function [`switch_on_check`] decides whether a node may switch
//! DHCP serving on, given listen-only start, elapsed time, foreign servers seen, pool ranges,
//! known DHCP-on router ranges and gateway readability. Both the guarded applier (stage 3) and the
//! DHCP thread's start/re-check call it.

use core::net::Ipv4Addr;

use crate::types::{BootMs, DurMs};

/// One configured DHCP pool range checked against router ranges.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PoolRange {
    /// Pool name.
    pub name: String,
    /// First address in the pool range.
    pub start: Ipv4Addr,
    /// Last address in the pool range.
    pub end: Ipv4Addr,
}

/// One router network whose own DHCP server is enabled (for example UniFi `dhcpd_enabled`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RouterDhcpRange {
    /// Router name.
    pub router: String,
    /// Network name on that router.
    pub network_name: String,
    /// First address of the router's DHCP range.
    pub start: Ipv4Addr,
    /// Last address of the router's DHCP range.
    pub end: Ipv4Addr,
}

/// Whether configured UniFi routers' DHCP ranges could be read.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum GatewayReadStatus {
    /// No UniFi router is configured: no router overlap check applies.
    NoUniFiConfigured,
    /// Every configured UniFi router was read cleanly.
    ReadOk,
    /// One or more configured UniFi routers could not be read (down, missing permission, or
    /// unparsable range).
    Unreadable {
        /// Names of the routers whose networks could not be read.
        routers: Vec<String>,
    },
}

/// Policy when a configured UniFi gateway cannot be read (owner question Q1; decided 2026-12-05:
/// Option B, `WarnAndAudit`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum UnreadablePolicy {
    /// Fail closed: refuse switch-on until every configured gateway reads cleanly.
    Refuse,
    /// Allow with an explicit preview warning, extra acknowledgement, audit note, and alert naming
    /// the unreadable routers (owner decision 2026-12-05).
    #[default]
    WarnAndAudit,
}

/// One concrete reason the switch-on guard refused serving.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SwitchOnRefusal {
    /// Listen-only has not run for at least the configured minimum duration yet.
    MinimumListenOnlyNotElapsed {
        /// Boot-clock deadline when the minimum ends.
        until: BootMs,
    },
    /// One or more other DHCP servers were observed on the network.
    OtherServerSeen {
        /// Server identifier IPv4 addresses seen.
        servers: Vec<Ipv4Addr>,
    },
    /// A configured pool overlaps a router network whose DHCP server is enabled.
    UnifiOverlap {
        /// Pool name.
        pool: String,
        /// Router name.
        router: String,
        /// Router network name.
        network_name: String,
        /// Router range start.
        range_start: Ipv4Addr,
        /// Router range end.
        range_end: Ipv4Addr,
    },
    /// A configured UniFi router's networks could not be read and policy is [`UnreadablePolicy::Refuse`].
    UnreadableGateway {
        /// Names of the unreadable routers.
        routers: Vec<String>,
    },
}

/// Result of [`switch_on_check`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SwitchOnOutcome {
    /// All checks passed; optional warnings are shown in the guarded preview.
    Allowed {
        /// Preview warnings (for example, no UniFi check or unreadable gateway under `WarnAndAudit`).
        warnings: Vec<String>,
    },
    /// One or more checks failed; serving stays refused.
    Refused(Vec<SwitchOnRefusal>),
}

/// Inputs to [`switch_on_check`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SwitchOnInput<'a> {
    /// When listen-only began on this run.
    pub listen_since: BootMs,
    /// Current boot-clock reading.
    pub now: BootMs,
    /// Required minimum listen-only duration (default 10 minutes).
    pub minimum: DurMs,
    /// Foreign DHCP server IPv4 addresses observed since listen-only began.
    pub servers_seen: &'a [Ipv4Addr],
    /// Configured pool ranges.
    pub pools: &'a [PoolRange],
    /// Known router networks with DHCP enabled.
    pub router_ranges: &'a [RouterDhcpRange],
    /// Gateway readability status.
    pub gateway_status: &'a GatewayReadStatus,
    /// Policy for unreadable gateways (owner Q1).
    pub unreadable_policy: UnreadablePolicy,
}

fn ranges_overlap(a_start: Ipv4Addr, a_end: Ipv4Addr, b_start: Ipv4Addr, b_end: Ipv4Addr) -> bool {
    let (a0, a1) = (u32::from(a_start), u32::from(a_end));
    let (b0, b1) = (u32::from(b_start), u32::from(b_end));
    a0 <= b1 && b0 <= a1
}

/// Pure switch-on guard (OPS-905, ADR-1132 points 5, 6, 8 and 19). Collects every refusal reason
/// so the guarded preview names all blockers at once.
#[must_use]
pub fn switch_on_check(input: &SwitchOnInput<'_>) -> SwitchOnOutcome {
    let mut refusals = Vec::new();
    let mut warnings = Vec::new();

    let min_until = input.listen_since.plus(input.minimum);
    if !min_until.reached(input.now) {
        refusals.push(SwitchOnRefusal::MinimumListenOnlyNotElapsed { until: min_until });
    }

    if !input.servers_seen.is_empty() {
        refusals.push(SwitchOnRefusal::OtherServerSeen {
            servers: input.servers_seen.to_vec(),
        });
    }

    for pool in input.pools {
        for rr in input.router_ranges {
            if ranges_overlap(pool.start, pool.end, rr.start, rr.end) {
                refusals.push(SwitchOnRefusal::UnifiOverlap {
                    pool: pool.name.clone(),
                    router: rr.router.clone(),
                    network_name: rr.network_name.clone(),
                    range_start: rr.start,
                    range_end: rr.end,
                });
            }
        }
    }

    match input.gateway_status {
        GatewayReadStatus::NoUniFiConfigured => {
            warnings.push(
                "No UniFi router is configured; router DHCP overlap could not be checked."
                    .to_owned(),
            );
        }
        GatewayReadStatus::ReadOk => {}
        GatewayReadStatus::Unreadable { routers } => match input.unreadable_policy {
            UnreadablePolicy::Refuse => {
                refusals.push(SwitchOnRefusal::UnreadableGateway {
                    routers: routers.clone(),
                });
            }
            UnreadablePolicy::WarnAndAudit => {
                warnings.push(format!(
                    "Could not read DHCP ranges from configured UniFi router(s): {}.",
                    routers.join(", ")
                ));
            }
        },
    }

    if refusals.is_empty() {
        SwitchOnOutcome::Allowed { warnings }
    } else {
        SwitchOnOutcome::Refused(refusals)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::MIN;

    fn pool() -> PoolRange {
        PoolRange {
            name: "lan".into(),
            start: Ipv4Addr::new(192, 0, 2, 100),
            end: Ipv4Addr::new(192, 0, 2, 199),
        }
    }

    fn unifi(start: u8, end: u8) -> RouterDhcpRange {
        RouterDhcpRange {
            router: "udm".into(),
            network_name: "Default".into(),
            start: Ipv4Addr::new(192, 0, 2, start),
            end: Ipv4Addr::new(192, 0, 2, end),
        }
    }

    #[test]
    fn ops_905_switch_on_check_reasons() {
        let pools = [pool()];
        // Under minimum, other server seen, overlapping UniFi range, unreadable gateway -> all four reported.
        let r = switch_on_check(&SwitchOnInput {
            listen_since: BootMs::new(1_000),
            now: BootMs::new(5 * MIN),
            minimum: 10 * MIN,
            servers_seen: &[Ipv4Addr::new(192, 0, 2, 1)],
            pools: &pools,
            router_ranges: &[unifi(150, 250)],
            gateway_status: &GatewayReadStatus::Unreadable {
                routers: vec!["udm".into()],
            },
            unreadable_policy: UnreadablePolicy::Refuse,
        });
        let SwitchOnOutcome::Refused(reasons) = r else {
            panic!("expected refusal, got {r:?}");
        };
        assert_eq!(reasons.len(), 4);
        assert!(matches!(
            reasons.first(),
            Some(SwitchOnRefusal::MinimumListenOnlyNotElapsed { .. })
        ));
        assert!(
            reasons
                .iter()
                .any(|x| matches!(x, SwitchOnRefusal::OtherServerSeen { .. }))
        );
        assert!(reasons.iter().any(|x| matches!(
            x,
            SwitchOnRefusal::UnifiOverlap { network_name, .. } if network_name == "Default"
        )));
        assert!(
            reasons
                .iter()
                .any(|x| matches!(x, SwitchOnRefusal::UnreadableGateway { .. }))
        );

        // Clean check passes once minimum elapsed, no other server, disjoint UniFi range, ReadOk.
        let ok = switch_on_check(&SwitchOnInput {
            listen_since: BootMs::new(1_000),
            now: BootMs::new(1_000 + 10 * MIN),
            minimum: 10 * MIN,
            servers_seen: &[],
            pools: &pools,
            router_ranges: &[unifi(10, 50)],
            gateway_status: &GatewayReadStatus::ReadOk,
            unreadable_policy: UnreadablePolicy::Refuse,
        });
        assert_eq!(ok, SwitchOnOutcome::Allowed { warnings: vec![] });

        // WarnAndAudit allows unreadable gateway with an explicit warning.
        let warn = switch_on_check(&SwitchOnInput {
            listen_since: BootMs::new(0),
            now: BootMs::new(10 * MIN),
            minimum: 10 * MIN,
            servers_seen: &[],
            pools: &pools,
            router_ranges: &[],
            gateway_status: &GatewayReadStatus::Unreadable {
                routers: vec!["udm".into()],
            },
            unreadable_policy: UnreadablePolicy::WarnAndAudit,
        });
        match warn {
            SwitchOnOutcome::Allowed { warnings } => {
                assert_eq!(warnings.len(), 1);
                assert!(warnings.first().is_some_and(|w| w.contains("udm")));
            }
            SwitchOnOutcome::Refused(r) => panic!("expected Allowed with warning, got {r:?}"),
        }
    }
}
