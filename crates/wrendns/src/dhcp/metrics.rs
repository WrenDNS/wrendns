// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-008, OPS-905, CLU-903 (T51.3 stage 2, ADR-1132) - DHCP Prometheus metrics.
//!
//! Emits series only while DHCP has pools reported in [`crate::api_backend::dhcp_handle`], so a
//! node with DHCP off exports no DHCP series.

use wrendns_dhcp::types::WaitKind;
use wrendns_telemetry::prom::PromWriter;

/// Renders the DHCP gauges into `/metrics`.
pub(crate) fn render(w: &mut PromWriter) {
    let status = crate::api_backend::dhcp_handle().status();
    if status.pools.is_empty() {
        return;
    }

    w.family(
        "wrendns_dhcp_other_server_seen",
        "gauge",
        "Other DHCPv4 servers passively observed on a pool's network.",
    );
    for p in &status.pools {
        w.sample(
            "wrendns_dhcp_other_server_seen",
            &[("pool", p.pool.as_str())],
            p.servers_seen.len(),
        );
    }

    w.family(
        "wrendns_dhcp_asked_unanswered",
        "gauge",
        "Devices that asked for a DHCPv4 address and received no answer since start or the last wait.",
    );
    for p in &status.pools {
        w.sample(
            "wrendns_dhcp_asked_unanswered",
            &[("pool", p.pool.as_str())],
            u64::from(p.asked_unanswered),
        );
    }

    w.family(
        "wrendns_dhcp_renewed_in_wait",
        "gauge",
        "Clients renewed during a DHCPv4 safety wait.",
    );
    for p in &status.pools {
        w.sample(
            "wrendns_dhcp_renewed_in_wait",
            &[("pool", p.pool.as_str())],
            u64::from(p.renewed_in_wait),
        );
    }

    w.family(
        "wrendns_dhcp_in_long_wait",
        "gauge",
        "Whether a DHCPv4 pool is currently in a long safety wait (Wl): 1 while running, 0 otherwise.",
    );
    for p in &status.pools {
        let in_wl = u64::from(p.wait.is_some_and(|wt| wt.kind == WaitKind::Wl));
        w.sample(
            "wrendns_dhcp_in_long_wait",
            &[("pool", p.pool.as_str())],
            in_wl,
        );
    }
}
