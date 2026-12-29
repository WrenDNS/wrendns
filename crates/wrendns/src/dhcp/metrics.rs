// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-008, OPS-905, CLU-903 (T51.3 stages 2–3, ADR-1132) - DHCP Prometheus metrics.
//!
//! Emits series only while DHCP has pools reported in [`crate::api_backend::dhcp_handle`], so a
//! node with DHCP off exports no DHCP series.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::ArcSwap;
use wrendns_dhcp::types::WaitKind;
use wrendns_telemetry::prom::PromWriter;

/// REQ: CLU-903, OPS-905 (T51.6, T51.7) — cluster DHCP safety & replication metrics snapshot.
#[derive(Clone, Debug, Default)]
struct ClusterMetricsSnap {
    clustered: bool,
    store_unchecked: bool,
    no_right: bool,
    peer_lag_secs: BTreeMap<String, f64>,
}

fn cluster_metrics_slot() -> &'static ArcSwap<ClusterMetricsSnap> {
    static SLOT: OnceLock<ArcSwap<ClusterMetricsSnap>> = OnceLock::new();
    SLOT.get_or_init(|| ArcSwap::from_pointee(ClusterMetricsSnap::default()))
}

/// Publishes the cluster DHCP unchecked flag, no-right flag, and per-peer replication lag
/// (T51.6, T51.7).
pub(crate) fn set_cluster_metrics(
    clustered: bool,
    store_unchecked: bool,
    no_right: bool,
    peer_lag_secs: BTreeMap<String, f64>,
) {
    cluster_metrics_slot().store(std::sync::Arc::new(ClusterMetricsSnap {
        clustered,
        store_unchecked,
        no_right,
        peer_lag_secs,
    }));
}

/// Total DISCOVER packets dropped because lease writes reached the 50 writes/s cap.
static DISCOVER_DROPPED: AtomicU64 = AtomicU64::new(0);

/// Pool names where serving was requested (`dhcp_serve = true` or `Command::SetServing`) but held
/// back by the thread-side switch-on guard re-check.
fn held_back_slot() -> &'static ArcSwap<BTreeSet<String>> {
    static SLOT: OnceLock<ArcSwap<BTreeSet<String>>> = OnceLock::new();
    SLOT.get_or_init(|| ArcSwap::from_pointee(BTreeSet::new()))
}

/// REQ: OPS-906 (T52.2) - replies whose boot fields did not fit the client's message size.
static BOOT_LEFT_OUT: AtomicU64 = AtomicU64::new(0);

/// Increments `wrendns_dhcp_boot_left_out_total` by 1.
pub(crate) fn record_boot_left_out() {
    BOOT_LEFT_OUT.fetch_add(1, Ordering::Relaxed);
}

/// REQ: OPS-907 (T52.3) - the same for vendor options.
static VENDOR_LEFT_OUT: AtomicU64 = AtomicU64::new(0);

/// Increments `wrendns_dhcp_vendor_left_out_total` by 1.
pub(crate) fn record_vendor_left_out() {
    VENDOR_LEFT_OUT.fetch_add(1, Ordering::Relaxed);
}

/// Increments `wrendns_dhcp_discover_dropped_total` by 1.
pub(crate) fn record_discover_dropped() {
    DISCOVER_DROPPED.fetch_add(1, Ordering::Relaxed);
}

/// Current value of `wrendns_dhcp_discover_dropped_total`.
pub(crate) fn discover_dropped_total() -> u64 {
    DISCOVER_DROPPED.load(Ordering::Relaxed)
}

/// Publishes the set of pools whose serving flag is currently held back by the guard re-check.
pub(crate) fn set_serving_held_back(pools: BTreeSet<String>) {
    held_back_slot().store(std::sync::Arc::new(pools));
}

/// Whether `pool` is currently reported as held back by the guard re-check.
#[cfg(test)]
pub(crate) fn is_serving_held_back(pool: &str) -> bool {
    held_back_slot().load().contains(pool)
}

/// Replies whose boot or vendor options did not fit (OPS-906, OPS-907).
fn render_left_out(w: &mut PromWriter) {
    w.family(
        "wrendns_dhcp_boot_left_out_total",
        "counter",
        "Replies to network boot clients sent without boot fields, because they did not fit.",
    );
    w.sample(
        "wrendns_dhcp_boot_left_out_total",
        &[],
        BOOT_LEFT_OUT.load(Ordering::Relaxed),
    );
    w.family(
        "wrendns_dhcp_vendor_left_out_total",
        "counter",
        "Replies sent without the vendor options of the pool, because they did not fit.",
    );
    w.sample(
        "wrendns_dhcp_vendor_left_out_total",
        &[],
        VENDOR_LEFT_OUT.load(Ordering::Relaxed),
    );
}

/// Renders the DHCP metrics into `/metrics`.
pub(crate) fn render(w: &mut PromWriter) {
    let status = crate::api_backend::dhcp_handle().status();
    if status.pools.is_empty() {
        return;
    }

    render_left_out(w);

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

    w.family(
        "wrendns_dhcp_discover_dropped_total",
        "counter",
        "DHCPDISCOVER packets dropped because lease writes reached the per-second write cap.",
    );
    w.sample(
        "wrendns_dhcp_discover_dropped_total",
        &[],
        discover_dropped_total(),
    );

    let held = held_back_slot().load();
    w.family(
        "wrendns_dhcp_serving_held_back",
        "gauge",
        "Whether a DHCPv4 pool requested serving but is held back by the switch-on guard re-check (1 = held back, 0 = not).",
    );
    for p in &status.pools {
        let flag = u64::from(held.contains(p.pool.as_str()));
        w.sample(
            "wrendns_dhcp_serving_held_back",
            &[("pool", p.pool.as_str())],
            flag,
        );
    }

    w.family(
        "wrendns_dhcp_unifi_unreadable",
        "gauge",
        "Whether a configured UniFi gateway could not be read for DHCP router-overlap checks (1 = unreadable, 0 = readable or none configured).",
    );
    for p in &status.pools {
        w.sample(
            "wrendns_dhcp_unifi_unreadable",
            &[("pool", p.pool.as_str())],
            u64::from(p.unifi_unreadable),
        );
    }

    render_cluster(w);
}

fn render_cluster(w: &mut PromWriter) {
    // REQ: CLU-903, OPS-905 (T51.6) — cluster DHCP store checked state & replication lag alerts.
    let cm = cluster_metrics_slot().load();
    if !cm.clustered {
        return;
    }
    w.family(
        "wrendns_dhcp_store_unchecked",
        "gauge",
        "Whether this cluster node's DHCP lease store is not yet confirmed by every eligible member (1 = unchecked, 0 = checked).",
    );
    w.sample(
        "wrendns_dhcp_store_unchecked",
        &[],
        u64::from(cm.store_unchecked),
    );

    // REQ: CLU-903, OPS-905 (T51.7) — DHCPNoRight alert metric.
    w.family(
        "wrendns_dhcp_no_right",
        "gauge",
        "Whether clustered DHCPv4 serving is enabled and eligible but no node currently holds the right to grant new addresses (1 = no right, 0 = right held or serving off).",
    );
    w.sample("wrendns_dhcp_no_right", &[], u64::from(cm.no_right));

    if !cm.peer_lag_secs.is_empty() {
        w.family(
            "wrendns_dhcp_replication_lag_seconds",
            "gauge",
            "Seconds since each DHCP serving peer last acknowledged a lease update or keep-alive.",
        );
        for (peer, lag) in &cm.peer_lag_secs {
            w.sample(
                "wrendns_dhcp_replication_lag_seconds",
                &[("peer", peer.as_str())],
                *lag,
            );
        }
    }
}
