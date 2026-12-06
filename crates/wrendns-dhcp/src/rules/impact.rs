// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-903, OPS-905, API-901 (T51.7 AC5; ADR-1132 decision 2(a), `docs/design/dhcp.md` §1.1) —
//! pure cluster DHCP serving eligibility check and section 1.1 service-impact evaluator.
//!
//! Computes the serving refusal reason (a manual pair with `< 3` voters cannot serve DHCP), the
//! exact `W` and `Wl` durations, the section 1.1 service-impact table tailored to the cluster's
//! mode and timers, the row that applies to the current cluster state, and the DHCP preview notes
//! for promotion, removal, failover mode change, and witness join.

use crate::rules::wait::len_of;
use crate::types::{DurMs, WaitKind};

/// Cluster topology and live DHCP safety state used to evaluate section 1.1 service impact.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // flat snapshot of independent boolean cluster states
pub struct ClusterTopology {
    /// True when the node is part of a cluster (false for standalone).
    pub clustered: bool,
    /// Eligible non-witness serving members in the cluster.
    pub eligible_count: usize,
    /// Total voters (eligible non-witness members + witnesses).
    pub voter_count: usize,
    /// Number of witness voters in the cluster.
    pub witness_count: usize,
    /// True when cluster failover mode is `auto`.
    pub automatic: bool,
    /// True when a serving active exists and currently has contact (rule 3a or 3b).
    pub active_has_contact: bool,
    /// True when a serving active currently holds the full right to grant new addresses.
    pub active_has_right: bool,
    /// True when the active's lease store is checked.
    pub active_checked: bool,
    /// True when a long safety wait (`Wl`) is currently running on the active.
    pub in_wl: bool,
    /// True when a short activation wait (`W`) is currently running on the active.
    pub in_w: bool,
    /// Number of serving-set peers currently unreachable or missing fresh acknowledgements.
    pub replicas_down: usize,
    /// True when a cluster primary is currently reachable/up.
    pub primary_up: bool,
    /// Effective MCLT in milliseconds.
    pub mclt_ms: DurMs,
    /// Effective widest lease time in milliseconds.
    pub lease_ms: DurMs,
}

/// One row of the section 1.1 service-impact table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImpactRow {
    /// Short event label from section 1.1 (e.g. `"The primary dies"`).
    pub event: String,
    /// What devices and new clients experience under this cluster's mode and timers.
    pub impact: String,
    /// True when this row describes the cluster's current condition.
    pub active: bool,
}

/// Preview text describing what DHCP will do for each cluster administrative action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionPreviews {
    /// What DHCP does if a replica is promoted to primary.
    pub promote: String,
    /// What DHCP does if a serving member is removed.
    pub remove: String,
    /// What DHCP does if the cluster switches between manual and automatic failover.
    pub failover_mode: String,
    /// What DHCP does when a witness joins the cluster.
    pub witness_join: String,
}

/// Complete section 1.1 service-impact summary returned by the pure evaluator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceImpact {
    /// Machine-readable mode key (`single_node`, `manual_pair_refused`, `pair_witness`,
    /// `three_auto`, `three_manual`).
    pub mode_key: &'static str,
    /// Human-readable mode title shown on Cluster and DHCP pages.
    pub mode_label: String,
    /// Short activation wait `W` in seconds.
    pub w_secs: u64,
    /// Long lease-time wait `Wl` in seconds.
    pub wl_secs: u64,
    /// One-sentence summary of the row that applies right now.
    pub current_summary: String,
    /// Section 1.1 rows for this topology.
    pub rows: Vec<ImpactRow>,
    /// DHCP impact notes for cluster action previews.
    pub previews: ActionPreviews,
}

/// REQ: CLU-903 (T51.7 AC5; ADR-1132 decision 2(a)) — checks whether a cluster topology is allowed
/// to serve DHCPv4.
///
/// - Standalone or single eligible node (`eligible_count <= 1`): allowed.
/// - Multi-node cluster (`eligible_count > 1`) with `< 3` voters (e.g. a manual pair without a
///   witness): **refused** with a reason shown on both Cluster and DHCP pages.
/// - Multi-node cluster with `>= 3` voters (three eligible voters in automatic or manual mode, or
///   two serving nodes plus a witness): allowed.
#[must_use]
pub fn serving_eligibility_refusal(
    clustered: bool,
    eligible_count: usize,
    voter_count: usize,
    witness_count: usize,
) -> Option<String> {
    if !clustered || eligible_count <= 1 {
        return None;
    }
    if voter_count < 3 {
        return Some(format!(
            "DHCP serving on a cluster requires at least three voters (three eligible nodes, or two serving nodes plus a witness); this cluster has {eligible_count} eligible node(s) and {witness_count} witness(es) ({voter_count} voters total), so a manual pair cannot serve DHCP (ADR-1132 decision 2a)."
        ));
    }
    None
}

/// Formats a duration in seconds concisely for human display (e.g. `15m 30s`, `24h 15m`, `12h`).
#[must_use]
pub fn fmt_dur_secs(secs: u64) -> String {
    if secs >= 3600 {
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        if m == 0 {
            format!("{h}h")
        } else {
            format!("{h}h {m}m")
        }
    } else if secs >= 60 {
        let m = secs / 60;
        let s = secs % 60;
        if s == 0 {
            format!("{m}m")
        } else {
            format!("{m}m {s}s")
        }
    } else {
        format!("{secs}s")
    }
}

fn to_secs(ms: DurMs) -> u64 {
    u64::try_from(ms.max(0) / 1000).unwrap_or(0)
}

/// Computes the section 1.1 service-impact summary, current row, and preview notes for `topo`.
#[must_use]
#[allow(clippy::too_many_lines, clippy::similar_names)]
pub fn evaluate_service_impact(topo: &ClusterTopology) -> ServiceImpact {
    let w_secs = to_secs(len_of(WaitKind::W, topo.mclt_ms, topo.lease_ms));
    let wl_secs = to_secs(len_of(WaitKind::Wl, topo.mclt_ms, topo.lease_ms));
    let mclt_secs = to_secs(topo.mclt_ms);
    let lease_secs = to_secs(topo.lease_ms);
    let half_lease_secs = lease_secs / 2;

    let w_s = fmt_dur_secs(w_secs);
    let wl_s = fmt_dur_secs(wl_secs);
    let mclt_s = fmt_dur_secs(mclt_secs);
    let half_l_s = fmt_dur_secs(half_lease_secs);
    let l_s = fmt_dur_secs(lease_secs);

    let (mode_key, mode_label) = if !topo.clustered || topo.eligible_count <= 1 {
        ("single_node", "Single node (no DHCP failover)".to_owned())
    } else if topo.voter_count < 3 {
        (
            "manual_pair_refused",
            format!(
                "Manual pair ({} voters — DHCP serving refused)",
                topo.voter_count
            ),
        )
    } else if topo.automatic && topo.witness_count > 0 && topo.eligible_count == 2 {
        (
            "pair_witness",
            "Automatic failover (pair with a witness)".to_owned(),
        )
    } else if topo.automatic {
        (
            "three_auto",
            format!("Automatic failover ({} voters)", topo.voter_count),
        )
    } else {
        (
            "three_manual",
            format!("Manual failover ({} voters)", topo.voter_count),
        )
    };

    let auto_effective = topo.automatic && topo.voter_count >= 3;

    let previews = ActionPreviews {
        promote: format!(
            "DHCP: promoting this node makes it the active allocator after W ({w_s}) while existing clients renew immediately; if its lease store is not checked, new devices wait up to Wl ({wl_s}) unless an admin ends Wl early with a typed statement."
        ),
        remove: format!(
            "DHCP: an online member leaves the serving set only after acknowledging the new serving record. If the member is permanently off, use Remove by statement (DHCP) first (typed statement that it will not serve again, starting Wl ({wl_s}) and a confirm-by deadline on every serving node)."
        ),
        failover_mode: if auto_effective {
            format!(
                "DHCP: switching from automatic to manual failover writes a new serving record version requiring every serving member's acknowledgement; in manual mode a lost replica stops renewals and devices drop from {half_l_s} until it returns or is removed by statement (Wl {wl_s})."
            )
        } else if topo.voter_count >= 3 {
            format!(
                "DHCP: switching to automatic failover enables rule 3(b) election-lease contact once every serving member stores the new version; a dead primary fails over automatically with renewals uninterrupted and new devices waiting W (~{w_s})."
            )
        } else {
            "DHCP: automatic failover requires at least 3 voters (add a witness or third eligible node); until then a manual pair cannot serve DHCP and switching modes waits for quorum."
                .to_owned()
        },
        witness_join: format!(
            "DHCP: a witness votes in elections only (it holds no leases and never answers clients). Adding a witness to a two-node pair reaches 3 voters, allowing clustered DHCP serving with automatic failover (dead primary: renewals continue, new devices after ~{w_s}; restarted survivor while primary is dead: Wl {wl_s})."
        ),
    };

    if mode_key == "single_node" {
        let current_summary = if topo.in_wl {
            format!(
                "Long safety wait (Wl, up to {wl_s}): existing clients renew as {mclt_s} leases; new devices wait until Wl ends."
            )
        } else if !topo.primary_up {
            format!(
                "Node down: leased devices keep their addresses until expiry ({half_l_s} to {l_s}); no new addresses until the node returns."
            )
        } else {
            format!(
                "Single-node serving: healthy. If this node stops, devices keep addresses until expiry ({half_l_s}–{l_s}) and new devices wait until it returns."
            )
        };
        let rows = vec![
            ImpactRow {
                event: "This node stops".to_owned(),
                impact: format!(
                    "Nothing answers until it returns; devices keep addresses until expiry ({half_l_s}–{l_s}) and new devices wait."
                ),
                active: !topo.primary_up,
            },
            ImpactRow {
                event: "Store lost or restored".to_owned(),
                impact: format!(
                    "Existing clients renew as {mclt_s} leases; new devices wait Wl ({wl_s}) unless ended early with a typed statement."
                ),
                active: topo.in_wl,
            },
        ];
        return ServiceImpact {
            mode_key,
            mode_label,
            w_secs,
            wl_secs,
            current_summary,
            rows,
            previews,
        };
    }

    if mode_key == "manual_pair_refused" {
        let current_summary = format!(
            "DHCP serving refused (manual pair, {} voters): add a witness or third voter to reach 3 voters before serving DHCP.",
            topo.voter_count
        );
        let rows = vec![ImpactRow {
            event: "Manual pair (< 3 voters)".to_owned(),
            impact: "Cluster DHCP serving is refused (ADR-1132 decision 2a). Add a witness or third eligible node so elections or manual failover have 3 voters.".to_owned(),
            active: true,
        }];
        return ServiceImpact {
            mode_key,
            mode_label,
            w_secs,
            wl_secs,
            current_summary,
            rows,
            previews,
        };
    }

    // Determine which section 1.1 row currently applies.
    let primary_down_now = !topo.primary_up;
    let replica_down_now = topo.primary_up && topo.replicas_down > 0;
    let survivor_wl_now = topo.primary_up && (topo.in_wl || !topo.active_checked);
    let wait_w_now = topo.primary_up && !survivor_wl_now && topo.in_w;
    let partition_now = topo.primary_up && !topo.active_has_contact && topo.replicas_down == 0;

    let (rows, current_summary) = if auto_effective {
        let rows = vec![
            ImpactRow {
                event: "The primary dies".to_owned(),
                impact: format!(
                    "Renewals go on; the winner takes over automatically and serves new devices after ~{w_s} (election + W)."
                ),
                active: primary_down_now || wait_w_now,
            },
            ImpactRow {
                event: "Primary dies, then survivor restarts".to_owned(),
                impact: format!(
                    "Renewals go on as {mclt_s} leases; new devices wait up to Wl ({wl_s}) unless an admin ends Wl early with a typed statement."
                ),
                active: survivor_wl_now,
            },
            ImpactRow {
                event: "Power cut, every node returns".to_owned(),
                impact: format!(
                    "Renewals resume within seconds; new devices wait W ({w_s}) if every store survived (or Wl {wl_s} if a store was lost)."
                ),
                active: false,
            },
            ImpactRow {
                event: "Power cut, one node never returns".to_owned(),
                impact: format!(
                    "Renewals go on as {mclt_s} leases; new devices wait up to Wl ({wl_s}) until the dead node is removed by statement or Wl ends."
                ),
                active: false,
            },
            ImpactRow {
                event: "A replica dies".to_owned(),
                impact: format!(
                    "Renewals go on as {mclt_s} leases; new devices continue uninterrupted."
                ),
                active: replica_down_now && !survivor_wl_now && !wait_w_now,
            },
            ImpactRow {
                event: "A partition, then the heal".to_owned(),
                impact: format!(
                    "Majority side keeps serving (new devices after ~{w_s}); partitioned minority extends no leases and devices reaching only it drop. At heal, new devices may pause W ({w_s})."
                ),
                active: partition_now,
            },
        ];
        let summary = if primary_down_now {
            format!(
                "Primary down (automatic): election running; renewals continue once elected, new devices wait ~{w_s}."
            )
        } else if survivor_wl_now {
            format!(
                "Unchecked or in Wl (automatic): renewals continue as {mclt_s} leases; new devices wait up to {wl_s}."
            )
        } else if wait_w_now {
            format!(
                "Activation wait W (automatic): renewals continue; new devices wait up to {w_s}."
            )
        } else if !topo.active_has_contact {
            format!(
                "Active without contact (automatic): partitioned active extends no leases; majority side takes over after ~{w_s}."
            )
        } else if replica_down_now {
            format!(
                "Replica down (automatic): renewals continue as {mclt_s} leases; new devices continue."
            )
        } else if topo.active_has_right {
            format!(
                "Healthy ({mode_label}): active holds the right; renewals and new devices served normally (dead primary fails over in ~{w_s})."
            )
        } else {
            format!(
                "Waiting for serving right ({mode_label}): renewals continue where contact holds; new devices wait until the right is held."
            )
        };
        (rows, summary)
    } else {
        // 3+ voters in manual failover mode.
        let rows = vec![
            ImpactRow {
                event: "The primary dies".to_owned(),
                impact: format!(
                    "Nothing answers until an operator promotes; devices drop from {half_l_s}. After promotion: renewals at once, new devices after W ({w_s})."
                ),
                active: primary_down_now || wait_w_now,
            },
            ImpactRow {
                event: "Primary dies, then survivor restarts".to_owned(),
                impact: format!(
                    "From promotion: renewals go on as {mclt_s} leases; new devices wait up to Wl ({wl_s}) unless ended early with a typed statement."
                ),
                active: survivor_wl_now,
            },
            ImpactRow {
                event: "Power cut, every node returns".to_owned(),
                impact: format!(
                    "Renewals resume within seconds; new devices wait W ({w_s}) if every store survived."
                ),
                active: false,
            },
            ImpactRow {
                event: "Power cut, one node never returns".to_owned(),
                impact: format!(
                    "Primary lost: as row 2 once promoted. Replica lost: nothing answers until removed by statement; then renewals at once, new devices after Wl ({wl_s})."
                ),
                active: false,
            },
            ImpactRow {
                event: "A replica dies".to_owned(),
                impact: format!(
                    "Renewals stop and devices drop from {half_l_s} until the replica returns or is removed by statement (then renewals at once, new devices after Wl {wl_s})."
                ),
                active: replica_down_now && !survivor_wl_now && !wait_w_now,
            },
            ImpactRow {
                event: "A partition, then the heal".to_owned(),
                impact: format!(
                    "No answers (no renewals or new leases) until heal or promotion; with promotion, new devices wait W ({w_s}) and may pause W at heal."
                ),
                active: partition_now,
            },
        ];
        let summary = if primary_down_now {
            format!(
                "Primary down (manual): nothing answers until an operator promotes; devices drop from {half_l_s}."
            )
        } else if !topo.active_has_contact && replica_down_now {
            format!(
                "Replica down, manual: no renewals; devices drop from {half_l_s} until the replica returns or is removed by statement (Wl {wl_s})."
            )
        } else if !topo.active_has_contact {
            format!(
                "Partitioned, manual: active has no contact and extends no leases; devices drop from {half_l_s} until heal or promotion."
            )
        } else if survivor_wl_now {
            format!(
                "Unchecked or in Wl (manual): renewals continue as {mclt_s} leases; new devices wait up to {wl_s}."
            )
        } else if wait_w_now {
            format!("Activation wait W (manual): renewals continue; new devices wait up to {w_s}.")
        } else if topo.active_has_right {
            format!(
                "Healthy ({mode_label}): active holds the right; renewals and new devices served normally."
            )
        } else {
            format!(
                "Waiting for serving right ({mode_label}): new devices wait until the right is held."
            )
        };
        (rows, summary)
    };

    ServiceImpact {
        mode_key,
        mode_label,
        w_secs,
        wl_secs,
        current_summary,
        rows,
        previews,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{HOUR, MIN};

    #[test]
    fn clu_903_serving_eligibility_refuses_manual_pair_and_allows_three_voters() {
        // Standalone & single eligible node allowed.
        assert_eq!(serving_eligibility_refusal(false, 1, 1, 0), None);
        assert_eq!(serving_eligibility_refusal(true, 1, 1, 0), None);

        // Manual pair (2 eligible, 0 witnesses = 2 voters) MUST be refused.
        let refusal = serving_eligibility_refusal(true, 2, 2, 0);
        assert!(
            refusal
                .as_deref()
                .is_some_and(|s| s.contains("three voters") && s.contains("manual pair")),
            "unexpected refusal: {refusal:?}"
        );

        // Pair + witness (2 eligible, 1 witness = 3 voters) allowed.
        assert_eq!(serving_eligibility_refusal(true, 2, 3, 1), None);

        // Three eligible voters (manual or auto) allowed.
        assert_eq!(serving_eligibility_refusal(true, 3, 3, 0), None);
    }

    #[test]
    fn clu_903_service_impact_manual_replica_down_matches_section_1_1() {
        let impact = evaluate_service_impact(&ClusterTopology {
            clustered: true,
            eligible_count: 3,
            voter_count: 3,
            witness_count: 0,
            automatic: false,
            active_has_contact: false,
            active_has_right: false,
            active_checked: true,
            in_wl: false,
            in_w: false,
            replicas_down: 1,
            primary_up: true,
            mclt_ms: 15 * MIN,
            lease_ms: 24 * HOUR,
        });
        assert_eq!(impact.mode_key, "three_manual");
        assert!(
            impact.current_summary.contains("Replica down, manual")
                && impact.current_summary.contains("12h"),
            "unexpected summary: {}",
            impact.current_summary
        );
        assert!(
            impact
                .rows
                .iter()
                .any(|r| r.event == "A replica dies" && r.active),
            "expected 'A replica dies' row to be active"
        );
    }

    #[test]
    fn clu_903_service_impact_pair_witness_healthy_and_previews() {
        let impact = evaluate_service_impact(&ClusterTopology {
            clustered: true,
            eligible_count: 2,
            voter_count: 3,
            witness_count: 1,
            automatic: true,
            active_has_contact: true,
            active_has_right: true,
            active_checked: true,
            in_wl: false,
            in_w: false,
            replicas_down: 0,
            primary_up: true,
            mclt_ms: 15 * MIN,
            lease_ms: 24 * HOUR,
        });
        assert_eq!(impact.mode_key, "pair_witness");
        assert_eq!(impact.rows.len(), 6);
        assert!(impact.previews.promote.contains("W ("));
        assert!(impact.previews.promote.contains("Wl ("));
        assert!(impact.previews.remove.contains("statement"));
        assert!(impact.previews.witness_join.contains("3 voters"));
    }
}
