// SPDX-License-Identifier: AGPL-3.0-or-later
//! What the primary sees of the cluster at one tick (REQ: CLU-902; T43.5): a copy, so the plan and
//! the rollout's steps are pure functions of it and of the record, and tests build it by hand.

use std::collections::BTreeSet;

use wrendns_cluster::net::{MaintenanceWindow, Member};
use wrendns_cluster::node::NodeRecord;
use wrendns_cluster::wire::{UpdateHelperMsg, UpdateJobMsg, UpdateOrderMsg};

use crate::update_node::view::MID_JOB;

/// REQ: CLU-902 (design 6.4 step 2) — the `by` of a maintenance window an update rollout owns,
/// followed by the rollout's ID.
pub(crate) const WINDOW_BY: &str = "update rollout ";

/// The helper's terminal job states (design 4.8).
pub(crate) const JOB_TERMINAL: [&str; 6] = [
    "committed",
    "committed_unjudged",
    "restored",
    "restore_failed",
    "refused",
    "failed",
];

/// One member as the primary sees it (itself included, from its own figures).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent facts of one moment
pub(crate) struct Node {
    pub(crate) id: String,
    pub(crate) site: String,
    /// This is the primary itself.
    pub(crate) me: bool,
    /// Connected and heard within the `up` window (the primary always).
    pub(crate) connected: bool,
    pub(crate) last_seen_ms: u64,
    /// Serving DNS and ready for traffic (`false` in maintenance).
    pub(crate) ready: bool,
    pub(crate) maintenance: Option<MaintenanceWindow>,
    pub(crate) version: String,
    pub(crate) protocol: u32,
    pub(crate) started_ms: u64,
    /// It announces the gate feature `ui_updates` (it understands the update orders).
    pub(crate) ui_updates: bool,
    pub(crate) helper: Option<UpdateHelperMsg>,
    pub(crate) job: Option<UpdateJobMsg>,
    pub(crate) order: Option<UpdateOrderMsg>,
    pub(crate) qps: u64,
    pub(crate) servfail_permille: u32,
    pub(crate) probe_failing: bool,
    pub(crate) sync_error: String,
    /// From this primary's registry.
    pub(crate) registered: bool,
    pub(crate) eligible: bool,
    pub(crate) witness: bool,
    pub(crate) ephemeral: bool,
}

impl Node {
    /// A voter (eligible or a witness).
    pub(crate) fn voter(&self) -> bool {
        self.registered && (self.eligible || self.witness)
    }

    /// A full member: registered, not a witness, not ephemeral.
    pub(crate) fn full(&self) -> bool {
        self.registered && !self.witness && !self.ephemeral
    }

    /// It may be elected primary.
    pub(crate) fn electable(&self) -> bool {
        self.registered && self.eligible && !self.witness && !self.ephemeral
    }

    /// Its maintenance window, while open.
    pub(crate) fn in_maintenance(&self, now_ms: u64) -> Option<&MaintenanceWindow> {
        self.maintenance.as_ref().filter(|w| w.active(now_ms))
    }

    /// In maintenance an operator started (not an update rollout's step window).
    pub(crate) fn operator_maintenance(&self, now_ms: u64) -> bool {
        self.in_maintenance(now_ms)
            .is_some_and(|w| !w.by.starts_with(WINDOW_BY))
    }

    /// Serving DNS for the cluster: connected, ready, out of maintenance.
    pub(crate) fn serving(&self, now_ms: u64) -> bool {
        self.connected && self.ready && self.in_maintenance(now_ms).is_none()
    }

    /// Its helper's job is mid-job (design 4.8).
    pub(crate) fn mid_job(&self) -> bool {
        self.job
            .as_ref()
            .is_some_and(|j| MID_JOB.contains(&j.state.as_str()))
    }

    /// Its helper's job is terminal, or it has none.
    pub(crate) fn job_closed(&self) -> bool {
        self.job
            .as_ref()
            .is_none_or(|j| JOB_TERMINAL.contains(&j.state.as_str()))
    }

    /// From a peer's heartbeats and this primary's registry.
    pub(crate) fn of_member(m: &Member, registry: &[NodeRecord], now_ms: u64) -> Self {
        let rec = registry.iter().find(|r| r.node_id == m.node_id);
        Self {
            id: m.node_id.clone(),
            site: m.site.clone(),
            me: false,
            connected: m.connected && m.up(now_ms),
            last_seen_ms: m.last_seen_ms,
            ready: m.ready,
            maintenance: m.maintenance.clone(),
            version: m.version.clone(),
            protocol: m.protocol,
            started_ms: m.started_ms,
            ui_updates: m.features.iter().any(|f| f == "ui_updates"),
            helper: m.update.helper.clone(),
            job: m.update.job.clone(),
            order: m.update.order.clone(),
            qps: m.qps,
            servfail_permille: m.servfail_permille,
            probe_failing: m.probe_failing,
            sync_error: m.sync_error.clone(),
            registered: rec.is_some(),
            eligible: rec.is_some_and(|r| r.eligible),
            witness: rec.is_some_and(|r| r.witness),
            ephemeral: rec.is_some_and(|r| r.ephemeral),
        }
    }
}

/// The cluster at one tick, as the primary (or a single node) sees it.
#[derive(Debug, Clone, Default)]
#[allow(clippy::struct_excessive_bools)] // independent facts of one moment
pub(crate) struct World {
    pub(crate) now_ms: u64,
    /// This node's ID.
    pub(crate) me: String,
    /// A cluster member (false: a single node).
    pub(crate) clustered: bool,
    /// Automatic failover runs (three or more voters, `auto`).
    pub(crate) failover_auto: bool,
    /// The epoch the record is stamped at.
    pub(crate) epoch: u64,
    /// This node is the primary holding its lease (not an emergency primary); a single node always.
    pub(crate) leading: bool,
    /// This node is an emergency primary (ADR-048).
    pub(crate) emergency: bool,
    /// Every member, this node included.
    pub(crate) nodes: Vec<Node>,
    /// `[cluster.rollout] canaries`.
    pub(crate) canaries: Vec<String>,
    /// `[cluster.rollout] servfail_pct`.
    pub(crate) servfail_pct: f64,
    /// The cluster is pinned, a configuration version is baking, a failover drill runs.
    pub(crate) pinned: bool,
    pub(crate) config_bake: bool,
    pub(crate) drill: bool,
}

impl World {
    pub(crate) fn node(&self, id: &str) -> Option<&Node> {
        self.nodes.iter().find(|n| n.id == id)
    }

    pub(crate) fn now_s(&self) -> u64 {
        self.now_ms / 1000
    }

    /// The voters' IDs.
    pub(crate) fn voters(&self) -> BTreeSet<&str> {
        self.nodes
            .iter()
            .filter(|n| n.voter())
            .map(|n| n.id.as_str())
            .collect()
    }
}

/// What the signed index says of the newest release of this node's channel (design 4.4, 6.8,
/// 6.10).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) version: String,
    pub(crate) commit: String,
    pub(crate) channel: String,
    pub(crate) date: String,
    /// The cluster protocol the release speaks (absent from older indexes).
    pub(crate) protocol: Option<u32>,
    /// The oldest version that may upgrade straight to it.
    pub(crate) upgrade_from: Option<String>,
    /// The target triples it has an asset for.
    pub(crate) assets: BTreeSet<String>,
}
