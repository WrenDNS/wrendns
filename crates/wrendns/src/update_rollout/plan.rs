// SPDX-License-Identifier: AGPL-3.0-or-later
//! The rollout's plan (REQ: CLU-902; CLU-010, CLU-014, OPS-010; T43.5, ADR-1124 points 12, 14
//! and 15, design 6.3, 6.5, 6.8 and 6.10): every member once, in order (canary replicas, the other
//! replicas, witnesses, then the primary), the members not updated with their reason, the warnings
//! (offline and in maintenance), and what blocks the start. It changes nothing.

use std::collections::BTreeSet;

use super::world::{Node, Target, World};

/// REQ: CLU-902 (design 8.1) — a plan is valid this long after it was made.
pub(crate) const PLAN_VALID_MS: u64 = 10 * 60 * 1000;

/// Where a member stands in the order (design 6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Kind {
    Canary,
    Replica,
    Witness,
    Primary,
}

impl Kind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Canary => "canary",
            Self::Replica => "replica",
            Self::Witness => "witness",
            Self::Primary => "primary",
        }
    }
}

/// One member the rollout updates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlanStep {
    pub(crate) node: String,
    pub(crate) kind: Kind,
    pub(crate) from: String,
    /// The primary updates in place (no member could take its role, or failover is manual).
    pub(crate) in_place: bool,
}

/// One member the rollout does not update, and why (design 6.3, ADR-1124 point 14).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Skip {
    pub(crate) node: String,
    /// Its place in the order, had it been updated.
    pub(crate) kind: Kind,
    pub(crate) reason: &'static str,
    /// Offline or in an operator's maintenance: a warning; the rollout ends `finished_with_skips`.
    pub(crate) warning: bool,
}

/// The plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Plan {
    /// `<made at, hex ms>-<digest>-<seal>`: what the start must name (design 8.1); the seal is this
    /// process's HMAC over the first two (ADR-1125 point 21k).
    pub(crate) id: String,
    pub(crate) target: Target,
    pub(crate) steps: Vec<PlanStep>,
    pub(crate) skipped: Vec<Skip>,
    /// What refuses the start: `emergency_primary`, `cluster_pinned`, `config_bake`,
    /// `drill_running`, `protocol_window`, `too_few_nodes`.
    pub(crate) blockers: Vec<&'static str>,
    /// A single node: DNS stops during the restart; the start needs `acknowledgeDnsGap`.
    pub(crate) dns_gap: bool,
}

impl Plan {
    /// The members skipped with a warning (offline, in an operator's maintenance).
    pub(crate) fn warnings(&self) -> impl Iterator<Item = &Skip> {
        self.skipped.iter().filter(|s| s.warning)
    }
}

/// REQ: CLU-902 (ADR-1124 point 14, design 6.3) — why `n` is not updated, if it is not: checked
/// cheapest and most fundamental first, so each member has one reason.
fn skip_reason(w: &World, t: &Target, n: &Node) -> Option<(&'static str, bool)> {
    if n.ephemeral {
        return Some(("ephemeral", false));
    }
    match crate::updates::compare(&n.version, &t.version) {
        "available" => {}
        // At or above the target, or a build that is not a release.
        _ => return Some(("up_to_date", false)),
    }
    let helper = n.helper.as_ref();
    match helper.map_or("", |h| h.install.as_str()) {
        "container" => return Some(("container", false)),
        "helm" => return Some(("helm", false)),
        _ => {}
    }
    if !n.connected {
        return Some(("offline", true));
    }
    if n.operator_maintenance(w.now_ms) {
        return Some(("maintenance", true));
    }
    if !n.ui_updates {
        return Some(("no_ui_updates", false));
    }
    let Some(h) = helper.filter(|h| !h.install.is_empty()) else {
        // A build that reports no install type (T43.4) cannot be planned for.
        return Some(("no_ui_updates", false));
    };
    if h.install != "native" {
        return Some(("not_native", false));
    }
    match h.state.as_str() {
        "present" => {}
        "unreachable" => return Some(("helper_unreachable", false)),
        "units_outdated" => return Some(("units_outdated", false)),
        "off" => return Some(("updates_off", false)),
        // `absent`, or a state this build does not know.
        _ => return Some(("helper_absent", false)),
    }
    if h.channel != t.channel {
        return Some(("other_channel", false));
    }
    if let Some(from) = &t.upgrade_from
        && crate::updates::compare(&n.version, from) == "available"
    {
        return Some(("too_old", false));
    }
    if !t.assets.contains(&h.target) {
        return Some(("no_asset", false));
    }
    if n.mid_job() {
        // A node with a job of its own under way (a `self-update` by hand) is not ordered.
        return Some(("job_open", false));
    }
    None
}

/// REQ: CLU-902, CLU-014 (ADR-1124 point 12, design 6.5) — the safety check before `node`'s
/// step: without it (and without every member counted as `lost`), a majority of the voters is
/// still connected (automatic failover), and another full member serves DNS out of maintenance.
pub(crate) fn safe_without(w: &World, node: &str, lost: &BTreeSet<String>) -> bool {
    let present = |n: &Node| n.id != node && n.connected && !lost.contains(&n.id);
    if w.failover_auto {
        let voters = w.voters();
        let up = w.nodes.iter().filter(|n| n.voter() && present(n)).count();
        if up * 2 <= voters.len() {
            return false;
        }
    }
    w.nodes
        .iter()
        .any(|n| n.full() && present(n) && n.serving(w.now_ms))
}

/// The plan's digest: the target and every member's version and place, so a start after any of
/// them changed is `plan_stale`.
fn digest(t: &Target, steps: &[PlanStep], skipped: &[Skip], dns_gap: bool) -> String {
    use std::fmt::Write as _;
    let mut s = format!("{}|{}|{}|{dns_gap}", t.version, t.commit, t.channel);
    for p in steps {
        let _ = write!(
            s,
            "|s:{}:{}:{}:{}",
            p.node,
            p.from,
            p.kind.as_str(),
            p.in_place
        );
    }
    for k in skipped {
        let _ = write!(s, "|k:{}:{}", k.node, k.reason);
    }
    let d = ring::digest::digest(&ring::digest::SHA256, s.as_bytes());
    d.as_ref()[..8].iter().fold(String::new(), |mut o, b| {
        let _ = write!(o, "{b:02x}");
        o
    })
}

/// REQ: CLU-902 (design 6.3 to 6.10) — the plan for `t`, made on the primary (or a single node)
/// at `w.now_ms`.
pub(crate) fn plan(w: &World, t: &Target) -> Plan {
    let mut steps: Vec<PlanStep> = Vec::new();
    let mut skipped: Vec<Skip> = Vec::new();
    let mut nodes: Vec<&Node> = w.nodes.iter().collect();
    nodes.sort_by(|a, b| a.id.cmp(&b.id));
    for n in &nodes {
        let kind = if n.me {
            Kind::Primary
        } else if n.witness {
            Kind::Witness
        } else if crate::rollout::is_canary(&w.canaries, &n.id, &n.site, n.ephemeral) {
            Kind::Canary
        } else {
            Kind::Replica
        };
        if let Some((reason, warning)) = skip_reason(w, t, n) {
            skipped.push(Skip {
                node: n.id.clone(),
                kind,
                reason,
                warning,
            });
            continue;
        }
        steps.push(PlanStep {
            node: n.id.clone(),
            kind,
            from: n.version.clone(),
            in_place: false,
        });
    }
    // Canaries, the other replicas, witnesses, the primary; by node within each (stable sort).
    steps.sort_by_key(|s| s.kind);
    // The primary hands its role over only when automatic failover runs and another member could
    // be elected; otherwise it updates in place (design 6.5).
    let other_electable = w.nodes.iter().any(|n| !n.me && n.electable());
    for s in &mut steps {
        if s.kind == Kind::Primary {
            s.in_place = !w.clustered || !w.failover_auto || !other_electable;
        }
    }
    let mut blockers = Vec::new();
    if w.emergency {
        blockers.push("emergency_primary");
    }
    if w.pinned {
        blockers.push("cluster_pinned");
    }
    if w.config_bake {
        blockers.push("config_bake");
    }
    if w.drill {
        blockers.push("drill_running");
    }
    // REQ: CLU-010 (design 6.8) — the target's protocol at most one above the lowest among the
    // members that stay on their version; an index without it reads as one above the primary's.
    let own_protocol = w.nodes.iter().find(|n| n.me).map_or(0, |n| n.protocol);
    let target_protocol = t.protocol.unwrap_or(own_protocol.saturating_add(1));
    let lowest_kept = skipped
        .iter()
        .filter(|k| k.reason != "up_to_date")
        .filter_map(|k| w.node(&k.node))
        .map(|n| n.protocol)
        .filter(|p| *p > 0)
        .min();
    if lowest_kept.is_some_and(|low| target_protocol > low.saturating_add(1)) {
        blockers.push("protocol_window");
    }
    // REQ: CLU-902, CLU-014 (design 6.5) — a cluster that has already lost nodes is refused,
    // with no override: every step must pass the safety check as the cluster stands.
    if w.clustered
        && steps
            .iter()
            .any(|s| !safe_without(w, &s.node, &BTreeSet::new()))
    {
        blockers.push("too_few_nodes");
    }
    let dns_gap = !w.clustered && !steps.is_empty();
    let made = format!("{:x}", w.now_ms);
    let d = digest(t, &steps, &skipped, dns_gap);
    let id = format!("{made}-{d}-{}", seal(&made, &d));
    Plan {
        id,
        target: t.clone(),
        steps,
        skipped,
        blockers,
        dns_gap,
    }
}

/// REQ: CLU-902 (design 8.1) — whether `plan_id` names this plan, made at most 10 minutes ago;
/// else `plan_stale` (the index, the members or their versions changed, or it is too old).
pub(crate) fn current(plan: &Plan, plan_id: &str, now_ms: u64) -> bool {
    let mut parts = plan_id.split('-');
    let (Some(made_hex), Some(digest), Some(mac), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    // REQ: CLU-902 (ADR-1124 point 11, ADR-1125 point 21k) — only a plan this process issued: the
    // time it was made and its digest are sealed with this process's own key, so an entry node can
    // neither move the time nor name a plan the primary never showed.
    if !same(&seal(made_hex, digest), mac) {
        return false;
    }
    let Ok(made) = u64::from_str_radix(made_hex, 16) else {
        return false;
    };
    let fresh = now_ms >= made && now_ms - made <= PLAN_VALID_MS;
    fresh && plan.id.split('-').nth(1).is_some_and(|d| d == digest)
}

/// REQ: CLU-902 (ADR-1125 point 21k) — this process's key for the plans it issues: random, never
/// stored, so a restart or a new primary makes every older plan `plan_stale`.
fn plan_key() -> Option<&'static ring::hmac::Key> {
    static KEY: std::sync::OnceLock<Option<ring::hmac::Key>> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        let rng = ring::rand::SystemRandom::new();
        ring::hmac::Key::generate(ring::hmac::HMAC_SHA256, &rng).ok()
    })
    .as_ref()
}

/// The seal over a plan's time and digest: 16 bytes of HMAC-SHA256, in hex. Without a key (no
/// system randomness) it is empty, and no plan is ever current.
fn seal(made: &str, digest: &str) -> String {
    let Some(key) = plan_key() else {
        return String::new();
    };
    seal_with(key, made, digest)
}

/// A plan ID with the same time and digest as `id`, sealed by another process (another node's
/// primary, or this one before a restart).
#[cfg(test)]
pub(crate) fn sealed_elsewhere(id: &str) -> String {
    let rng = ring::rand::SystemRandom::new();
    let key = ring::hmac::Key::generate(ring::hmac::HMAC_SHA256, &rng).unwrap();
    let mut parts = id.split('-');
    let (made, digest) = (parts.next().unwrap(), parts.next().unwrap());
    format!("{made}-{digest}-{}", seal_with(&key, made, digest))
}

fn seal_with(key: &ring::hmac::Key, made: &str, digest: &str) -> String {
    use std::fmt::Write as _;
    let tag = ring::hmac::sign(key, format!("{made}|{digest}").as_bytes());
    tag.as_ref()[..16].iter().fold(String::new(), |mut o, b| {
        let _ = write!(o, "{b:02x}");
        o
    })
}

/// Compares two seals in time independent of where they differ; an empty seal matches nothing.
fn same(a: &str, b: &str) -> bool {
    !a.is_empty()
        && a.len() == b.len()
        && a.bytes().zip(b.bytes()).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}
