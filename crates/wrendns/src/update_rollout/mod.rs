// SPDX-License-Identifier: AGPL-3.0-or-later
//! The cluster's update rollout (REQ: CLU-902; CLU-010, CLU-013, OPS-010, CLU-014; T43.5,
//! ADR-1124 points 11 to 17, `docs/design/ui-updates.md` 6.1 to 6.10).
//!
//! The primary runs it on its own task, off the query path: the plan (`plan`; a replica asks the
//! primary for its plan, [`forward_plan`], as only the primary's own plan ID is current), the
//! start, Retry,
//! Continue without this node and Cancel ([`perform`], on the primary only: a start, Retry or
//! Continue made on a replica arrives forwarded over the cluster channel with the administrator's
//! proof, [`KIND`], and the primary checks that proof itself), then one step at a time
//! (`engine`): the orders `update.step`, `update.commit`, `update.restore` and `update.extend`
//! with the job ID, which each node takes only from the member it knows as primary
//! (`update_node::order`). The record (`record`) is stamped `(epoch, rev)` under the primary's
//! lease, carried in the primary's heartbeat and saved by every full member, so a new or restarted
//! primary resumes it within the record's age.
//!
//! The check of the proof itself is T43.6's (`update_proof::verify`, installed at start through
//! [`set_verifier`]); where none is installed (some tests) every start, Retry and Continue is
//! refused. The routes, the audit rows, the events, the health notes, the alerts and the metrics
//! are T43.6's; the UI is T43.7's.

pub(crate) mod engine;
pub(crate) mod plan;
pub(crate) mod record;
pub(crate) mod signals;
pub(crate) mod world;

#[cfg(test)]
mod tests;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::{info, warn};
use wrendns_cluster::net::Cluster;
use wrendns_cluster::node::Role;
use wrendns_cluster::wire::{UpdateRolloutMsg, UpdateStepMsg};

use self::engine::{Action, Answer, Memory};
use self::plan::Plan;
use self::world::{Node, Target, World};

/// REQ: CLU-902 (ADR-1124 point 11) — a start, Retry, Continue or Cancel an administrator made on
/// another node, forwarded to the primary with the proof made at the click.
pub(crate) const KIND: &str = "update.rollout";
/// The longest forwarded request read.
const REQUEST_MAX: usize = 8 * 1024;
/// The longest reason an administrator gives (one line), in characters as typed; the record keeps at
/// most this many bytes of it (ADR-1125 point 21e).
pub(crate) const WHY_MAX: usize = 200;
/// REQ: CLU-902 (ADR-1125 point 21e) — the longest administrator's name a request may carry (in
/// characters), and the bytes the record keeps of it and of the entry node.
pub(crate) const BY_MAX: usize = 64;
/// How long an order waits for the node's answer.
const ORDER_WAIT: Duration = Duration::from_secs(40);
/// A single node's name in its own record.
pub(crate) const LOCAL: &str = "local";

/// A secret the administrator typed (a password or an authenticator code): no `Debug`, `Display`
/// or log form prints it (ADR-1124 point 18).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct Secret(String);

impl Secret {
    pub(crate) fn new(s: &str) -> Self {
        Self(s.to_owned())
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

impl std::fmt::Display for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

/// REQ: CLU-902, API-910 (ADR-1124 point 18) — the proof an administrator made at the click, as
/// the entry node forwards it: the kind (`password`, `password_totp`, `oidc`, `oidc_totp`) and the
/// secrets, or the handle of a provider's answer (T43.6).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Proof {
    pub(crate) kind: String,
    #[serde(default)]
    pub(crate) password: Secret,
    #[serde(default)]
    pub(crate) totp: Secret,
    #[serde(default)]
    pub(crate) handle: Secret,
    /// REQ: API-910 (T43.6, design 8.1 step 4) — for an OIDC proof the primary checked itself: the
    /// ID token's `sub`, for the audit row. Never taken from a forwarded request (ADR-1125 point
    /// 28e): not read from the wire (a request that names it does not parse), and written to a row
    /// only for a proof the primary accepted as `oidc` or `oidc_totp`, which only it builds after
    /// its own check.
    #[serde(skip_deserializing, skip_serializing_if = "String::is_empty")]
    pub(crate) subject: String,
}

impl std::fmt::Debug for Proof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Proof({})", self.kind)
    }
}

/// The operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "name", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Op {
    Start {
        plan_id: String,
        #[serde(default = "default_bake")]
        bake_secs: u32,
        #[serde(default)]
        why: String,
        #[serde(default)]
        acknowledge_dns_gap: bool,
    },
    Retry {
        node: String,
    },
    Skip {
        node: String,
    },
    Cancel,
    /// REQ: CLU-902 (ADR-1124 point 11, ADR-1125 point 21k) — the primary's plan, asked by an entry
    /// node that is not the primary: a plan ID is sealed with a key only the primary's process
    /// holds, so a replica shows the primary's plan and starts with its ID. No proof; it changes
    /// nothing.
    Plan,
    /// REQ: CLU-902, OPS-004 (ADR-1125 point 31, issue #323) — "Check now" entered on a replica: the
    /// primary reads the release index itself (within the one-minute limit every caller shares) and
    /// answers with the newest release it verified, which every node then shows. No proof; it
    /// changes nothing. A primary from before this operation refuses it as a request that does not
    /// parse, and the replica checks for itself, as it did.
    Check,
    /// REQ: API-910 (T43.6, ADR-1124 point 18, design 8.1 steps 1 and 2) — an OIDC administrator's
    /// proof flow, begun on an entry node for `operation` (a start, Retry or Continue): the
    /// session's provider and its issuer there, the entry node's own callback, and the hash of the
    /// browser binding (hex; the value stays in the browser). The primary keeps the flow.
    OidcBegin {
        operation: Box<Op>,
        provider: String,
        issuer: String,
        redirect_uri: String,
        binding_hash: String,
    },
    /// REQ: API-910 (design 8.1 steps 3 and 4) — the provider's return, as a node's callback took
    /// it: the state, the code (never exchanged there) and the binding cookie's value.
    OidcReturn {
        provider: String,
        state: Secret,
        code: Secret,
        binding: Secret,
    },
    /// REQ: API-910 (design 8.1 step 5) — the authenticator code for a code wait, with its handle
    /// and the binding cookie's value; `by` is the session's user.
    OidcCode {
        handle: Secret,
        totp: Secret,
        binding: Secret,
    },
}

fn default_bake() -> u32 {
    engine::BAKE_DEFAULT_S
}

impl Op {
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::Start { .. } => "start",
            Self::Retry { .. } => "retry",
            Self::Skip { .. } => "skip",
            Self::Cancel => "cancel",
            Self::Plan => "plan",
            Self::Check => "check",
            Self::OidcBegin { .. } => "oidc_begin",
            Self::OidcReturn { .. } => "oidc_return",
            Self::OidcCode { .. } => "oidc_code",
        }
    }

    /// REQ: API-910 (T43.6) — a request about an OIDC proof flow (answered by `update_oidc`, never
    /// performed as an operation).
    pub(crate) fn is_oidc(&self) -> bool {
        matches!(
            self,
            Self::OidcBegin { .. } | Self::OidcReturn { .. } | Self::OidcCode { .. }
        )
    }
}

/// A request to the primary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) op: Op,
    /// The administrator (their user name on the entry node).
    pub(crate) by: String,
    #[serde(default)]
    pub(crate) proof: Option<Proof>,
}

/// Why an operation is refused: the problem's status, code and reason (T43.6 maps them).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Refused {
    pub(crate) status: u16,
    pub(crate) code: String,
    #[serde(default)]
    pub(crate) reason: Option<String>,
    pub(crate) detail: String,
    /// REQ: API-910 (ADR-1124 point 18) — for a 429, how long the caller waits (seconds): the
    /// lock's remaining time, sent as `Retry-After`.
    #[serde(
        default,
        rename = "retryAfter",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) retry_after: Option<u64>,
}

impl Refused {
    pub(crate) fn new(
        status: u16,
        code: &str,
        reason: Option<&str>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            status,
            code: code.to_owned(),
            reason: reason.map(ToOwned::to_owned),
            detail: detail.into(),
            retry_after: None,
        }
    }

    /// The wait (seconds) a 429 names in `Retry-After`.
    #[must_use]
    pub(crate) fn wait(mut self, secs: u64) -> Self {
        self.retry_after = Some(secs.max(1));
        self
    }
}

/// REQ: API-910, CLU-902 (ADR-1124 points 11 and 18) — where a request reached the primary: its own
/// API (a direct request), or forwarded by the entry node its stream's certificate names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    /// The entry node's ID (this node's own for a direct request).
    pub(crate) node: String,
    /// Forwarded over the cluster channel (`false`: made on this node's own API).
    pub(crate) forwarded: bool,
}

impl Entry {
    /// A request forwarded by `peer` (the stream's certificate).
    pub(crate) fn forwarded(peer: &str) -> Self {
        Self {
            node: peer.to_owned(),
            forwarded: true,
        }
    }

    /// A request made on this node's own API.
    pub(crate) fn direct(me: &str) -> Self {
        Self {
            node: me.to_owned(),
            forwarded: false,
        }
    }
}

/// REQ: API-910, CLU-902 (ADR-1124 points 11 and 18) — the primary's own check of a proof for one
/// operation: the kind of proof it accepted, or the refusal. It gets the entry node (forwarded or
/// direct: failures are counted and locked per entry node, a direct sign-in on the primary never)
/// and the whole request (the administrator, the proof and every field of the operation it is
/// bound to). T43.6 installs it.
pub(crate) type Verify = fn(&crate::http::Sources, &Entry, &Request) -> Result<String, Refused>;

static VERIFY: OnceLock<Verify> = OnceLock::new();

/// Installs the check of the proof (T43.6: `update_proof::verify`, at start).
pub(crate) fn set_verifier(f: Verify) {
    let _ = VERIFY.set(f);
}

/// The fallback when no check is installed (the server installs `update_proof::verify` at start;
/// some tests install none): every proof is refused.
fn unchecked(_: &crate::http::Sources, _: &Entry, req: &Request) -> Result<String, Refused> {
    Err(match &req.proof {
        None => Refused::new(
            403,
            "reauth_required",
            None,
            "this operation needs the administrator's proof made at the click",
        ),
        Some(_) => Refused::new(
            403,
            "reauth_failed",
            Some("proof_unchecked"),
            "no check of the proof is installed on this node, so it starts no update from a click",
        ),
    })
}

pub(crate) fn verifier() -> Verify {
    VERIFY.get().copied().unwrap_or(unchecked)
}

/// What the primary keeps of the rollout it drives (or last saw).
#[derive(Debug, Default)]
pub(crate) struct Driver {
    /// The record this node drives (as primary) or saved last (as a member).
    pub(crate) rec: Option<UpdateRolloutMsg>,
    pub(crate) mem: Memory,
    /// The epoch the record was taken over at (0: not driving).
    pub(crate) driving_at: u64,
}

/// The rollout's state on this node, and where its record lives.
#[derive(Debug)]
pub(crate) struct Hub {
    pub(crate) driver: Mutex<Driver>,
    pub(crate) path: PathBuf,
    /// REQ: API-910 (T43.6, ADR-1124 point 18) — the counts of failed forwarded proofs.
    proofs: Mutex<crate::update_proof::Buckets>,
    /// REQ: API-910, CLU-902 (T43.6, design 8.2) — the record as the signals last saw it, and the
    /// counts the metrics report.
    pub(crate) signals: Mutex<signals::Seen>,
}

impl Hub {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self {
            driver: Mutex::new(Driver::default()),
            path,
            proofs: Mutex::new(crate::update_proof::Buckets::default()),
            signals: Mutex::new(signals::Seen::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Driver> {
        self.driver.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The counts of failed forwarded proofs.
    pub(crate) fn proofs(&self) -> std::sync::MutexGuard<'_, crate::update_proof::Buckets> {
        self.proofs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The record this node holds.
    pub(crate) fn record(&self) -> Option<UpdateRolloutMsg> {
        self.lock().rec.clone()
    }
}

/// The hubs by their record's path: one in a running node; one per data directory in tests, so a
/// test's record never leaks into another's.
static HUBS: Mutex<Vec<Arc<Hub>>> = Mutex::new(Vec::new());

/// This node's hub (made at the first use, with the record from disk).
pub(crate) fn hub(src: &crate::http::Sources) -> Arc<Hub> {
    let data = PathBuf::from(src.config.load().node.data_dir.as_str());
    let path = record::path(&data, src.cluster.is_some());
    let mut hubs = HUBS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(h) = hubs.iter().find(|h| h.path == path) {
        return Arc::clone(h);
    }
    let h = Hub::new(path);
    let rec = record::load(&h.path);
    h.signals
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .prime(rec.clone());
    h.lock().rec = rec;
    let h = Arc::new(h);
    hubs.push(Arc::clone(&h));
    h
}

/// REQ: CLU-902, CLU-014 (design 6.6) — an update rollout is under way as this node knows it (a
/// drill is refused then, 409 `update_running`).
pub(crate) fn running_here(src: &crate::http::Sources) -> bool {
    hub(src).record().is_some_and(|r| engine::running(&r))
}

/// The newest verified index as the plan's target (none before the first check).
pub(crate) fn target_now() -> Option<Target> {
    let ix = crate::updates::last_index()?;
    Some(Target {
        version: ix.version,
        commit: ix.commit,
        channel: ix.channel,
        date: ix.date,
        protocol: ix.protocol,
        upgrade_from: ix.upgrade_from,
        assets: ix.assets.into_keys().collect(),
    })
}

/// This node as the primary sees itself.
fn own_node(src: &crate::http::Sources, now_ms: u64) -> Node {
    let helper = crate::update_node::current();
    let (id, local, registry) = match &src.cluster {
        Some(c) => (
            c.identity.meta.node_id.clone(),
            Some(c.local_state()),
            c.identity.registry(),
        ),
        None => (LOCAL.to_owned(), None, Vec::new()),
    };
    let rec = registry.iter().find(|r| r.node_id == id);
    let started_ms = local.as_ref().map_or_else(
        || {
            now_ms.saturating_sub(
                u64::try_from(src.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            )
        },
        |l| l.started_ms,
    );
    Node {
        id,
        site: src
            .cluster
            .as_ref()
            .map(|c| c.identity.meta.site.clone())
            .unwrap_or_default(),
        me: true,
        connected: true,
        last_seen_ms: now_ms,
        ready: src.readiness.ready(),
        maintenance: src.maintenance.current(now_ms).map(|w| w.cluster_window()),
        version: crate::build_info::VERSION.to_owned(),
        protocol: wrendns_cluster::wire::PROTOCOL,
        started_ms,
        ui_updates: true,
        helper: helper.as_ref().map(crate::update_node::helper_msg),
        job: helper.as_ref().and_then(crate::update_node::job_msg),
        order: local.as_ref().and_then(|l| l.update.order.clone()),
        qps: local.as_ref().map_or(0, |l| l.qps),
        servfail_permille: local.as_ref().map_or(0, |l| l.servfail_permille),
        probe_failing: local.as_ref().is_some_and(|l| l.probe_failing),
        sync_error: String::new(),
        registered: rec.is_some() || src.cluster.is_none(),
        eligible: rec.is_none_or(|r| r.eligible),
        witness: rec.is_some_and(|r| r.witness),
        ephemeral: rec.is_some_and(|r| r.ephemeral),
    }
}

/// REQ: CLU-902 (T43.5) — the cluster as this node sees it now. Reads the registry and the
/// rollout state from disk: call it off the async workers.
pub(crate) fn world_now(src: &crate::http::Sources) -> World {
    let now_ms = crate::maintenance::now_ms();
    let cfg = src.config.load();
    let me = own_node(src, now_ms);
    let drill_here = src.drills.running().is_some_and(|d| d.until_ms > now_ms);
    let mut w = World {
        now_ms,
        me: me.id.clone(),
        canaries: cfg
            .cluster
            .rollout
            .canaries
            .iter()
            .map(ToString::to_string)
            .collect(),
        servfail_pct: cfg.cluster.rollout.servfail_pct,
        drill: drill_here,
        ..World::default()
    };
    if let Some(c) = &src.cluster {
        let id = c.identity.reload();
        let registry = id.registry();
        let (role, epoch) = c.role();
        let members = c.members();
        w.clustered = true;
        w.failover_auto = wrendns_cluster::failover::active(&id);
        w.epoch = epoch.max(c.local_state().epoch);
        w.leading = role == Role::Primary && c.may_publish();
        w.emergency = role == Role::Emergency;
        w.drill = w.drill
            || members
                .iter()
                .any(|m| m.drill.as_ref().is_some_and(|d| d.until_ms > now_ms));
        let state = crate::rollout::State::load(&wrendns_cluster::node::dir_of(
            std::path::Path::new(cfg.node.data_dir.as_str()),
        ));
        w.pinned = state.pinned.is_some();
        w.config_bake = state.active.is_some();
        w.nodes = members
            .iter()
            .map(|m| Node::of_member(m, &registry, now_ms))
            .collect();
    } else {
        w.leading = true;
        w.epoch = 1;
    }
    w.nodes.push(me);
    w
}

/// REQ: CLU-902 (design 6.3, ADR-1125 point 21k) — the plan as this node makes it now, with this
/// node's ID. T43.6's `POST /api/v1/updates/plan` answers it **on the primary holding its lease (or
/// a single node) only**: its ID is sealed with this process's key, so a plan made on a replica is
/// `plan_stale` at the primary (503 `primary_unreachable` elsewhere, 409 `update_not_available`
/// before the first verified index). A replica asks the primary for its plan ([`forward_plan`]).
/// Reads the registry from disk: call it off the async workers.
pub(crate) fn plan_now(src: &crate::http::Sources) -> Result<(Plan, String), Refused> {
    let w = world_now(src);
    if w.clustered && !w.leading {
        return Err(Refused::new(
            503,
            "primary_unreachable",
            w.emergency.then_some("emergency_primary"),
            "this node is not the primary holding its lease",
        ));
    }
    let Some(t) = target_now() else {
        return Err(Refused::new(
            409,
            "update_not_available",
            None,
            "no verified release index yet: check for updates first",
        ));
    };
    Ok((plan::plan(&w, &t), w.me))
}

/// REQ: CLU-902 (ADR-1124 point 11, ADR-1125 point 21k) — the primary's plan as the forwarded `plan`
/// operation carries it to the entry node (the plan's fields, its reasons as text).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlanView {
    pub(crate) id: String,
    pub(crate) target_version: String,
    pub(crate) target_commit: String,
    pub(crate) channel: String,
    pub(crate) date: String,
    pub(crate) steps: Vec<PlanStepView>,
    pub(crate) skipped: Vec<PlanSkipView>,
    pub(crate) blockers: Vec<String>,
    pub(crate) dns_gap: bool,
}

/// One member the primary's plan updates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlanStepView {
    pub(crate) node: String,
    pub(crate) kind: String,
    pub(crate) from: String,
    pub(crate) in_place: bool,
}

/// One member the primary's plan does not update, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlanSkipView {
    pub(crate) node: String,
    pub(crate) kind: String,
    pub(crate) reason: String,
    pub(crate) warning: bool,
}

impl PlanView {
    pub(crate) fn of(p: &Plan) -> Self {
        Self {
            id: p.id.clone(),
            target_version: p.target.version.clone(),
            target_commit: p.target.commit.clone(),
            channel: p.target.channel.clone(),
            date: p.target.date.clone(),
            steps: p
                .steps
                .iter()
                .map(|s| PlanStepView {
                    node: s.node.clone(),
                    kind: s.kind.as_str().to_owned(),
                    from: s.from.clone(),
                    in_place: s.in_place,
                })
                .collect(),
            skipped: p
                .skipped
                .iter()
                .map(|k| PlanSkipView {
                    node: k.node.clone(),
                    kind: k.kind.as_str().to_owned(),
                    reason: k.reason.to_owned(),
                    warning: k.warning,
                })
                .collect(),
            blockers: p.blockers.iter().map(|b| (*b).to_owned()).collect(),
            dns_gap: p.dns_gap,
        }
    }
}

/// REQ: CLU-902 (ADR-1125 point 21k) — the most forwarded plans one entry node gets in a minute
/// (each reads the registry and the rollout state from disk).
pub(crate) const PLANS_PER_MINUTE: u32 = 30;

/// How many plans each entry node asked for in its current minute.
#[derive(Debug, Default)]
pub(crate) struct PlanLimit {
    seen: std::collections::HashMap<String, (u64, u32)>,
}

impl PlanLimit {
    /// The most entry nodes kept: they are members the cluster's CA certified.
    const KEEP: usize = 1024;

    /// Whether `peer` may have one more plan at `now_ms`.
    pub(crate) fn allow(&mut self, peer: &str, now_ms: u64) -> bool {
        if self.seen.len() >= Self::KEEP && !self.seen.contains_key(peer) {
            self.seen
                .retain(|_, (at, _)| now_ms.saturating_sub(*at) < 60_000);
            if self.seen.len() >= Self::KEEP {
                return false;
            }
        }
        let e = self.seen.entry(peer.to_owned()).or_insert((now_ms, 0));
        if now_ms.saturating_sub(e.0) >= 60_000 || now_ms < e.0 {
            *e = (now_ms, 0);
        }
        if e.1 >= PLANS_PER_MINUTE {
            return false;
        }
        e.1 += 1;
        true
    }
}

static PLANS: Mutex<Option<PlanLimit>> = Mutex::new(None);

/// REQ: CLU-902 (ADR-1124 point 11, ADR-1125 point 21k) — the forwarded `plan` operation on the
/// primary: the plan it would check a start against, with its own seal. Only on the primary holding
/// its lease (a single node has no peer to ask it); the administrator's name is checked as for every
/// operation; a proof is refused (none is needed, and no secret travels where it is not); at most
/// [`PLANS_PER_MINUTE`] per entry node (`allowed`, counted by the caller before the world is read).
pub(crate) fn answer_plan(
    world: impl FnOnce() -> World,
    target: impl FnOnce() -> Option<Target>,
    req: &Request,
    allowed: bool,
) -> Result<PlanView, Refused> {
    check_by(&req.by)?;
    if !matches!(req.op, Op::Plan) || req.proof.is_some() {
        return Err(Refused::new(
            400,
            "bad_request",
            None,
            "a plan request carries no proof",
        ));
    }
    if !allowed {
        return Err(Refused::new(
            429,
            "rate_limited",
            None,
            "too many plans asked by this node; try again in a minute",
        ));
    }
    let w = world();
    if !w.clustered || !w.leading {
        return Err(Refused::new(
            503,
            "primary_unreachable",
            None,
            "this node is not the primary holding its lease",
        ));
    }
    let Some(t) = target() else {
        return Err(Refused::new(
            409,
            "update_not_available",
            None,
            "no verified release index yet",
        ));
    };
    Ok(PlanView::of(&plan::plan(&w, &t)))
}

/// A new rollout's ID: 128 random bits.
fn new_id() -> String {
    crate::updatehelper::install::job_id()
        .unwrap_or_else(|_| format!("{:032x}", crate::maintenance::now_ms()))
}

/// REQ: CLU-902 (ADR-1124 point 16, ADR-1125 point 21e) — `s` cut to at most `max` bytes at a
/// character boundary: the record's 8 KiB bound is in bytes, whatever script the text is in.
pub(crate) fn cut(s: &str, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// REQ: CLU-902 (design 6.9) — the record a start makes from the plan: the steps in order, the
/// warnings' members as skipped steps in their places, the first step current.
#[allow(clippy::too_many_arguments)] // the start's fields, each named
pub(crate) fn new_record(
    p: &Plan,
    w: &World,
    id: String,
    by: &str,
    entry: &str,
    why: &str,
    bake_secs: u32,
    acknowledge_dns_gap: bool,
) -> UpdateRolloutMsg {
    let mut rows: Vec<(plan::Kind, String, bool, &'static str)> = p
        .steps
        .iter()
        .map(|s| (s.kind, s.node.clone(), false, ""))
        .chain(
            p.warnings()
                .map(|k| (k.kind, k.node.clone(), true, k.reason)),
        )
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let steps: Vec<UpdateStepMsg> = rows
        .into_iter()
        .zip(1..)
        .map(|((kind, node, skipped, reason), number)| UpdateStepMsg {
            number,
            node_id: node,
            state: if skipped {
                engine::step_state::SKIPPED
            } else {
                engine::step_state::WAITING
            }
            .into(),
            code: reason.into(),
            primary: kind == plan::Kind::Primary,
            ..UpdateStepMsg::default()
        })
        .collect();
    let current = steps
        .iter()
        .find(|s| s.state == engine::step_state::WAITING)
        .map_or(0, |s| s.number);
    UpdateRolloutMsg {
        id,
        epoch: w.epoch,
        rev: 1,
        state: engine::rollout_state::RUNNING.into(),
        current,
        steps,
        target_version: p.target.version.clone(),
        target_commit: p.target.commit.clone(),
        channel: p.target.channel.clone(),
        by: cut(by, BY_MAX),
        entry: cut(entry, BY_MAX),
        why: cut(why, WHY_MAX),
        bake_secs,
        reason: String::new(),
        since_s: 0,
        started_s: w.now_s(),
        advanced_s: w.now_s(),
        dns_gap_acknowledged: acknowledge_dns_gap,
    }
}

/// REQ: CLU-902 (ADR-1125 point 21i) — the administrator's name is one short line, for every
/// operation (Cancel and a plan included), before it is used anywhere (the log, the record).
pub(crate) fn check_by(by: &str) -> Result<(), Refused> {
    if by.is_empty() || by.chars().count() > BY_MAX || by.chars().any(char::is_control) {
        return Err(Refused::new(
            400,
            "invalid_parameter",
            Some("by"),
            "by: one line of 1 to 64 characters",
        ));
    }
    Ok(())
}

/// REQ: CLU-902 (ADR-1124 points 11, 12, 15 and 17, design 6.5 to 6.8) — an operation on the
/// primary (or a single node), with the proof checked by `verify` for that one request. Returns the
/// record as it stands after it.
#[cfg(test)]
pub(crate) fn perform(
    hub: &Hub,
    src: &crate::http::Sources,
    w: &World,
    target: Option<&Target>,
    entry: &Entry,
    req: &Request,
    verify: Verify,
) -> Result<UpdateRolloutMsg, Refused> {
    perform_kind(hub, src, w, target, entry, req, verify).map(|(r, _)| r)
}

/// [`perform`], with the kind of proof `verify` accepted (empty for Cancel). REQ: API-910
/// (T43.6, design 8.2) — the primary audits what it performed (`update.start`, `update.retry`,
/// `update.skip`, `update.cancel`, with the entry node, the plan, the reason and the kind of proof,
/// never a secret), which the `update_action` alert reads, and notes the change for the timeline
/// and the metrics.
#[allow(clippy::too_many_lines, clippy::many_single_char_names)] // the operations and their refusals, in the design's order
pub(crate) fn perform_kind(
    hub: &Hub,
    src: &crate::http::Sources,
    w: &World,
    target: Option<&Target>,
    entry: &Entry,
    req: &Request,
    verify: Verify,
) -> Result<(UpdateRolloutMsg, String), Refused> {
    check_by(&req.by)?;
    if matches!(req.op, Op::Plan | Op::Check) || req.op.is_oidc() {
        // A plan changes nothing: it is answered by `answer_plan`, never performed; an OIDC proof
        // flow's begin, return or code is answered by `update_oidc`, which performs the operation
        // bound to it once the proof is checked.
        return Err(Refused::new(
            400,
            "bad_request",
            None,
            "a plan is asked, not performed",
        ));
    }
    if w.emergency {
        return Err(Refused::new(
            409,
            "update_blocked",
            Some("emergency_primary"),
            "an emergency primary orders no update; promote a Git-managed node first",
        ));
    }
    if w.clustered && !w.leading {
        return Err(Refused::new(
            503,
            "primary_unreachable",
            None,
            "this node is not the primary holding its lease",
        ));
    }
    let kind = if matches!(req.op, Op::Cancel) {
        String::new()
    } else {
        // REQ: CLU-902 (ADR-1124 point 11) — the primary checks the proof itself, bound to the
        // whole operation, with the entry node, whatever the entry node said. The hub is not held
        // while it runs (a check may take a password hash's time).
        verify(src, entry, req)?
    };
    let mut d = hub.lock();
    let now_s = w.now_s();
    let mut rec = d.rec.clone();
    match &req.op {
        Op::Start {
            plan_id,
            bake_secs,
            why,
            acknowledge_dns_gap,
        } => {
            if rec.as_ref().is_some_and(engine::running) {
                return Err(Refused::new(
                    409,
                    "update_running",
                    None,
                    "an update rollout is under way",
                ));
            }
            if !(engine::BAKE_MIN_S..=engine::BAKE_MAX_S).contains(bake_secs) {
                return Err(Refused::new(
                    400,
                    "invalid_parameter",
                    Some("bakeSecs"),
                    "bakeSecs: 60 to 3600",
                ));
            }
            if why.chars().any(char::is_control) || why.chars().count() > WHY_MAX {
                return Err(Refused::new(
                    400,
                    "invalid_parameter",
                    Some("reason"),
                    "reason: one line of at most 200 characters",
                ));
            }
            let Some(t) = target else {
                return Err(Refused::new(
                    409,
                    "update_not_available",
                    None,
                    "no verified release index yet",
                ));
            };
            let p = plan::plan(w, t);
            if !plan::current(&p, plan_id, w.now_ms) {
                return Err(Refused::new(
                    409,
                    "plan_stale",
                    None,
                    "the index, the members or their versions changed since the plan, or it is older than 10 minutes",
                ));
            }
            if let Some(b) = p.blockers.first() {
                return Err(Refused::new(
                    409,
                    "update_blocked",
                    Some(b),
                    format!("blocked: {b}"),
                ));
            }
            if p.steps.is_empty() {
                let off = !p.skipped.is_empty()
                    && p.skipped
                        .iter()
                        .filter(|k| k.reason != "up_to_date")
                        .all(|k| k.reason == "updates_off");
                return Err(
                    if off && p.skipped.iter().any(|k| k.reason == "updates_off") {
                        Refused::new(
                            409,
                            "update_disabled",
                            None,
                            "every node that could be updated has updates from the UI off",
                        )
                    } else {
                        Refused::new(409, "update_not_available", None, "no node to update")
                    },
                );
            }
            if p.dns_gap && !acknowledge_dns_gap {
                return Err(Refused::new(
                    409,
                    "update_blocked",
                    Some("dns_gap_unacknowledged"),
                    "DNS stops on this node during the restart, about a minute, up to 4 minutes if it has to be restored",
                ));
            }
            let r = new_record(
                &p,
                w,
                new_id(),
                &req.by,
                &entry.node,
                why,
                *bake_secs,
                *acknowledge_dns_gap,
            );
            // REQ: CLU-902 (ADR-1124 point 16, ADR-1125 point 21e) — a record no member would keep
            // (over 64 steps or 8 KiB) is never started: a failover would lose it.
            if !record::bounded(&r) {
                return Err(Refused::new(
                    409,
                    "update_blocked",
                    Some("record_too_large"),
                    "the cluster has more members than one update rollout can carry (64)",
                ));
            }
            d.mem = Memory::default();
            d.driving_at = w.epoch;
            rec = Some(r);
        }
        Op::Retry { node } | Op::Skip { node } => {
            let Some(r) = rec.as_mut() else {
                return Err(Refused::new(404, "node_unknown", None, "no update rollout"));
            };
            if let Op::Retry { .. } = &req.op
                && target.is_none_or(|t| t.version != r.target_version)
            {
                return Err(Refused::new(
                    409,
                    "plan_stale",
                    Some("index_moved"),
                    "the release index moved since the rollout started: update to the newer build",
                ));
            }
            // The step's earlier job is never taken as the new attempt's.
            let earlier: Vec<String> = r
                .steps
                .iter()
                .filter(|s| &s.node_id == node && !s.job_id.is_empty())
                .map(|s| s.job_id.clone())
                .collect();
            let res = match &req.op {
                Op::Retry { .. } => engine::retry(r, w, node),
                _ => engine::skip(r, w, node),
            };
            res.map_err(|e| match e {
                engine::Refusal::NodeUnknown => {
                    Refused::new(404, "node_unknown", None, format!("no step for `{node}`"))
                }
                engine::Refusal::JobNotClosed => Refused::new(
                    409,
                    "update_retry_invalid",
                    Some("job_not_closed"),
                    "the node's update job is not closed yet",
                ),
                engine::Refusal::TooFewNodes => Refused::new(
                    409,
                    "update_blocked",
                    Some("too_few_nodes"),
                    "the cluster cannot lose this node now",
                ),
                engine::Refusal::Invalid => Refused::new(
                    409,
                    "update_retry_invalid",
                    None,
                    "that step cannot be retried or skipped now",
                ),
            })?;
            if matches!(req.op, Op::Retry { .. }) {
                d.mem.retired.extend(earlier);
            }
            if d.driving_at == 0 {
                d.driving_at = w.epoch;
            }
        }
        Op::Cancel => {
            let Some(r) = rec.as_mut() else {
                return Err(Refused::new(
                    409,
                    "update_not_available",
                    None,
                    "no update rollout",
                ));
            };
            engine::cancel(r, now_s).map_err(|_| {
                Refused::new(
                    409,
                    "update_retry_invalid",
                    None,
                    "the rollout has already ended",
                )
            })?;
        }
        Op::Plan
        | Op::Check
        | Op::OidcBegin { .. }
        | Op::OidcReturn { .. }
        | Op::OidcCode { .. } => {
            return Err(Refused::new(
                400,
                "bad_request",
                None,
                "a plan is asked, not performed",
            ));
        }
    }
    let Some(mut r) = rec else {
        return Err(Refused::new(
            409,
            "update_not_available",
            None,
            "no update rollout",
        ));
    };
    stamp_and_save(hub, &mut r, w.epoch);
    d.rec = Some(r.clone());
    drop(d);
    // The entry node is the stream's certificate; `by` is its word (checked above).
    info!(
        op = req.op.name(),
        rollout = %r.id,
        by = %req.by,
        entry = %entry.node,
        forwarded = entry.forwarded,
        "update rollout: {}",
        r.state
    );
    signals::observe(hub, src.cluster.as_deref(), Some(&r), true);
    if let Some(auth) = src.auth.get() {
        let mut detail = crate::update_proof::op_detail(&req.op);
        if let Some(o) = detail.as_object_mut() {
            o.insert("rollout".into(), r.id.clone().into());
            o.insert("state".into(), r.state.clone().into());
            o.insert("target".into(), r.target_version.clone().into());
            o.insert("entryNode".into(), entry.node.clone().into());
            o.insert("forwarded".into(), entry.forwarded.into());
            o.insert("role".into(), "primary".into());
            o.insert("user".into(), req.by.clone().into());
            o.insert("primary".into(), w.me.clone().into());
            if !kind.is_empty() {
                o.insert("proof".into(), kind.clone().into());
            }
            // REQ: API-910 (design 8.1 step 4) — an OIDC proof names the token's `sub`; only a
            // proof the primary accepted as `oidc` or `oidc_totp` (ADR-1125 point 28e).
            if let Some(p) = req
                .proof
                .as_ref()
                .filter(|p| !p.subject.is_empty() && matches!(kind.as_str(), "oidc" | "oidc_totp"))
            {
                o.insert("subject".into(), p.subject.clone().into());
            }
        }
        auth.record(
            &crate::update_proof::actor(req, entry),
            &format!("update.{}", req.op.name()),
            &r.id,
            &detail,
        );
    }
    Ok((r, kind))
}

/// Stamps a changed record under this node's lease and saves it (a failed write is logged: the
/// heartbeat still carries it).
fn stamp_and_save(hub: &Hub, r: &mut UpdateRolloutMsg, epoch: u64) {
    r.epoch = epoch;
    r.rev = r.rev.saturating_add(1);
    if let Err(e) = record::save(&hub.path, r) {
        warn!("{}: {e}", hub.path.display());
    }
}

/// REQ: CLU-902 (ADR-1124 point 16, design 6.9) — the record a new or restarted primary takes
/// over: the newest stamp it holds at an epoch no higher than its own; resumed only when it
/// advanced within 60 minutes (else stopped, `stale`). `None` when there is nothing to drive.
pub(crate) fn adopt(
    held: Option<UpdateRolloutMsg>,
    on_disk: Option<UpdateRolloutMsg>,
    epoch: u64,
    now_s: u64,
) -> Option<(UpdateRolloutMsg, bool)> {
    let mut best = [held, on_disk]
        .into_iter()
        .flatten()
        .filter(|r| r.epoch <= epoch && record::bounded(r))
        .max_by_key(record::stamp)?;
    let resumed = engine::resume(&mut best, now_s);
    Some((best, resumed))
}

/// One tick on the primary (or a single node): takes the record over at a new epoch, drives it,
/// and returns the orders to send with the record as it stands.
pub(crate) fn drive(hub: &Hub, w: &World) -> (Vec<Action>, Option<UpdateRolloutMsg>, bool) {
    let mut d = hub.lock();
    let mut changed = false;
    if d.driving_at != w.epoch {
        let held = d.rec.take();
        let on_disk = record::load(&hub.path);
        d.mem = Memory::default();
        d.driving_at = w.epoch;
        if let Some((r, resumed)) = adopt(held, on_disk, w.epoch, w.now_s()) {
            if resumed {
                info!(rollout = %r.id, "update rollout resumed by this primary");
            }
            d.rec = Some(r);
            changed = true;
        }
    }
    let Some(mut r) = d.rec.clone() else {
        return (Vec::new(), None, false);
    };
    let before = r.clone();
    let actions = if engine::running(&r) {
        engine::tick(&mut r, w, &mut d.mem)
    } else {
        Vec::new()
    };
    if changed || r != before {
        stamp_and_save(hub, &mut r, w.epoch);
        changed = true;
    }
    d.rec = Some(r.clone());
    (actions, Some(r), changed)
}

/// The order a step's action sends.
fn order_body(r: &UpdateRolloutMsg, step: u32, job: Option<String>, now_ms: u64) -> Vec<u8> {
    let o = crate::update_node::order::Order {
        rollout: r.id.clone(),
        step,
        job,
        target_version: r.target_version.clone(),
        target_commit: r.target_commit.clone(),
        epoch: r.epoch,
        sent_ms: now_ms,
        by: r
            .by
            .chars()
            .take(crate::update_node::order::ORDER_BY_MAX)
            .collect(),
    };
    serde_json::to_vec(&o).unwrap_or_default()
}

/// Sends the orders a tick returned; each answer reaches the next tick.
fn execute(
    hub: &Arc<Hub>,
    src: &Arc<crate::http::Sources>,
    r: &UpdateRolloutMsg,
    me: &str,
    actions: Vec<Action>,
) {
    let now_ms = crate::maintenance::now_ms();
    for a in actions {
        match a {
            Action::Order {
                node,
                kind,
                step,
                job,
            } => {
                let body = order_body(r, step, job, now_ms);
                let (hub, src, rec, me) =
                    (Arc::clone(hub), Arc::clone(src), r.clone(), me.to_owned());
                tokio::spawn(async move {
                    let result = send(&src, &rec, &me, &node, kind, body).await;
                    hub.lock().mem.answers.push(Answer {
                        rollout: rec.id.clone(),
                        step,
                        kind,
                        result,
                    });
                });
            }
            Action::Handover => {
                // REQ: OPS-010, CLU-902 (ADR-118, ADR-1124 point 13) — the primary's own window,
                // owned by the rollout, with the hand-over: it stops renewing its lease.
                let w = crate::maintenance::Window {
                    until_ms: now_ms + crate::update_node::order::STEP_WINDOW_MS,
                    since_ms: now_ms,
                    reason: format!(
                        "update to {}: handing the primary role over",
                        r.target_version
                    ),
                    by: format!("update rollout {}", r.id),
                    handover: true,
                    drill: None,
                    update: Some(r.id.clone()),
                };
                match src.maintenance.start(w) {
                    Ok(()) => {
                        info!(rollout = %r.id, "update rollout: this primary hands its role over");
                    }
                    Err(e) => warn!(rollout = %r.id, "update rollout: the hand-over's window: {e}"),
                }
            }
            Action::EndOwnWindow => {
                crate::update_node::order::end_step_window(src, &r.id, "the hand-over failed");
            }
        }
    }
}

/// One order to `node` (this node's own through its own handler).
async fn send(
    src: &Arc<crate::http::Sources>,
    rec: &UpdateRolloutMsg,
    me: &str,
    node: &str,
    kind: &'static str,
    body: Vec<u8>,
) -> Result<Value, String> {
    let bytes = match &src.cluster {
        None => {
            return Ok(crate::update_node::order::handle_local(
                Arc::clone(src),
                me.to_owned(),
                rec.clone(),
                kind.to_owned(),
                body,
            )
            .await);
        }
        Some(c) if node == me => {
            crate::update_node::order::handle(
                Arc::clone(src),
                Arc::clone(c),
                me.to_owned(),
                kind.to_owned(),
                body,
            )
            .await?
        }
        Some(c) => c.call(node, kind, body, ORDER_WAIT).await?,
    };
    serde_json::from_slice(&bytes).map_err(|e| format!("the answer does not parse: {e}"))
}

/// REQ: CLU-902 (ADR-1124 point 16) — on a member that is not the primary: the record the member
/// it knows as primary carries, saved when its stamp is newer (a full member only). A record from
/// any other member is never taken.
fn keep_primarys_record(hub: &Hub, snap: &crate::update_node::order::Snapshot) {
    let Ok(p) = crate::update_node::order::known_primary(snap) else {
        return;
    };
    // REQ: CLU-902 (ADR-1125 point 21n) — the same test as for its orders: an emergency primary's
    // record (by its heartbeat, or a member that is not Git-managed under Git authority) is never
    // kept, so a later primary never resumes it.
    if crate::update_node::order::emergency(snap, p) {
        return;
    }
    let Some(r) = p.update.rollout.clone() else {
        return;
    };
    if r.epoch > snap.epoch || r.epoch != p.epoch || !record::bounded(&r) {
        return;
    }
    let full = snap
        .registry
        .iter()
        .find(|n| n.node_id == snap.me)
        .is_some_and(|n| !n.witness && !n.ephemeral);
    let mut d = hub.lock();
    if d.rec
        .as_ref()
        .is_some_and(|h| record::stamp(h) >= record::stamp(&r))
    {
        return;
    }
    if full && let Err(e) = record::save(&hub.path, &r) {
        warn!("{}: {e}", hub.path.display());
    }
    d.rec = Some(r);
    d.driving_at = 0;
}

/// REQ: CLU-902 (T43.5) — the rollout's task on every node: the primary (or a single node) drives
/// the record and carries it in its heartbeat; every other member keeps the primary's.
pub(crate) async fn run(
    src: Arc<crate::http::Sources>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let hub = hub(&src);
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            () = tokio::time::sleep(wrendns_cluster::net::HEARTBEAT) => {}
        }
        let (h, s) = (Arc::clone(&hub), Arc::clone(&src));
        let done = tokio::task::spawn_blocking(move || tick_blocking(&h, &s)).await;
        match done {
            Ok(Some((actions, rec, me))) => execute(&hub, &src, &rec, &me, actions),
            Ok(None) => {}
            Err(e) => warn!("update rollout worker failed: {e}"),
        }
    }
}

/// The part of a tick that reads the disk.
fn tick_blocking(
    hub: &Hub,
    src: &crate::http::Sources,
) -> Option<(Vec<Action>, UpdateRolloutMsg, String)> {
    publish_latest(src);
    let w = world_now(src);
    if w.clustered && !w.leading {
        if let Some(c) = &src.cluster {
            stop_carrying(c);
            let snap = crate::update_node::order::snapshot(src, c);
            keep_primarys_record(hub, &snap);
            signals::observe(hub, Some(c), hub.record().as_ref(), false);
        }
        hub.lock().driving_at = 0;
        return None;
    }
    let (actions, rec, _) = drive(hub, &w);
    let rec = rec?;
    signals::observe(hub, src.cluster.as_deref(), Some(&rec), true);
    // Carried in the heartbeat (set only when it differs: a change sends a heartbeat at once).
    if let Some(c) = &src.cluster
        && c.local_state().update.rollout.as_ref() != Some(&rec)
    {
        let carried = rec.clone();
        c.set_update(|u| u.rollout = Some(carried));
    }
    Some((actions, rec, w.me))
}

/// REQ: CLU-902, OPS-004 (ADR-1125 point 31) — the newest verified release, carried in this node's
/// heartbeat (set only when it differs: a change sends a heartbeat at once). Every node carries its
/// own; a replica reads only the primary's.
fn publish_latest(src: &crate::http::Sources) {
    if let Some(c) = &src.cluster {
        let latest = crate::updates::latest_summary();
        if c.local_state().update.latest != latest {
            c.set_update(|u| u.latest = latest);
        }
    }
}

/// REQ: CLU-902, OPS-004 (ADR-1125 point 31) — the newest release the primary verified, as the
/// primary answers a forwarded "check now", and as a replica keeps it for a while (the primary's
/// heartbeat brings the same a moment later).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LatestView {
    pub(crate) version: String,
    pub(crate) commit: String,
    pub(crate) channel: String,
    pub(crate) date: String,
    #[serde(default)]
    pub(crate) notes_url: String,
    #[serde(default)]
    pub(crate) checked_s: u64,
}

impl LatestView {
    pub(crate) fn of_msg(m: &wrendns_cluster::wire::UpdateLatestMsg) -> Self {
        Self {
            version: m.version.clone(),
            commit: m.commit.clone(),
            channel: m.channel.clone(),
            date: m.date.clone(),
            notes_url: https_only(&m.notes_url),
            checked_s: m.checked_s,
        }
    }
}

/// REQ: CLU-902 (ADR-1125 point 31) — a release-notes address from a peer is shown as a link, so
/// only an `https://` one is kept (a peer's heartbeat is not signed); anything else is empty.
pub(crate) fn https_only(url: &str) -> String {
    if url.starts_with("https://") && !url.chars().any(|c| c.is_control() || c == ' ') {
        url.to_owned()
    } else {
        String::new()
    }
}

/// What a replica last learned from its primary's answer to "check now": the primary's name and its
/// summary, so the screen does not show the old release until the next heartbeat.
static FORWARDED_LATEST: Mutex<Option<(String, LatestView)>> = Mutex::new(None);

/// Keeps the primary's answer for [`forwarded_latest`].
pub(crate) fn remember_latest(primary: &str, v: LatestView) {
    *FORWARDED_LATEST
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some((primary.to_owned(), v));
}

/// The summary a replica kept from `primary`'s last answer to "check now".
pub(crate) fn forwarded_latest(primary: &str) -> Option<LatestView> {
    FORWARDED_LATEST
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .filter(|(p, _)| p == primary)
        .map(|(_, v)| v.clone())
}

/// REQ: CLU-902 (ADR-1125 point 31) — on the primary (or a single node), before a plan: the release
/// index is read again when the last successful check is a minute old or more, so the plan names
/// what the index says now. A failing check leaves the plan on the index already held.
pub(crate) async fn refresh_index(src: &crate::http::Sources) {
    let (check, url) = {
        let c = src.config.load();
        (
            c.updates.check,
            c.updates.index_url.as_ref().map(ToString::to_string),
        )
    };
    #[cfg(test)]
    REFRESH_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    // Bounded: a stalled index server must not hold the plan (or, on a replica, outlast the
    // forward's 30 s). After the bound the plan is made from the index already held.
    if !crate::updates::bounded(
        crate::updates::PLAN_REFRESH_TIMEOUT,
        crate::updates::ensure_fresh(Arc::clone(&src.update), check, url),
    )
    .await
    {
        warn!("the release index did not answer in time: planning from the index already held");
    }
}

/// Counts the pre-plan refreshes (tests).
#[cfg(test)]
pub(crate) static REFRESH_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// A node that is not the primary carries no record in its heartbeat.
fn stop_carrying(c: &Cluster) {
    if c.local_state().update.rollout.is_some() {
        c.set_update(|u| u.rollout = None);
    }
}

/// REQ: CLU-902, OPS-004 (ADR-1125 point 31) — the primary's answer to a forwarded "check now".
async fn answer_check(src: &Arc<crate::http::Sources>, req: &Request) -> Result<Value, Refused> {
    check_by(&req.by)?;
    if req.proof.is_some() {
        return Err(Refused::new(
            400,
            "bad_request",
            None,
            "a check request carries no proof",
        ));
    }
    let primary_here = src
        .cluster
        .as_ref()
        .is_some_and(|c| matches!(c.role().0, Role::Primary));
    if !primary_here {
        return Err(Refused::new(
            503,
            "primary_unreachable",
            None,
            "this node is not the primary",
        ));
    }
    let (check, url) = {
        let c = src.config.load();
        (
            c.updates.check,
            c.updates.index_url.as_ref().map(ToString::to_string),
        )
    };
    // REQ: OPS-004 (ADR-1125 point 31) — with checks off here the replica is told so (it shows
    // it), rather than getting no summary and no reason.
    if !check {
        return Ok(json!({
            "ok": true,
            "latest": null,
            "error": "update checks are off on the primary ([updates] check = false)",
        }));
    }
    let status = crate::updates::check_now(Arc::clone(&src.update), check, url).await;
    let latest = crate::updates::latest_summary().map(|m| LatestView::of_msg(&m));
    Ok(json!({"ok": true, "latest": latest, "error": status.error}))
}

/// REQ: CLU-902, API-910 (ADR-1124 point 11) — a request forwarded from another node: performed on
/// this node only if it is the primary, with the proof checked here. The entry node is the stream's
/// peer (its certificate), never the body's word.
pub(crate) async fn handle(
    src: Arc<crate::http::Sources>,
    peer: String,
    body: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let answer = if body.len() > REQUEST_MAX {
        Err(Refused::new(
            400,
            "bad_request",
            None,
            "the request is too large",
        ))
    } else {
        match serde_json::from_slice::<Request>(&body) {
            // REQ: API-910 (ADR-1125 point 23k) — a fixed text: serde's error can quote a value of
            // the body, and the body may carry a password.
            Err(_) => Err(Refused::new(
                400,
                "bad_request",
                None,
                "the request does not parse",
            )),
            // REQ: API-910 (T43.6, ADR-1124 point 18) — an OIDC proof flow's begin, return or code:
            // the flow lives only in this node's memory, and only while it is the primary.
            Ok(req) if req.op.is_oidc() => {
                crate::update_oidc::answer(Arc::clone(&src), Entry::forwarded(&peer), req).await
            }
            // REQ: CLU-902, OPS-004 (ADR-1125 point 31) — "check now" from a replica: this primary
            // reads the index itself, within the limit every caller shares, and answers with what
            // it verified. Only the primary holding its lease answers (a replica's index is not
            // the cluster's).
            Ok(req) if matches!(req.op, Op::Check) => answer_check(&src, &req).await,
            Ok(req) => {
                // REQ: CLU-902 (ADR-1125 point 31) — a plan is made from an index read within the
                // last minute (the primary reads it first when it is older).
                if matches!(req.op, Op::Plan)
                    && src
                        .cluster
                        .as_ref()
                        .is_some_and(|c| matches!(c.role().0, Role::Primary))
                {
                    refresh_index(&src).await;
                }
                let s = Arc::clone(&src);
                tokio::task::spawn_blocking(move || {
                    let entry = Entry::forwarded(&peer);
                    if matches!(req.op, Op::Plan) {
                        // REQ: CLU-902 (ADR-1125 point 21k) — counted before the world is read.
                        let allowed = PLANS
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .get_or_insert_with(PlanLimit::default)
                            .allow(&entry.node, crate::maintenance::now_ms());
                        return answer_plan(|| world_now(&s), target_now, &req, allowed)
                            .map(|p| json!({"ok": true, "plan": p}));
                    }
                    let w = world_now(&s);
                    let t = target_now();
                    perform_kind(&hub(&s), &s, &w, t.as_ref(), &entry, &req, verifier()).map(
                        |(r, proof)| {
                            json!({
                                "ok": true,
                                "rollout": r.id,
                                "state": r.state,
                                "view": crate::update_api::rollout_info(&r),
                                "proof": proof,
                                "primary": w.me,
                            })
                        },
                    )
                })
                .await
                .map_err(|e| format!("update rollout worker failed: {e}"))?
            }
        }
    };
    let v = match answer {
        Ok(v) => v,
        Err(r) => json!({"ok": false, "refused": r}),
    };
    serde_json::to_vec(&v).map_err(|e| e.to_string())
}

/// REQ: CLU-902 (ADR-1124 points 11 and 18, ADR-1125 point 21f) — the member an entry node sends an
/// administrator's proof to: the member it knows as primary by T43.4's rule (one connected, up,
/// eligible, non-witness, non-ephemeral member announcing `primary` at the highest epoch it has
/// seen), and not an emergency primary. None, two, or an emergency primary: `primary_unreachable`,
/// and the proof leaves this node for no one.
pub(crate) fn forward_target(
    snap: &crate::update_node::order::Snapshot,
) -> Result<String, Refused> {
    let unreachable = |why: &str| Refused::new(503, "primary_unreachable", Some(why), why);
    // REQ: CLU-902 (ADR-1125 point 21f) — as for an order (`sender_record`): a node that is itself
    // primary (without its lease) or an emergency primary sends a proof to no peer; a peer
    // announcing `primary` at the same epoch would otherwise be the only announcer counted, as
    // `known_primary` leaves this node out.
    if matches!(snap.role, Role::Primary | Role::Emergency) {
        return Err(unreachable("primary_here"));
    }
    let p = crate::update_node::order::known_primary(snap).map_err(|r| match r {
        crate::update_node::order::Reason::TwoPrimaries => unreachable("two_primaries"),
        _ => unreachable("no_primary"),
    })?;
    if crate::update_node::order::emergency(snap, p) {
        return Err(unreachable("emergency_primary"));
    }
    Ok(p.node_id.clone())
}

/// REQ: CLU-902 (ADR-1124 point 11) — an entry node's request, sent to the primary with the proof
/// (T43.6's routes call it on a replica), only to the member [`forward_target`] names.
pub(crate) async fn forward(
    src: Arc<crate::http::Sources>,
    cluster: Arc<Cluster>,
    req: &Request,
) -> Result<Value, Refused> {
    let unreachable = |e: String| Refused::new(503, "primary_unreachable", None, e);
    // The snapshot reads the registry and the identity from disk: off the async workers.
    let snap = {
        let c = Arc::clone(&cluster);
        tokio::task::spawn_blocking(move || crate::update_node::order::snapshot(&src, &c))
            .await
            .map_err(|e| unreachable(e.to_string()))?
    };
    let primary = forward_target(&snap)?;
    let body = serde_json::to_vec(req).map_err(|e| unreachable(e.to_string()))?;
    let bytes = cluster
        .call(&primary, KIND, body, Duration::from_secs(30))
        .await
        .map_err(unreachable)?;
    serde_json::from_slice(&bytes).map_err(|e| unreachable(e.to_string()))
}

/// REQ: CLU-902 (ADR-1124 point 11, ADR-1125 point 21k) — on a replica: the primary's plan, asked
/// over `update.rollout` with no proof (T43.6's `POST /api/v1/updates/plan` there calls it, never
/// [`plan_now`], whose ID the primary would not take). The primary's refusal comes back as it gave
/// it.
pub(crate) async fn forward_plan(
    src: Arc<crate::http::Sources>,
    cluster: Arc<Cluster>,
    by: &str,
) -> Result<PlanView, Refused> {
    let req = Request {
        op: Op::Plan,
        by: by.to_owned(),
        proof: None,
    };
    plan_answer(&forward(src, cluster, &req).await?)
}

/// REQ: CLU-902, OPS-004 (ADR-1125 point 31) — on a replica: "check now" sent to the primary, which
/// reads the index itself. The summary it answers (none when it holds no verified index) and the
/// error of a failed check; a refusal (an older primary does not know the operation) is the
/// caller's cue to check for itself.
pub(crate) async fn forward_check(
    src: Arc<crate::http::Sources>,
    cluster: Arc<Cluster>,
    primary: &str,
) -> Result<(Option<LatestView>, Option<String>), Refused> {
    let req = Request {
        op: Op::Check,
        by: "check".to_owned(),
        proof: None,
    };
    let v = forward(src, cluster, &req).await?;
    let bad = |e: &str| Refused::new(503, "primary_unreachable", None, e);
    if v.get("ok").and_then(Value::as_bool) != Some(true) {
        let r = v
            .get("refused")
            .cloned()
            .and_then(|r| serde_json::from_value::<Refused>(r).ok())
            .ok_or_else(|| bad("the primary's answer does not parse"))?;
        return Err(r);
    }
    let latest: Option<LatestView> = v
        .get("latest")
        .filter(|l| !l.is_null())
        .map(|l| {
            serde_json::from_value::<LatestView>(l.clone())
                .map_err(|_| bad("the primary's answer does not parse"))
        })
        .transpose()?
        .map(|mut l| {
            l.notes_url = https_only(&l.notes_url);
            l
        });
    if let Some(l) = &latest {
        remember_latest(primary, l.clone());
    }
    let error = v.get("error").and_then(Value::as_str).map(str::to_owned);
    Ok((latest, error))
}

/// The primary's answer to a forwarded plan: the plan, or its refusal.
pub(crate) fn plan_answer(v: &Value) -> Result<PlanView, Refused> {
    let bad = |e: String| Refused::new(503, "primary_unreachable", None, e);
    if v.get("ok").and_then(Value::as_bool) == Some(true) {
        let p = v
            .get("plan")
            .cloned()
            .ok_or_else(|| bad("the primary's answer has no plan".into()))?;
        return serde_json::from_value(p).map_err(|e| bad(e.to_string()));
    }
    let r = v
        .get("refused")
        .cloned()
        .ok_or_else(|| bad("the primary's answer does not parse".into()))?;
    Err(serde_json::from_value(r).map_err(|e| bad(e.to_string()))?)
}
