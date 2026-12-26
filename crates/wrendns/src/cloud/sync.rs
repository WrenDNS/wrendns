// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-902 (T36.5, `spec/14` §4.4, ADR-1120 points 3 and 5) — primary/member replication
//! of `cloud_binding` over the mTLS cluster channel, outside the configuration manifest.
//!
//! * The primary is the single writer of `cloud_binding`. Every commit bumps `(epoch, seq)`,
//!   persists `<data_dir>/cloud/binding.json` atomically, updates the heartbeat head (tag 51),
//!   writes an audit record on the primary, and pushes the whole `BindingFile` to every reachable
//!   full member (`cloud.binding.push`).
//! * Full members keep the highest `(epoch, seq)` received from their current primary. When a
//!   member connects (or reconnects), the primary pushes the current copy; if a member's
//!   heartbeat view of the primary's `cloud_binding_head` is ahead of its local `binding.json`,
//!   the member pulls via `cloud.binding.fetch`.
//! * A confirmed member that completes a Move slug (`move_applied`) reports it to the primary via
//!   `cloud.binding.slug_moved`; the primary records `UnlinkMarker { reason: SlugMoved }` (allowed
//!   on an emergency primary too, ADR-1120 point 5) and pushes the updated binding.
//! * Ephemeral resolver pods and witnesses never hold or receive `cloud_binding`.
//! * Nothing here touches the DNS hot path (CLU-004); disk and registry I/O runs on blocking
//!   threads.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tracing::{debug, info, warn};
use wrendns_api::auth::Actor;
use wrendns_cluster::gate::{self, Feature};
use wrendns_cluster::net::{CloudBindingHead, Cluster, Member, NotPrimary};
use wrendns_cluster::node::Role;
use wrendns_cluster::wire::{CLOUD_BINDING_FETCH, CLOUD_BINDING_PUSH, CLOUD_BINDING_SLUG_MOVED};

use super::binding::{
    BindingFile, BindingStore, CloudState, UnlinkMarker, UnlinkReason, hex_id, slug_syntax_ok,
};
use super::identity::{Identity, NodeKind};
use crate::http::Sources;

/// Per-RPC deadline for `cloud_binding` replication calls.
const RPC_DEADLINE: Duration = Duration::from_secs(10);
/// How often the replication loop checks heartbeat heads and newly connected members.
const TICK: Duration = Duration::from_secs(5);
/// Initial backoff after a failed catch-up fetch.
const BACKOFF_MIN: Duration = Duration::from_secs(5);
/// Maximum backoff after repeated failed catch-up fetches.
const BACKOFF_MAX: Duration = Duration::from_secs(300);
/// Largest JSON body accepted on a `cloud_binding` RPC (a valid `BindingFile` is a few KiB).
const MAX_BODY_BYTES: usize = 256 * 1024;

/// Serialises primary read-modify-write commits to `binding.json` inside this process.
static COMMIT_LOCK: Mutex<()> = Mutex::new(());

fn commit_lock() -> std::sync::MutexGuard<'static, ()> {
    COMMIT_LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PushReq {
    binding: BindingFile,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PushAns {
    stored: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FetchAns {
    primary_epoch: u64,
    binding: Option<BindingFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SlugMovedReq {
    tenant_id: String,
    slug: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SlugMovedAns {
    binding: BindingFile,
}

/// Metadata for a primary `cloud_binding` commit (audit attribution and emergency-primary rule).
#[derive(Debug, Clone)]
pub(crate) struct CommitMeta {
    pub(crate) actor: Actor,
    pub(crate) action: &'static str,
    pub(crate) detail: serde_json::Value,
    /// `false` for linking (refused on an emergency primary); `true` for removals, cloud answers,
    /// unlink, and `slug_moved` (ADR-1120 point 5).
    pub(crate) allow_emergency: bool,
}

/// Per-node state of the `cloud_binding` replication loop.
#[derive(Debug, Default)]
pub(crate) struct Progress {
    /// Head last pushed to each reachable full member while this node leads.
    pushed: HashMap<String, CloudBindingHead>,
    failures: u32,
    next_try: Option<Instant>,
}

pub(crate) fn identity_of(src: &Sources, cluster: &Cluster) -> Result<Identity, String> {
    let cfg = src.config.load();
    let kind = NodeKind {
        witness: cluster.identity.meta.witness,
        ephemeral: cluster.is_ephemeral(),
    };
    Identity::open(Path::new(cfg.node.data_dir.as_str()), kind).map_err(|e| e.to_string())
}

/// A full member is one the registry lists as neither ephemeral nor witness, and not removed.
/// Reads the registry from disk: call on a blocking thread.
pub(crate) fn is_full_member(cluster: &Cluster, node: &str) -> bool {
    !cluster.is_removed(node)
        && cluster
            .identity
            .registry()
            .iter()
            .any(|n| n.node_id == node && !n.ephemeral && !n.witness)
}

/// The epoch of `peer` if it is the primary of the highest epoch this node knows; `None`
/// otherwise.
pub(crate) fn current_primary_epoch(cluster: &Cluster, peer: &str) -> Option<u64> {
    let members = cluster.members();
    let top = members
        .iter()
        .filter(|m| m.primary)
        .map(|m| m.epoch)
        .max()?;
    members
        .iter()
        .find(|m| m.node_id == peer && m.primary && m.epoch == top)
        .map(|m| m.epoch)
}

/// The reachable primary in the highest epoch this node has heard of.
pub(crate) fn primary_of_highest(cluster: &Cluster) -> Option<Member> {
    let reachable = cluster.reachable_peers();
    cluster
        .members()
        .into_iter()
        .filter(|m| m.primary && reachable.contains(&m.node_id))
        .max_by_key(|m| m.epoch)
}

fn head_of(b: &BindingFile) -> CloudBindingHead {
    CloudBindingHead {
        epoch: b.epoch,
        seq: b.seq,
    }
}

/// REQ: CLD-902 (ADR-1120 point 5) — the fencing epoch under which this node may commit a
/// `cloud_binding` update. Link passes `allow_emergency = false` (refused on an emergency
/// primary); cloud-answer, removal, unlink, and `slug_moved` updates pass `true`.
pub(crate) fn write_epoch(cluster: &Cluster, allow_emergency: bool) -> Result<u64, NotPrimary> {
    match cluster.primary_epoch() {
        Ok(epoch) => Ok(epoch),
        Err(NotPrimary::Emergency) if allow_emergency => {
            let (role, epoch) = cluster.role();
            if matches!(role, Role::Emergency) {
                Ok(epoch)
            } else {
                Err(NotPrimary::Replica)
            }
        }
        Err(e) => Err(e),
    }
}

/// Formats a [`NotPrimary`] error for callers of [`commit_binding`].
pub(crate) fn not_primary_msg(err: NotPrimary, allow_emergency: bool) -> String {
    match err {
        NotPrimary::Replica => "only the primary can change the cluster's cloud binding".to_owned(),
        NotPrimary::Emergency if !allow_emergency => {
            "the cluster's Git-managed primary is down; link once it is back".to_owned()
        }
        NotPrimary::Emergency => {
            "this node is no longer an emergency primary for cloud binding changes".to_owned()
        }
        NotPrimary::NoLease => {
            "this primary's cluster lease has lapsed; retry once a majority renews it".to_owned()
        }
    }
}

/// REQ: CLD-902 (ADR-1120 point 5) — computes the next `(epoch, seq)` stamp for a primary commit.
/// Refuses to commit under a fencing epoch older than the stored copy; `seq` rises on every write.
pub(crate) fn next_stamp(current: Option<&BindingFile>, epoch: u64) -> Result<(u64, u64), String> {
    match current {
        None => Ok((epoch, 1)),
        Some(cur) if epoch < cur.epoch => Err(format!(
            "primary epoch {epoch} is behind stored cloud_binding epoch {}",
            cur.epoch
        )),
        Some(cur) => Ok((epoch, cur.seq.saturating_add(1))),
    }
}

/// REQ: CLD-902 (ADR-1120 point 5) — whether a replica's stored head lags behind the primary's
/// heartbeat head and should pull via `cloud.binding.fetch`.
pub(crate) fn needs_fetch(
    local: Option<CloudBindingHead>,
    primary: Option<CloudBindingHead>,
) -> bool {
    let Some(p) = primary else {
        return false;
    };
    local.is_none_or(|l| p > l)
}

fn backoff(failures: u32) -> Duration {
    let secs = BACKOFF_MIN
        .as_secs()
        .saturating_mul(1u64 << failures.min(6));
    Duration::from_secs(secs).min(BACKOFF_MAX)
}

fn cluster_actor(reason: &str, peer: Option<&str>) -> Actor {
    Actor {
        name: peer.map_or_else(|| "cluster".to_owned(), |p| format!("via {p}")),
        kind: "cluster",
        remote: peer.map(|p| format!("node {p}")),
        reason: Some(reason.to_owned()),
        relay: None,
    }
}

/// REQ: CLD-902 (ADR-1120 point 5) — writes an audit entry for every `cloud_binding` state change.
/// Never records secrets (`BindingFile` holds none).
pub(crate) fn audit_change(
    src: &Sources,
    actor: &Actor,
    action: &str,
    binding: &BindingFile,
    detail: serde_json::Value,
) {
    let Some(auth) = src.auth.get() else {
        return;
    };
    let mut obj = match detail {
        serde_json::Value::Object(map) => map,
        serde_json::Value::Null => serde_json::Map::new(),
        other => {
            let mut map = serde_json::Map::new();
            map.insert("detail".to_owned(), other);
            map
        }
    };
    obj.insert("epoch".to_owned(), serde_json::Value::from(binding.epoch));
    obj.insert("seq".to_owned(), serde_json::Value::from(binding.seq));
    obj.insert(
        "tenantId".to_owned(),
        serde_json::Value::String(binding.state.binding.tenant_id.clone()),
    );
    obj.insert(
        "slug".to_owned(),
        serde_json::Value::String(binding.state.binding.slug.clone()),
    );
    auth.record(
        actor,
        action,
        &binding.state.binding.slug,
        &serde_json::Value::Object(obj),
    );
}

/// REQ: CLD-902 (T36.5, ADR-1120 point 5) — commits a `cloud_binding` change on the primary:
/// checks primary/emergency authority, runs `mutate` under `COMMIT_LOCK`, bumps `(epoch, seq)`,
/// saves `binding.json` atomically, updates the heartbeat head, records an audit entry, and pushes
/// the new `BindingFile` to every reachable full member.
///
/// The store on this node counts: the pushes run in the background, so a slow member holds back
/// neither the caller nor the other members. They may overtake each other: a member takes only a
/// higher `(epoch, seq)` than that of its own `binding.json`, which is on its disk, so an older push
/// changes nothing after a restart either. A member that was away or missed the push gets the
/// newest state without another change, within seconds: the primary pushes to every member whose
/// heartbeat names another head ([`push_lagging_members`]), and the member fetches when the
/// primary's heartbeat names a higher one ([`pull_if_behind`]).
///
/// Returning `Ok(None)` from `mutate` is an idempotent no-op that returns the current stored
/// `BindingFile` without bumping `seq`, re-auditing, or pushing.
pub(crate) async fn commit_binding(
    src: &Arc<Sources>,
    cluster: &Arc<Cluster>,
    meta: CommitMeta,
    mutate: impl FnOnce(Option<&CloudState>) -> Result<Option<CloudState>, String> + Send + 'static,
) -> Result<BindingFile, String> {
    let epoch = write_epoch(cluster, meta.allow_emergency)
        .map_err(|e| not_primary_msg(e, meta.allow_emergency))?;
    let src_bg = Arc::clone(src);
    let cluster_bg = Arc::clone(cluster);
    let log = tracing::dispatcher::get_default(Clone::clone);
    let (file, changed) = tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&log, || {
            commit_local(&src_bg, &cluster_bg, epoch, &meta, mutate)
        })
    })
    .await
    .map_err(|e| format!("cloud binding worker failed: {e}"))??;

    if changed {
        src.oidc_changed.notify_one();
        tokio::spawn(push_to_full_members(Arc::clone(cluster), file.clone()));
    }
    Ok(file)
}

/// Gives the members a state that [`commit_local`] stored, each in a task of its own. Outside a runtime
/// they get it with the next look.
pub(crate) fn push_later(cluster: &Arc<Cluster>, file: &BindingFile) {
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(push_to_full_members(Arc::clone(cluster), file.clone()));
    }
}

/// The part of [`commit_binding`] on this node's disk, for a caller that already is on a blocking
/// thread or holds a lock: whether the state changed. The members get it with the next push.
pub(crate) fn commit_local(
    src: &Sources,
    cluster: &Cluster,
    epoch: u64,
    meta: &CommitMeta,
    mutate: impl FnOnce(Option<&CloudState>) -> Result<Option<CloudState>, String>,
) -> Result<(BindingFile, bool), String> {
    let _guard = commit_lock();
    let id = identity_of(src, cluster)?;
    let current = id.load_binding().map_err(|e| e.to_string())?;
    let Some(next_state) = mutate(current.as_ref().map(|b| &b.state))? else {
        let existing = current.ok_or_else(|| "no stored cloud_binding to keep".to_owned())?;
        return Ok((existing, false));
    };
    let (new_epoch, new_seq) = next_stamp(current.as_ref(), epoch)?;
    let file = BindingFile::new(new_epoch, new_seq, next_state);
    file.validate().map_err(str::to_owned)?;
    match id.save_binding(&file).map_err(|e| e.to_string())? {
        BindingStore::Stored => {}
        BindingStore::Stale => {
            return Err("cloud_binding stamp did not advance over stored copy".to_owned());
        }
    }
    cluster.set_cloud_binding_head(Some(head_of(&file)));
    audit_change(src, &meta.actor, meta.action, &file, meta.detail.clone());
    info!(
        epoch = file.epoch,
        seq = file.seq,
        slug = %file.state.binding.slug,
        action = meta.action,
        "cloud: committed cloud_binding"
    );
    Ok((file, true))
}

/// Lists reachable full members (excluding self) that announce [`Feature::Cloud`].
/// Reads the registry from disk: call on a blocking thread.
fn target_full_members(cluster: &Cluster) -> Vec<Member> {
    let reachable: HashSet<String> = cluster.reachable_peers().into_iter().collect();
    let me = cluster.identity.meta.node_id.as_str();
    let registry = cluster.identity.registry();
    cluster
        .members()
        .into_iter()
        .filter(|m| {
            m.node_id != me
                && reachable.contains(&m.node_id)
                && !cluster.is_removed(&m.node_id)
                && gate::knows(&m.features, Feature::Cloud)
                && registry
                    .iter()
                    .any(|n| n.node_id == m.node_id && !n.ephemeral && !n.witness)
        })
        .collect()
}

/// Pushes `file` to every reachable full member announcing `cloud`. Best-effort: members that do
/// not answer will catch up on their next heartbeat check via `cloud.binding.fetch`.
async fn push_to_full_members(cluster: Arc<Cluster>, file: BindingFile) {
    let (epoch, seq) = (file.epoch, file.seq);
    let Ok(body) = serde_json::to_vec(&PushReq { binding: file }) else {
        return;
    };
    let c = Arc::clone(&cluster);
    let Ok(targets) = tokio::task::spawn_blocking(move || target_full_members(&c)).await else {
        return;
    };
    for member in targets {
        let (cluster, body) = (Arc::clone(&cluster), body.clone());
        tokio::spawn(async move {
            if let Err(why) = push_bytes(&cluster, &member.node_id, body).await {
                debug!(
                    peer = %member.node_id,
                    epoch,
                    seq,
                    "cloud: binding push failed (member will catch up via fetch): {why}"
                );
            }
        });
    }
}

async fn push_bytes(cluster: &Cluster, peer: &str, body: Vec<u8>) -> Result<bool, String> {
    let raw = cluster
        .call(peer, CLOUD_BINDING_PUSH, body, RPC_DEADLINE)
        .await?;
    let ans: PushAns =
        serde_json::from_slice(&raw).map_err(|_| "bad cloud.binding.push answer".to_owned())?;
    Ok(ans.stored)
}

/// REQ: CLD-902 (T36.5, ADR-1120 point 5) — member handler for `cloud.binding.push`. Accepts a
/// validated `BindingFile` only from the current primary, refuses witnesses and ephemeral pods,
/// stores atomically if `(epoch, seq)` is newer, updates the heartbeat head, and audits.
pub(crate) async fn answer_push(
    src: Arc<Sources>,
    cluster: Arc<Cluster>,
    peer: String,
    body: Vec<u8>,
) -> Result<Vec<u8>, String> {
    if body.len() > MAX_BODY_BYTES {
        return Err("cloud.binding.push body too large".to_owned());
    }
    let req: PushReq =
        serde_json::from_slice(&body).map_err(|_| "bad cloud.binding.push request".to_owned())?;
    req.binding.validate().map_err(str::to_owned)?;
    let src_after = Arc::clone(&src);
    let cluster_after = Arc::clone(&cluster);
    let binding_after = req.binding.clone();
    let log = tracing::dispatcher::get_default(Clone::clone);
    let (stored, reply) = tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&log, || {
            if cluster.is_primary() {
                return Err("the primary does not accept pushed cloud bindings".to_owned());
            }
            let Some(peer_epoch) = current_primary_epoch(&cluster, &peer) else {
                return Err("only the current primary can push cloud_binding".to_owned());
            };
            if peer_epoch > 0 && req.binding.epoch > peer_epoch {
                return Err("pushed cloud_binding epoch exceeds the primary's epoch".to_owned());
            }
            let id = identity_of(&src, &cluster)?;
            let outcome = id.save_binding(&req.binding).map_err(|e| e.to_string())?;
            let stored = matches!(outcome, BindingStore::Stored);
            let head = if stored {
                Some(head_of(&req.binding))
            } else {
                id.load_binding().ok().flatten().as_ref().map(head_of)
            };
            cluster.set_cloud_binding_head(head);
            if stored {
                src.oidc_changed.notify_one();
                let actor = cluster_actor("pushed from primary", Some(&peer));
                audit_change(
                    &src,
                    &actor,
                    "cloud.binding.applied",
                    &req.binding,
                    serde_json::json!({ "peer": peer, "via": "push" }),
                );
                info!(
                    peer = %peer,
                    epoch = req.binding.epoch,
                    seq = req.binding.seq,
                    "cloud: stored pushed cloud_binding from primary"
                );
            }
            let raw = serde_json::to_vec(&PushAns { stored }).map_err(|e| e.to_string())?;
            Ok((stored, raw))
        })
    })
    .await
    .map_err(|e| format!("cloud binding push worker failed: {e}"))??;
    if stored {
        super::cluster_ops::handle_binding_applied(&src_after, &cluster_after, &binding_after)
            .await;
    }
    Ok(reply)
}

/// REQ: CLD-902 (T36.5, ADR-1120 point 5) — primary handler for `cloud.binding.fetch`. Answers
/// only full members (refusing witnesses, ephemeral pods, and removed nodes) with the primary's
/// stored `BindingFile`, if any.
pub(crate) async fn answer_fetch(
    src: Arc<Sources>,
    cluster: Arc<Cluster>,
    peer: String,
    body: Vec<u8>,
) -> Result<Vec<u8>, String> {
    if body.len() > MAX_BODY_BYTES {
        return Err("cloud.binding.fetch body too large".to_owned());
    }
    let log = tracing::dispatcher::get_default(Clone::clone);
    tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&log, || {
            if !cluster.is_primary() {
                return Err("only the primary answers cloud.binding.fetch".to_owned());
            }
            if !is_full_member(&cluster, &peer) {
                return Err("only a full member can fetch cloud_binding".to_owned());
            }
            let id = identity_of(&src, &cluster)?;
            let binding = id.load_binding().map_err(|e| e.to_string())?;
            let ans = FetchAns {
                primary_epoch: cluster.role().1,
                binding,
            };
            serde_json::to_vec(&ans).map_err(|e| e.to_string())
        })
    })
    .await
    .map_err(|e| format!("cloud binding fetch worker failed: {e}"))?
}

/// REQ: CLD-902 (T36.5, ADR-1120 point 5) — primary handler for `cloud.binding.slug_moved`.
/// A confirmed full member sends this after receiving `move_applied` from the broker; the primary
/// (including an emergency primary) records `UnlinkMarker { reason: SlugMoved }`, audits the
/// change, and pushes the updated binding to all full members.
pub(crate) async fn answer_slug_moved(
    src: Arc<Sources>,
    cluster: Arc<Cluster>,
    peer: String,
    body: Vec<u8>,
) -> Result<Vec<u8>, String> {
    if body.len() > MAX_BODY_BYTES {
        return Err("cloud.binding.slug_moved body too large".to_owned());
    }
    let req: SlugMovedReq = serde_json::from_slice(&body)
        .map_err(|_| "bad cloud.binding.slug_moved request".to_owned())?;
    if !hex_id(&req.tenant_id, 32) || !slug_syntax_ok(&req.slug) {
        return Err("malformed tenant_id or slug in cloud.binding.slug_moved".to_owned());
    }
    let c_check = Arc::clone(&cluster);
    let peer_check = peer.clone();
    let allowed = tokio::task::spawn_blocking(move || is_full_member(&c_check, &peer_check))
        .await
        .map_err(|e| format!("cloud binding worker failed: {e}"))?;
    if !allowed {
        return Err("only a full member can report slug_moved".to_owned());
    }
    let meta = CommitMeta {
        actor: cluster_actor("slug moved confirmed by member", Some(&peer)),
        action: "cloud.binding.slug_moved",
        detail: serde_json::json!({ "peer": peer, "reason": "slug_moved" }),
        allow_emergency: true,
    };
    let tenant_id = req.tenant_id;
    let slug = req.slug;
    let binding = commit_binding(&src, &cluster, meta, move |cur| {
        let cur = cur.ok_or_else(|| "cluster is not linked to WrenDNS Cloud".to_owned())?;
        if cur.binding.tenant_id != tenant_id || cur.binding.slug != slug {
            return Err("slug_moved does not match the cluster's current cloud binding".to_owned());
        }
        if cur.unlink
            == Some(UnlinkMarker {
                reason: UnlinkReason::SlugMoved,
            })
        {
            return Ok(None);
        }
        let mut next = cur.clone();
        next.unlink = Some(UnlinkMarker {
            reason: UnlinkReason::SlugMoved,
        });
        Ok(Some(next))
    })
    .await?;
    serde_json::to_vec(&SlugMovedAns { binding }).map_err(|e| e.to_string())
}

/// REQ: CLD-902 (T36.5, ADR-1120 point 5) — replica helper to deliver a confirmed `move_applied`
/// to the current primary via `cloud.binding.slug_moved` and store the returned binding copy.
#[allow(dead_code)] // called by the MoveSlugConfirm flow in the next T36.5 step
pub(crate) async fn report_slug_moved(
    src: &Arc<Sources>,
    cluster: &Arc<Cluster>,
    tenant_id: &str,
    slug: &str,
) -> Result<BindingFile, String> {
    let primary = primary_of_highest(cluster)
        .ok_or_else(|| "no reachable primary to record slug_moved".to_owned())?;
    let body = serde_json::to_vec(&SlugMovedReq {
        tenant_id: tenant_id.to_owned(),
        slug: slug.to_owned(),
    })
    .map_err(|e| e.to_string())?;
    let raw = cluster
        .call(
            &primary.node_id,
            CLOUD_BINDING_SLUG_MOVED,
            body,
            RPC_DEADLINE,
        )
        .await?;
    let ans: SlugMovedAns = serde_json::from_slice(&raw)
        .map_err(|_| "bad cloud.binding.slug_moved answer".to_owned())?;
    ans.binding.validate().map_err(str::to_owned)?;
    let src_bg = Arc::clone(src);
    let cluster_bg = Arc::clone(cluster);
    let binding = ans.binding.clone();
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let id = identity_of(&src_bg, &cluster_bg)?;
        let _ = id.save_binding(&binding).map_err(|e| e.to_string())?;
        let head = id.load_binding().ok().flatten().as_ref().map(head_of);
        cluster_bg.set_cloud_binding_head(head);
        Ok(())
    })
    .await
    .map_err(|e| format!("cloud binding worker failed: {e}"))??;
    Ok(ans.binding)
}

/// Pulls the current `cloud_binding` from `primary` and stores it if newer than the local copy.
async fn fetch_from_primary(
    src: &Arc<Sources>,
    cluster: &Arc<Cluster>,
    primary: &Member,
) -> Result<(), String> {
    let raw = cluster
        .call(
            &primary.node_id,
            CLOUD_BINDING_FETCH,
            Vec::new(),
            RPC_DEADLINE,
        )
        .await
        .map_err(|e| {
            if e.contains("unknown call") {
                "the primary is too old to replicate cloud_binding".to_owned()
            } else {
                e
            }
        })?;
    if raw.len() > MAX_BODY_BYTES {
        return Err("cloud.binding.fetch answer too large".to_owned());
    }
    let ans: FetchAns =
        serde_json::from_slice(&raw).map_err(|_| "bad cloud.binding.fetch answer".to_owned())?;
    let Some(binding) = ans.binding else {
        return Ok(());
    };
    binding.validate().map_err(str::to_owned)?;
    // Fence against the authenticated heartbeat epoch: reject a stale or mismatched epoch answer.
    if primary.epoch > 0 && ans.primary_epoch != primary.epoch {
        return Err("fetched cloud_binding primary epoch does not match heartbeat".to_owned());
    }
    if primary.epoch > 0 && binding.epoch > primary.epoch {
        return Err("fetched cloud_binding epoch exceeds the primary's epoch".to_owned());
    }
    let src_bg = Arc::clone(src);
    let cluster_bg = Arc::clone(cluster);
    let peer = primary.node_id.clone();
    let binding_after = binding.clone();
    let log = tracing::dispatcher::get_default(Clone::clone);
    let stored = tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&log, || {
            let id = identity_of(&src_bg, &cluster_bg)?;
            let outcome = id.save_binding(&binding).map_err(|e| e.to_string())?;
            let stored = matches!(outcome, BindingStore::Stored);
            let head = if stored {
                Some(head_of(&binding))
            } else {
                id.load_binding().ok().flatten().as_ref().map(head_of)
            };
            cluster_bg.set_cloud_binding_head(head);
            if stored {
                src_bg.oidc_changed.notify_one();
                let actor = cluster_actor("fetched from primary", Some(&peer));
                audit_change(
                    &src_bg,
                    &actor,
                    "cloud.binding.applied",
                    &binding,
                    serde_json::json!({ "peer": peer, "via": "fetch" }),
                );
                info!(
                    peer = %peer,
                    epoch = binding.epoch,
                    seq = binding.seq,
                    "cloud: caught up cloud_binding from primary"
                );
            }
            Ok::<_, String>(stored)
        })
    })
    .await
    .map_err(|e| format!("cloud binding fetch worker failed: {e}"))??;
    if stored {
        super::cluster_ops::handle_binding_applied(src, cluster, &binding_after).await;
    }
    Ok(())
}

/// Primary tick: pushes the stored `cloud_binding` to any newly connected or lagging full member.
async fn push_lagging_members(
    cluster: &Arc<Cluster>,
    local_binding: Option<BindingFile>,
    st: &mut Progress,
) {
    st.failures = 0;
    st.next_try = None;
    let Some(binding) = local_binding else {
        st.pushed.clear();
        return;
    };
    let head = head_of(&binding);
    let c = Arc::clone(cluster);
    let Ok(targets) = tokio::task::spawn_blocking(move || target_full_members(&c)).await else {
        return;
    };
    let live: HashSet<String> = targets.iter().map(|m| m.node_id.clone()).collect();
    st.pushed.retain(|id, _| live.contains(id));
    let Ok(body) = serde_json::to_vec(&PushReq { binding }) else {
        return;
    };
    for member in targets {
        let at_head = member.cloud_binding_head == Some(head)
            || st.pushed.get(&member.node_id) == Some(&head);
        if at_head {
            st.pushed.insert(member.node_id, head);
            continue;
        }
        match push_bytes(cluster, &member.node_id, body.clone()).await {
            Ok(stored) => {
                debug!(
                    peer = %member.node_id,
                    epoch = head.epoch,
                    seq = head.seq,
                    stored,
                    "cloud: connect/catch-up push completed"
                );
                st.pushed.insert(member.node_id, head);
            }
            Err(why) => {
                debug!(
                    peer = %member.node_id,
                    "cloud: connect/catch-up push failed: {why}"
                );
            }
        }
    }
}

/// Replica tick: compares the primary's heartbeat head against `local_head` and pulls if behind.
async fn pull_if_behind(
    src: &Arc<Sources>,
    cluster: &Arc<Cluster>,
    local_head: Option<CloudBindingHead>,
    st: &mut Progress,
) {
    st.pushed.clear();
    if st.next_try.is_some_and(|t| Instant::now() < t) {
        return;
    }
    let Some(primary) = primary_of_highest(cluster) else {
        return;
    };
    if !needs_fetch(local_head, primary.cloud_binding_head) {
        st.failures = 0;
        st.next_try = None;
        return;
    }
    match fetch_from_primary(src, cluster, &primary).await {
        Ok(()) => {
            st.failures = 0;
            st.next_try = None;
        }
        Err(why) => {
            st.failures = st.failures.saturating_add(1);
            let wait = backoff(st.failures);
            st.next_try = Some(Instant::now() + wait);
            warn!(
                primary = %primary.node_id,
                retry_secs = wait.as_secs(),
                "cloud: binding fetch failed: {why}"
            );
        }
    }
}

/// Runs one replication pass: publishes the local heartbeat head, pushes to newly connected or
/// lagging full members when leading, or pulls from the primary when lagging as a replica.
pub(crate) async fn run_once(src: &Arc<Sources>, cluster: &Arc<Cluster>, st: &mut Progress) {
    let src_bg = Arc::clone(src);
    let cluster_bg = Arc::clone(cluster);
    let loaded = tokio::task::spawn_blocking(move || {
        let Ok(id) = identity_of(&src_bg, &cluster_bg) else {
            return Ok(None);
        };
        id.load_binding().map(Some).map_err(|e| e.to_string())
    })
    .await;
    let local_binding = match loaded {
        Ok(Ok(Some(binding))) => binding,
        Ok(Ok(None)) => return,
        Ok(Err(why)) => {
            warn!("cloud: stored binding.json unreadable; skipping sync tick: {why}");
            return;
        }
        Err(e) => {
            warn!("cloud: binding loader failed: {e}");
            return;
        }
    };
    let local_head = local_binding.as_ref().map(head_of);
    cluster.set_cloud_binding_head(local_head);

    if cluster.is_primary() {
        // Boxed: the cloud state in them makes these futures large.
        Box::pin(push_lagging_members(cluster, local_binding, st)).await;
    } else {
        Box::pin(pull_if_behind(src, cluster, local_head, st)).await;
        Box::pin(super::cluster_ops::drive_member_background(src, cluster)).await;
    }
}

/// Spawns the background `cloud_binding` replication loop for a clustered full member.
pub(crate) fn spawn(src: Arc<Sources>, mut stop: watch::Receiver<bool>) {
    let Some(cluster) = src.cluster.clone() else {
        return;
    };
    if cluster.identity.meta.witness || cluster.is_ephemeral() {
        return;
    }
    tokio::spawn(async move {
        let mut st = Progress::default();
        loop {
            run_once(&src, &cluster, &mut st).await;
            tokio::select! {
                _ = stop.changed() => return,
                () = tokio::time::sleep(TICK) => {}
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud::binding::LinkBinding;

    fn sample_state() -> CloudState {
        CloudState {
            binding: LinkBinding {
                tenant_id: "101112131415161718191a1b1c1d1e1f".into(),
                slug: "example".into(),
                suffix: "wrendns.net".into(),
                tunnel_host: "tunnel.wrendns.net".into(),
                issuer_url: "https://issuer.example/".into(),
            },
            portal_base: None,
            linked_at: 1_800_000_000,
            linked_by: "fedcba9876543210".into(),
            needs_new_key: vec![],
            removals: vec![],
            names_seq: 0,
            names_result: None,
            unlink: None,
            key_statements: Vec::new(),
            cluster_key: None,
            device_keys: None,
            view: None,
        }
    }

    // REQ: CLD-902 (ADR-1120 point 5) — stamp progression refuses stale epochs and rises on every
    // write; heartbeat head comparison pulls iff the primary's `(epoch, seq)` is strictly newer.
    #[test]
    fn cld_902_stamp_progression_and_heartbeat_head_comparison() {
        assert_eq!(next_stamp(None, 4).unwrap(), (4, 1));
        let cur = BindingFile::new(4, 7, sample_state());
        assert_eq!(next_stamp(Some(&cur), 4).unwrap(), (4, 8));
        assert_eq!(next_stamp(Some(&cur), 5).unwrap(), (5, 8));
        assert!(next_stamp(Some(&cur), 3).is_err());

        let h = |epoch, seq| Some(CloudBindingHead { epoch, seq });
        assert!(!needs_fetch(None, None));
        assert!(needs_fetch(None, h(1, 1)));
        assert!(!needs_fetch(h(2, 5), None));
        assert!(!needs_fetch(h(2, 5), h(2, 5)));
        assert!(!needs_fetch(h(2, 5), h(2, 4)));
        assert!(!needs_fetch(h(3, 1), h(2, 99)));
        assert!(needs_fetch(h(2, 5), h(2, 6)));
        assert!(needs_fetch(h(2, 5), h(3, 1)));
    }
}
