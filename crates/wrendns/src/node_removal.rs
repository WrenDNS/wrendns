//! REQ: CLU-001 (ADR-155, GitHub issue #5) — removing a node from the cluster. The primary does it
//! ([`remove`]); a replica's request reaches it over the cluster channel ([`send`], answered by
//! [`handle`], which audits it with the user and the entry node).

use std::sync::Arc;
use std::time::Duration;

use wrendns_api::NodeRemoveWrite;
use wrendns_api::cluster_nodes_api::unknown;
use wrendns_api::model::NodeRemoval;
use wrendns_api::problem::{Code, Problem};
use wrendns_cluster::net::Cluster;
use wrendns_cluster::removal::{Removal, RemoveError};

/// The RPC for a replica's removal request; its body is a JSON [`NodeRemoveWrite`].
pub(crate) const KIND: &str = "cluster.remove";
const DEADLINE: Duration = Duration::from_secs(15);

fn problem(e: RemoveError, node: &str) -> Problem {
    match e {
        RemoveError::NotPrimary => Problem::new(Code::Conflict, "this node isn't the primary any more")
            .hint("Retry: the entry node asks the current primary."),
        RemoveError::Unknown => unknown(node),
        RemoveError::IsSelf => Problem::new(
            Code::NodeIsPrimary,
            format!("`{node}` is the primary, which keeps the member list and can't remove itself"),
        )
        .hint("Promote another node first (the Cluster page, or automatic failover), then remove this one from the new primary."),
        RemoveError::Up => Problem::new(Code::NodeIsUp, format!("`{node}` is up"))
            .hint("Stop it first. To cut it off anyway, repeat with force=true (the Cluster page asks): its connection is closed and the cluster refuses it afterwards."),
        RemoveError::Store(e) => Problem::internal(format!("can't store the member list: {e}")),
    }
}

fn model(r: Removal) -> NodeRemoval {
    NodeRemoval {
        node_id: r.node_id,
        site: r.site,
        up: r.up,
        eligible: r.eligible,
        witness: r.witness,
        ephemeral: r.ephemeral,
        held_cluster_key: r.held_cluster_key,
        voters_after: u32::try_from(r.voters_after).unwrap_or(u32::MAX),
        automatic_failover_after: r.automatic_failover_after,
        removed: r.removed,
        notes: r.notes,
    }
}

/// On the primary: removes (or, with `dry_run`, checks) `w.node`. A primary that holds no lease
/// under automatic failover publishes nothing (ADR-056), and a removal travels in the next
/// version, so it waits too.
///
/// REQ: CLU-903 (T51.6 AC3; ADR-155 amendment, ADR-1132 point 14) — when DHCP is active and
/// `w.node` is in the DHCP serving set, DHCP removal runs FIRST and waits for the removed node's
/// acknowledgement (or requires the admin-only `dhcp.member.remove_statement` action first).
pub(crate) async fn remove(
    src: Option<Arc<crate::http::Sources>>,
    cluster: Arc<Cluster>,
    w: NodeRemoveWrite,
) -> Result<NodeRemoval, Problem> {
    if !w.dry_run && !cluster.may_publish() {
        return Err(Problem::unavailable(
            "this primary can't reach a majority of voters, so it isn't taking changes",
        )
        .hint("DNS keeps answering. Changes resume when a majority of voters is reachable again; see the Cluster page."));
    }
    if w.dry_run {
        let target = w.node.clone();
        let mut plan = tokio::task::spawn_blocking(move || {
            cluster
                .remove_member(&w.node, w.force, true, &w.by)
                .map(model)
                .map_err(|e| problem(e, &w.node))
        })
        .await
        .unwrap_or_else(|e| Err(Problem::internal(format!("request worker failed: {e}"))))?;
        let dhcp_rt = crate::dhcp::runtime::global();
        if dhcp_rt.is_running() {
            let snap = dhcp_rt.cluster_snapshot();
            let in_set = snap
                .response
                .record
                .as_ref()
                .is_some_and(|r| r.set.iter().any(|id| id == &target));
            if in_set {
                let note = if plan.up {
                    "DHCP: removing this node first waits for its acknowledgement of the updated serving record; it leaves the DHCP serving set before cluster removal completes."
                } else {
                    "DHCP: this node is in the DHCP serving set and unreachable, so ordinary removal will be refused; remove it by statement (DHCP) first (starts Wl), then remove it from the cluster."
                };
                plan.notes.push(note.to_owned());
            }
        }
        return Ok(plan);
    }

    // ADR-155 amendment: run the DHCP serving-set removal first and wait for acknowledgement.
    crate::dhcp::runtime::global()
        .request_member_removal(w.node.clone(), Duration::from_secs(5))
        .await
        .map_err(|why| {
            Problem::new(Code::Conflict, why).hint(
                "If this node is permanently powered off, use Remove by statement (DHCP) on the Cluster page first (starts Wl), then remove it from the cluster.",
            )
        })?;

    let cluster_bg = Arc::clone(&cluster);
    let res = tokio::task::spawn_blocking(move || {
        cluster_bg
            .remove_member(&w.node, w.force, false, &w.by)
            .map(model)
            .map_err(|e| problem(e, &w.node))
    })
    .await
    .unwrap_or_else(|e| Err(Problem::internal(format!("request worker failed: {e}"))))?;

    // REQ: CLD-902 (T36.5; `spec/14` §4.5, §9) — removing a full member from the cluster registry
    // records the removal in `cloud_binding` and queues `MemberRemoved` immediately (best-effort;
    // never blocks cluster removal or affects DNS, `CLU-004`).
    if !res.witness
        && !res.ephemeral
        && let Some(src) = src
    {
        crate::cloud::cluster_ops::on_registry_member_removed(&src, &cluster, &res.node_id).await;
    }

    Ok(res)
}

/// A replica's request on this node (the primary), from a node that serves a UI: removed here,
/// and audited with the user and the entry node.
pub(crate) async fn handle(
    src: Arc<crate::http::Sources>,
    cluster: Arc<Cluster>,
    peer: String,
    body: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let w: NodeRemoveWrite =
        serde_json::from_slice(&body).map_err(|e| format!("bad request: {e}"))?;
    if !cluster.is_primary() {
        return crate::forward::encode_answer::<()>(Err(problem(RemoveError::NotPrimary, &w.node)));
    }
    let via = cluster
        .members()
        .into_iter()
        .find(|m| m.node_id == peer)
        .map(|m| m.site)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| peer.clone());
    let who = format!("{} via {via}", w.by);
    let (node, dry) = (w.node.clone(), w.dry_run);
    let r = remove(
        Some(Arc::clone(&src)),
        cluster,
        NodeRemoveWrite {
            by: who.clone(),
            ..w
        },
    )
    .await;
    // REQ: API-906 (§8.5) — only for a member that is gone: a dry run or a refusal leaves the
    // companions' tokens as they are.
    if let Ok(res) = &r
        && !dry
        && res.removed
    {
        crate::companion_keys::on_member_removed(&src, &res.node_id);
    }
    if let (Ok(res), false, Some(auth)) = (&r, dry, src.auth.get()) {
        let actor = wrendns_api::auth::Actor {
            name: who,
            kind: "cluster",
            remote: Some(format!("node {peer}")),
            reason: None,
            relay: None,
        };
        auth.record(
            &actor,
            "cluster.node.remove",
            &node,
            &serde_json::json!({
                "site": res.site,
                "up": res.up,
                "eligible": res.eligible,
                "witness": res.witness,
                "ephemeral": res.ephemeral,
            }),
        );
    }
    crate::forward::encode_answer(r)
}

/// Sends `w` to the primary and decodes the answer.
pub(crate) async fn send(
    cluster: Arc<Cluster>,
    primary: Option<String>,
    w: NodeRemoveWrite,
) -> Result<NodeRemoval, Problem> {
    let Some(primary) = primary else {
        return Err(Problem::unavailable(
            "this node is a cluster replica and can't reach the primary, which keeps the member list",
        )
        .hint("Retry when the primary is back, or use the primary's UI; DNS keeps working meanwhile."));
    };
    let body = serde_json::to_vec(&w).map_err(|e| Problem::internal(e.to_string()))?;
    let reply = cluster
        .call(&primary, KIND, body, DEADLINE)
        .await
        .map_err(|e| {
            Problem::unavailable(format!("the primary didn't answer: {e}"))
                .hint("Retry; if the primary runs an older version, it can't remove nodes yet.")
        })?;
    crate::forward::decode_answer(&reply)
}
