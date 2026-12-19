// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-003, CLU-002 (T9.1, ADR-045 amended 2026-12-19) — the cluster side of identity changes
//! made on a replica: the request goes to the primary as `api.identity` over the members' mutual-TLS
//! channel (the one forwarded configuration writes use), and the primary replays it through its own
//! API, which checks the caller again ([`wrendns_api::auth::identity_forward`]).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use wrendns_api::auth::identity_forward::{
    ForwardedAnswer, ForwardedCall, IdentityForwarder, serve_forwarded,
};
use wrendns_api::problem::Problem;
use wrendns_cluster::gate::Feature;
use wrendns_cluster::net::Cluster;

use crate::http::Sources;

/// The RPC for a forwarded identity change; its body is a JSON [`ForwardedCall`].
pub(crate) const KIND: &str = "api.identity";
/// The primary verifies a password or a code and writes its user database before answering.
const DEADLINE: Duration = Duration::from_secs(15);

/// Sends a replica's identity changes to the cluster's primary.
pub(crate) struct ClusterForwarder {
    pub(crate) cluster: Arc<Cluster>,
}

impl IdentityForwarder for ClusterForwarder {
    fn enabled(&self) -> bool {
        // REQ: CLU-010 — while any member lacks the feature, the replica keeps today's 409.
        crate::upgrade_gate::enforce(Some(&self.cluster), Feature::IdentityForward).is_ok()
    }

    fn forward(
        &self,
        call: ForwardedCall,
    ) -> Pin<Box<dyn Future<Output = Result<ForwardedAnswer, Problem>> + Send + 'static>> {
        let cluster = Arc::clone(&self.cluster);
        Box::pin(async move {
            let primary = cluster.reachable_primary();
            send(&cluster, primary, call).await
        })
    }
}

fn unreachable(why: Option<&str>) -> Problem {
    let detail = match why {
        Some(e) => format!(
            "the primary didn't take this change to users, passwords, two-factor settings, or tokens: {e}; nothing was changed"
        ),
        None => "this node can't reach the cluster's primary, which keeps users, passwords, two-factor settings, and tokens; nothing was changed".to_owned(),
    };
    Problem::unavailable(detail)
        .hint("Retry when the primary is back; DNS keeps working meanwhile. The Cluster page shows the primary.")
}

/// Sends `call` to `primary` and returns its answer. Logs only the method, path and user.
pub(crate) async fn send(
    cluster: &Cluster,
    primary: Option<String>,
    call: ForwardedCall,
) -> Result<ForwardedAnswer, Problem> {
    let Some(primary) = primary else {
        return Err(unreachable(None));
    };
    tracing::debug!(%primary, ?call, "forwarding an identity change to the primary");
    let mut body = zeroize::Zeroizing::new(
        serde_json::to_vec(&call).map_err(|e| Problem::internal(e.to_string()))?,
    );
    drop(call);
    let reply = cluster
        .call(&primary, KIND, std::mem::take(&mut *body), DEADLINE)
        .await
        .map_err(|e| unreachable(Some(&e)))?;
    let reply = zeroize::Zeroizing::new(reply);
    serde_json::from_slice(&reply)
        .map_err(|e| Problem::internal(format!("unreadable answer from the primary: {e}")))
}

/// REQ: CLU-003, CLU-002 — a forwarded identity change, run here (the primary) for `peer`. Only
/// from a full member: ephemeral resolver pods and witnesses serve no UI.
pub(crate) async fn handle(
    src: Arc<Sources>,
    local: wrendns_api::Shared,
    cluster: Arc<Cluster>,
    peer: String,
    body: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let full = cluster
        .identity
        .registry()
        .iter()
        .any(|n| n.node_id == peer && !n.ephemeral && !n.witness);
    if !full {
        return Err("only a full member can forward identity changes".into());
    }
    let Some(auth) = src.auth.get().cloned() else {
        return Err("the API isn't running on this node".into());
    };
    let call: ForwardedCall = serde_json::from_slice(&zeroize::Zeroizing::new(body))
        .map_err(|_| "bad identity change".to_owned())?;
    tracing::debug!(%peer, ?call, "a forwarded identity change");
    if !cluster.is_primary() {
        return Err("this node isn't the primary any more".into());
    }
    let via = cluster
        .members()
        .into_iter()
        .find(|m| m.node_id == peer)
        .map(|m| m.site)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| peer.clone());
    Ok(run(local, &auth, call, &via).await)
}

/// The primary's side, without the cluster handshake (the tests call it too).
pub(crate) async fn run(
    local: wrendns_api::Shared,
    auth: &Arc<wrendns_api::auth::Auth>,
    call: ForwardedCall,
    via: &str,
) -> Vec<u8> {
    let router = wrendns_api::router(local, Arc::clone(auth));
    let answer = serve_forwarded(router, auth, call, via).await;
    serde_json::to_vec(&answer).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ: CLU-003 — an unreachable primary is 503 with the reason, never the old 409.
    #[test]
    fn clu_003_an_unreachable_primary_is_503_and_says_nothing_changed() {
        for p in [unreachable(None), unreachable(Some("connection refused"))] {
            assert_eq!(p.code, wrendns_api::problem::Code::Unavailable);
            assert!(p.detail.contains("nothing was changed"), "{}", p.detail);
            assert!(p.hint.is_some());
        }
    }
}
