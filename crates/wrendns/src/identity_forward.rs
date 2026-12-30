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
    ForwardError, ForwardedAnswer, ForwardedCall, IdentityForwarder, serve_forwarded,
};
use wrendns_cluster::gate::Feature;
use wrendns_cluster::net::{CallError, Cluster, IDENTITY_DEADLINE, is_rpc_busy};
use zeroize::Zeroizing;

use crate::http::Sources;

/// The RPC for a forwarded identity change; its body is a [`ForwardedCall`] in its wire form.
pub(crate) const KIND: &str = wrendns_cluster::wire::IDENTITY_KIND;
/// How the primary's refusals begin that come before the request is run: only these (and a request
/// that was never sent) mean for certain that nothing was changed.
const NOT_RUN: &str = "not run: ";

/// REQ: CLU-003, CLU-004 — how many identity calls this node has on the way at once. They share the
/// orders lane of the primary's stream (32 places) with the forwarded configuration writes; this
/// leaves those most of it, whoever sends identity changes in a loop.
pub(crate) const AT_ONCE: usize = 8;
/// How long a call waits for one of those places.
const PLACE_WAIT: Duration = Duration::from_secs(2);

/// Sends a replica's identity changes to the cluster's primary.
pub(crate) struct ClusterForwarder {
    pub(crate) cluster: Arc<Cluster>,
    /// How long to wait for the primary's answer ([`IDENTITY_DEADLINE`]).
    pub(crate) deadline: Duration,
    pub(crate) places: Arc<tokio::sync::Semaphore>,
}

impl ClusterForwarder {
    pub(crate) fn new(cluster: Arc<Cluster>) -> Self {
        Self {
            cluster,
            deadline: IDENTITY_DEADLINE,
            places: Arc::new(tokio::sync::Semaphore::new(AT_ONCE)),
        }
    }
}

impl IdentityForwarder for ClusterForwarder {
    fn enabled(&self) -> bool {
        // REQ: CLU-010 — while any member lacks the feature, the replica keeps the 409 that names
        // the primary.
        crate::upgrade_gate::enforce(Some(&self.cluster), Feature::IdentityForward).is_ok()
    }

    fn forward(
        &self,
        call: ForwardedCall,
    ) -> Pin<Box<dyn Future<Output = Result<ForwardedAnswer, ForwardError>> + Send + 'static>> {
        let (cluster, deadline) = (Arc::clone(&self.cluster), self.deadline);
        let places = Arc::clone(&self.places);
        Box::pin(async move {
            let Ok(Ok(_place)) = tokio::time::timeout(PLACE_WAIT, places.acquire()).await else {
                return Err(ForwardError::NotApplied(
                    "this node is sending it other changes already".to_owned(),
                ));
            };
            send(&cluster, call, deadline).await
        })
    }
}

/// What a failed call says about the change. Anything but a certain "it did not run" is unknown:
/// the primary's handler can be cut off, or its answer lost, after the change was made.
fn outcome(e: CallError) -> ForwardError {
    match e {
        CallError::NotSent(e) => ForwardError::NotApplied(e),
        CallError::Refused(e) if is_rpc_busy(&e) => ForwardError::NotApplied(e),
        CallError::Refused(e) => match e.strip_prefix(NOT_RUN) {
            Some(why) => ForwardError::NotApplied(why.to_owned()),
            None => ForwardError::Unknown(e),
        },
        CallError::NoAnswer(e) => ForwardError::Unknown(e),
    }
}

/// Sends `call` to the primary and returns its answer. Logs only the method, path and user. The
/// call, the bytes sent and the answer are wiped when dropped.
pub(crate) async fn send(
    cluster: &Cluster,
    call: ForwardedCall,
    deadline: Duration,
) -> Result<ForwardedAnswer, ForwardError> {
    let Some(primary) = cluster.reachable_primary() else {
        return Err(ForwardError::NotApplied(
            "this node can't reach it".to_owned(),
        ));
    };
    tracing::debug!(%primary, ?call, "forwarding an identity change to the primary");
    let body = call.to_wire().map_err(ForwardError::NotApplied)?;
    drop(call);
    let reply = cluster
        .call_secret(&primary, &body, deadline)
        .await
        .map_err(outcome)?;
    ForwardedAnswer::from_wire(&reply).map_err(ForwardError::Unknown)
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
    let body = Zeroizing::new(body);
    let full = cluster
        .identity
        .registry()
        .iter()
        .any(|n| n.node_id == peer && !n.ephemeral && !n.witness);
    if !full {
        return Err(format!(
            "{NOT_RUN}only a full member can forward identity changes"
        ));
    }
    let Some(auth) = src.auth.get().cloned() else {
        return Err(format!("{NOT_RUN}the API isn't running on the primary"));
    };
    let call = ForwardedCall::from_wire(&body).map_err(|e| format!("{NOT_RUN}{e}"))?;
    drop(body);
    tracing::debug!(%peer, ?call, "a forwarded identity change");
    if !cluster.is_primary() {
        return Err(format!("{NOT_RUN}that node isn't the primary any more"));
    }
    let via = cluster
        .members()
        .into_iter()
        .find(|m| m.node_id == peer)
        .map(|m| m.site)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| peer.clone());
    let router = wrendns_api::router(local, Arc::clone(&auth));
    let answer = serve_forwarded(router, &auth, call, &via).await;
    // The answer frame wipes these bytes once they are sent (`wire::RpcResponse::secret`).
    answer.to_wire().map(|mut w| std::mem::take(&mut *w))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ: CLU-003 — "nothing was changed" only for a request that did not run for certain.
    #[test]
    fn clu_003_only_a_request_that_did_not_run_is_not_applied() {
        let not = |e| matches!(outcome(e), ForwardError::NotApplied(_));
        assert!(not(CallError::NotSent("no stream".into())));
        assert!(not(CallError::Refused(
            wrendns_cluster::net::RPC_BUSY.into()
        )));
        assert!(not(CallError::Refused(format!("{NOT_RUN}x"))));
        assert!(!not(CallError::Refused("the handler took longer".into())));
        assert!(!not(CallError::NoAnswer("a timeout".into())));
    }
}
