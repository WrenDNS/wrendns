// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906, CLU-003 (issue #558; ADR-1234) — the cluster side of a replica's question about a
//! companion token ([`wrendns_api::auth::companion_ask`]): `companions.token`, asked of the primary
//! over the members' mutual-TLS channel. It carries the token's ID and the hash of its secret, which
//! every full member holds anyway.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use wrendns_api::auth::PresentedToken;
use wrendns_api::auth::companion_ask::{CompanionTokenAsker, TokenWord};
use wrendns_cluster::net::Cluster;

use crate::http::Sources;

pub(crate) const KIND: &str = "companions.token";
/// A companion's call waits for this answer, and gives up after a few seconds itself.
const DEADLINE: Duration = Duration::from_millis(1500);

pub(crate) struct ClusterAsker(pub(crate) Arc<Cluster>);

impl CompanionTokenAsker for ClusterAsker {
    fn ask(
        &self,
        q: PresentedToken,
    ) -> Pin<Box<dyn Future<Output = Option<TokenWord>> + Send + 'static>> {
        let cluster = Arc::clone(&self.0);
        Box::pin(async move {
            let primary = cluster.reachable_primary()?;
            let body = serde_json::to_vec(&q).ok()?;
            // A primary of an older build doesn't know the kind: no answer.
            let reply = cluster.call(&primary, KIND, body, DEADLINE).await.ok()?;
            serde_json::from_slice(&reply).ok()
        })
    }
}

/// Answers a full member's question on the primary.
pub(crate) async fn handle(
    src: Arc<Sources>,
    cluster: Arc<Cluster>,
    peer: String,
    body: Vec<u8>,
) -> Result<Vec<u8>, String> {
    if !crate::maintenance::full_member(&cluster.identity.registry(), &peer) {
        return Err("only a full member can ask about companion tokens".into());
    }
    if !cluster.is_primary() {
        return Err("this node isn't the primary".into());
    }
    let q: PresentedToken =
        serde_json::from_slice(&body).map_err(|e| format!("bad request: {e}"))?;
    let auth = Arc::clone(src.auth.get().ok_or("the API isn't running here")?);
    let word = tokio::task::spawn_blocking(move || {
        auth.companion_token_word(&q, crate::companion_keys::now_secs())
    })
    .await
    .map_err(|e| e.to_string())?
    // No answer: the replica then says that it can't tell either.
    .ok_or("this node can't tell now")?;
    serde_json::to_vec(&word).map_err(|e| e.to_string())
}
