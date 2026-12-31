// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-919 (ADR-1242; contract section 17.9) - how a companion finds WrenDNS and which services there are,
//! over HTTPS. Nobody is signed in, so the answer has only what the DNS names of the home say too: the
//! approved companions that an administrator lets be found. It is a hint and proves nothing.

use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::{Extensions, HeaderMap, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::routes::Arrived;
use crate::Shared;
use crate::auth::Auth;
use crate::problem::Problem;

/// The answer to `GET /.well-known/wrendns`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DiscoveryDocument {
    /// The version of this form: 1. A later one only adds fields.
    pub v: u32,
    pub wrendns: DiscoveryNode,
    /// The approved companions that can be found on the network, an entry for each port.
    pub services: Vec<DiscoveryService>,
}

/// Where WrenDNS is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DiscoveryNode {
    /// The origin to call.
    #[schema(example = "https://dns.home.example.net")]
    pub url: String,
    /// The path of the API below it.
    #[schema(example = "/api/v1")]
    pub api: String,
    /// This WrenDNS can approve companions. Not whether a request is taken now.
    pub approval: bool,
}

/// One port of a companion's service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DiscoveryService {
    #[schema(example = "films")]
    pub id: String,
    /// What the companion calls itself: text, never markup.
    #[schema(example = "Films")]
    pub name: String,
    #[serde(rename = "type")]
    #[schema(example = "_films._tcp")]
    pub kind: String,
    #[schema(example = "films.home.example.net")]
    pub host: String,
    pub port: u16,
    /// The address to open, when WrenDNS knows it: from the companion's menu entry, or HTTPS on port 443.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// How companions find WrenDNS, for the page: in `GET /api/v1/name-grants`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NameGrantDiscovery {
    /// `on`; `off` (switched off); `no_zone` (no `[local] device_domain`); `no_https` (this node has no
    /// HTTPS of its own); `no_address` (nothing is known that another machine could call).
    pub state: String,
    /// The names that are answered, `companion.<domain>` first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    /// Those of the names that have a record of your own, which is answered instead.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub own_records: Vec<String>,
    /// A wildcard record of your own covers one of the names. Clients at home get WrenDNS's answer; the
    /// others get the wildcard's, as before.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub over_wildcard: bool,
    /// Where companions are sent: `host:port`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    /// What `companion.<domain>` answers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    /// The shared name is set and has no record in the home's domain, so it isn't used.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shared_name_unknown: bool,
    /// The IDs of the companions in the lists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<String>,
}

/// The same for everybody who gets no answer: it is off, or the caller isn't at home.
#[must_use]
pub fn nothing_here() -> Problem {
    Problem::not_found("nothing is told here")
}

/// REQ: API-919 - where WrenDNS is, and which companions can be found on the network.
///
/// For apps that look for WrenDNS or for a companion: `https://companion.<home domain>/.well-known/wrendns`.
/// No sign-in, so only for callers in the home's networks, over this node's own HTTPS, and never over the
/// remote connection. It has the same content as the DNS names: approved companions that an administrator
/// lets be found, and no device, node, version, address or health. It is a hint: an app still checks the
/// certificate of what it calls, and an approval's code covers WrenDNS's own.
#[utoipa::path(get, path = "/.well-known/wrendns", tag = "config", security(()),
    responses(
        (status = 200, body = DiscoveryDocument, description = "The same for everybody at home."),
        (status = 403, body = Problem, description = "Over plain HTTP, or over the remote connection."),
        (status = 404, body = Problem, description = "Switched off, or the caller isn't in the home's networks."),
        (status = 422, body = Problem, description = "`address_refused`: through a proxy."),
        (status = 429, body = Problem, description = "More than 30 calls in a minute from one address, or too many in all.")))]
pub(crate) async fn find_wrendns(
    State((backend, auth)): State<(Shared, Arc<Auth>)>,
    ext: Extensions,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let source = Arrived {
        auth: &auth,
        ext: &ext,
        headers: &headers,
    }
    .source()?;
    let body = backend.companion_discovery(source)?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body.to_string(),
    )
        .into_response())
}

pub(crate) fn route(backend: Shared, auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/.well-known/wrendns", get(find_wrendns))
        .with_state((backend, auth))
}
