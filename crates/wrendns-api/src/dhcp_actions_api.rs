// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-905, OPS-008, ADR-907 (T51.3 stage 3, ADR-1132) — DHCPv4 active probe (`Check now`)
//! and admin lease release (`POST /api/v1/dhcp/leases/{mac}/release`).
//!
//! - `POST /api/v1/dhcp/check` — admin interactive session only (403 `agent_not_allowed` for agent
//!   tokens, 403 `reauth_required` for API tokens/Basic, 403 `forbidden` for non-admins),
//!   rate-limited (1 per 10 seconds), audited as `dhcp.check_now`. Sends ONE `DHCPDISCOVER` from a
//!   short-lived port 68 socket using the node's deterministic probe MAC.
//! - `POST /api/v1/dhcp/v6/check` — REQ: OPS-908 (T52.5): the same rules for DHCPv6, audited as
//!   `dhcp.v6.check_now`. Sends one Information-request on each interface the node listens on.
//! - `POST /api/v1/dhcp/leases/{mac}/release` — admin only, never agent tokens (403
//!   `agent_not_allowed`), audited as `dhcp.lease.release`. Sends `Command::Release` (RESET) so
//!   the client's next renewal gets a `DHCPNAK`.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::Backend;
use crate::auth::routes::{principal, reason, remote};
use crate::auth::{Auth, Role};
use crate::guarded_api::require_admin_session;
use crate::problem::{Code, Problem};

/// Minimum interval between two `Check now` probes on this node (rate limit).
const CHECK_MIN_INTERVAL: Duration = Duration::from_secs(10);

/// When DHCPv4 and DHCPv6 were checked last.
type LastChecks = Arc<[Mutex<Option<Instant>>; 2]>;

type Ctx = (Arc<dyn Backend>, Arc<Auth>, LastChecks);

/// Result of `POST /api/v1/dhcp/check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpCheckResponse {
    /// IPv4 server identifiers of DHCPv4 servers that answered the single DISCOVER.
    pub servers: Vec<String>,
    /// Deterministic locally administered probe MAC used (`aa:bb:cc:dd:ee:ff`).
    pub probe_mac: String,
}

/// Result of `POST /api/v1/dhcp/v6/check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpV6CheckResponse {
    /// The identifiers (hexadecimal) of the DHCPv6 servers outside this cluster that answered.
    pub servers: Vec<String>,
}

/// Result of `POST /api/v1/dhcp/leases/{mac}/release`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DhcpReleaseResponse {
    /// Normalized lowercase MAC address whose lease(s) were reset.
    pub mac: String,
    /// IPv4 addresses moved to `RESET` (their next renewal receives `DHCPNAK`).
    pub addresses: Vec<String>,
}

/// Validates and normalizes `aa:bb:cc:dd:ee:ff` (or `-`-separated) to lowercase colon hex.
fn normalize_mac(raw: &str) -> Result<([u8; 6], String), Problem> {
    let mut bytes = [0u8; 6];
    let mut count = 0usize;
    for part in raw.trim().split([':', '-']) {
        if part.len() != 2 || count >= 6 {
            return Err(Problem::invalid(format!(
                "`{raw}` is not a valid MAC address (expected aa:bb:cc:dd:ee:ff)"
            )));
        }
        let b = u8::from_str_radix(part, 16).map_err(|_| {
            Problem::invalid(format!(
                "`{raw}` is not a valid MAC address (expected aa:bb:cc:dd:ee:ff)"
            ))
        })?;
        bytes[count] = b;
        count += 1;
    }
    if count != 6 {
        return Err(Problem::invalid(format!(
            "`{raw}` is not a valid MAC address (expected aa:bb:cc:dd:ee:ff)"
        )));
    }
    let [m0, m1, m2, m3, m4, m5] = bytes;
    Ok((
        bytes,
        format!("{m0:02x}:{m1:02x}:{m2:02x}:{m3:02x}:{m4:02x}:{m5:02x}"),
    ))
}

/// Admin routes for `Check now` and lease `Release`.
pub(crate) fn admin_routes(backend: Arc<dyn Backend>, auth: Arc<Auth>) -> Router {
    let last_check: LastChecks = Arc::default();
    Router::new()
        .route("/api/v1/dhcp/check", post(dhcp_check_now))
        .route("/api/v1/dhcp/v6/check", post(dhcp_v6_check_now))
        .route(
            "/api/v1/dhcp/leases/{mac}/release",
            post(dhcp_release_lease),
        )
        .with_state((backend, auth, last_check))
}

/// Refuses a check within [`CHECK_MIN_INTERVAL`] of the last one.
fn rate_limit(last: &Mutex<Option<Instant>>) -> Result<(), Problem> {
    let mut last = last
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = Instant::now();
    if last.is_some_and(|prev| now.saturating_duration_since(prev) < CHECK_MIN_INTERVAL) {
        return Err(Problem::new(
            Code::RateLimited,
            "Check now was already run in the last 10 seconds; wait a moment before checking again",
        ));
    }
    *last = Some(now);
    Ok(())
}

/// Active DHCP server check ("Check now").
///
/// Sends one DHCPDISCOVER from a short-lived UDP port 68 socket using the node's deterministic
/// locally administered probe MAC to detect a silent foreign DHCPv4 server (OPS-905, ADR-907).
/// Admin interactive session only, rate-limited (1 per 10s), audited as `dhcp.check_now`; never
/// reachable by agent tokens.
#[utoipa::path(
    post,
    path = "/api/v1/dhcp/check",
    tag = "dhcp",
    responses(
        (status = 200, body = DhcpCheckResponse, description = "Active probe completed; lists any DHCPv4 servers that answered and the probe MAC used."),
        (status = 403, body = Problem, description = "Not an admin session (`agent_not_allowed`, `reauth_required`, or `forbidden`)."),
        (status = 429, body = Problem, description = "Checked too recently (`rate_limited`)."),
        (status = 503, body = Problem, description = "DHCP listener not running or port 68 in use."),
    )
)]
pub async fn dhcp_check_now(
    State((backend, auth, last_check)): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Response {
    let p = match principal(&ext) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_session(&p) {
        return e.into_response();
    }
    let [last, _] = &*last_check;
    if let Err(e) = rate_limit(last) {
        return e.into_response();
    }

    let who = auth.actor(&p, remote(&auth, &ext, &headers), reason(&headers));
    match backend.dhcp_check_now().await {
        Ok(resp) => {
            auth.record(
                &who,
                "dhcp.check_now",
                "dhcp",
                &serde_json::json!({
                    "servers": resp.servers,
                    "probeMac": resp.probe_mac,
                }),
            );
            Json(resp).into_response()
        }
        Err(e) => {
            auth.record(
                &who,
                "dhcp.check_now",
                "dhcp",
                &serde_json::json!({ "error": e.detail }),
            );
            e.into_response()
        }
    }
}

/// Active DHCPv6 server check ("Check now").
///
/// Sends one Information-request on each interface that the node listens on and lists the DHCPv6
/// servers outside this cluster that answer: also those that give settings only, which devices never
/// name (OPS-908, ADR-1210). Admin interactive session only, at most once in 10 seconds, audited as
/// `dhcp.v6.check_now`; never reachable by agent tokens, and never run on a schedule.
#[utoipa::path(
    post,
    path = "/api/v1/dhcp/v6/check",
    tag = "dhcp",
    responses(
        (status = 200, body = DhcpV6CheckResponse, description = "The check ran; lists the other DHCPv6 servers that answered."),
        (status = 403, body = Problem, description = "Not an admin session (`agent_not_allowed`, `reauth_required`, or `forbidden`)."),
        (status = 429, body = Problem, description = "Checked too recently (`rate_limited`)."),
        (status = 503, body = Problem, description = "The node does not listen for DHCPv6, or port 546 is in use."),
    )
)]
pub async fn dhcp_v6_check_now(
    State((backend, auth, last_check)): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Response {
    let p = match principal(&ext) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require_admin_session(&p) {
        return e.into_response();
    }
    let [_, last] = &*last_check;
    if let Err(e) = rate_limit(last) {
        return e.into_response();
    }
    let who = auth.actor(&p, remote(&auth, &ext, &headers), reason(&headers));
    let (detail, answer) = match backend.dhcp_v6_check_now().await {
        Ok(r) => (
            serde_json::json!({ "servers": r.servers }),
            Json(r).into_response(),
        ),
        Err(e) => (serde_json::json!({ "error": e.detail }), e.into_response()),
    };
    auth.record(&who, "dhcp.v6.check_now", "dhcp", &detail);
    answer
}

/// Releases (resets) active DHCPv4 lease(s) for `{mac}`.
///
/// Moves the client's lease(s) to `RESET` (OPS-008, rule 5) so the client's next renewal gets a
/// `DHCPNAK` while keeping the reuse safety wait. Admin only, audited as `dhcp.lease.release`;
/// never reachable by agent tokens.
#[utoipa::path(
    post,
    path = "/api/v1/dhcp/leases/{mac}/release",
    tag = "dhcp",
    params(("mac" = String, Path, description = "Client MAC address (`aa:bb:cc:dd:ee:ff`).")),
    responses(
        (status = 200, body = DhcpReleaseResponse, description = "Lease(s) for the MAC moved to RESET; lists the affected IPv4 addresses."),
        (status = 400, body = Problem, description = "Invalid MAC address."),
        (status = 403, body = Problem, description = "Not an admin or agent token (`agent_not_allowed`)."),
        (status = 404, body = Problem, description = "No active DHCP lease for this MAC."),
        (status = 503, body = Problem, description = "DHCP listener not running."),
    )
)]
pub async fn dhcp_release_lease(
    State((backend, auth, _)): State<Ctx>,
    Path(raw_mac): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Response {
    let p = match principal(&ext) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    if p.agent.is_some() {
        return Problem::new(
            Code::AgentNotAllowed,
            "agent tokens cannot release DHCP leases",
        )
        .into_response();
    }
    if p.role != Role::Admin {
        return Problem::new(Code::Forbidden, "only an admin can release a DHCP lease")
            .into_response();
    }
    let (bytes, norm) = match normalize_mac(&raw_mac) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let who = auth.actor(&p, remote(&auth, &ext, &headers), reason(&headers));
    match backend.dhcp_release_lease(bytes, &norm).await {
        Ok(resp) => {
            auth.record(
                &who,
                "dhcp.lease.release",
                &resp.mac,
                &serde_json::json!({
                    "mac": resp.mac,
                    "addresses": resp.addresses,
                }),
            );
            Json(resp).into_response()
        }
        Err(e) => e.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use axum::http::Method;

    use super::*;
    use crate::auth::agent::never_for_agents;

    #[test]
    fn ops_905_check_now_refuses_agent_token() {
        assert!(never_for_agents(&Method::POST, "/api/v1/dhcp/check"));
        assert!(never_for_agents(
            &Method::POST,
            "/api/v1/dhcp/leases/aa:bb:cc:dd:ee:01/release"
        ));
        let (bytes, norm) = normalize_mac("AA-BB-CC-DD-EE-01").unwrap();
        assert_eq!(bytes, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
        assert_eq!(norm, "aa:bb:cc:dd:ee:01");
        assert!(normalize_mac("not-a-mac").is_err());
    }
}
