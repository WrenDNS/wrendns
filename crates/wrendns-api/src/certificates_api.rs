// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-903, CLD-920 (T36.10d, ADR-1082, ADR-1232) - the certificates the cluster gets for its own names:
//! their state, an admin's "renew now", and the clearing of a count of orders that can't be read. The entry itself is written with `PUT` and `DELETE
//! /api/v1/certificates/{name}` in `config_api`. No route answers with a private key or offers one for
//! download.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};

use crate::auth::Auth;
use crate::auth::routes::{principal, reason, remote};
use crate::config_api::PlainDryRun;
use crate::model::{
    CertificateCountCleared, CertificateList, CertificateRenewal, CertificateRevocation,
    CertificateRevoke,
};
use crate::name_grants::routes::admin_at_home;
use crate::problem::{Code, Problem};
use crate::{CertificateAction, CertificateOp, Shared};

type Ctx = (Shared, Arc<Auth>);

pub(crate) fn routes(backend: Shared, auth: Arc<Auth>) -> axum::Router {
    axum::Router::new()
        .route("/api/v1/certificates", get(list_certificates))
        .route("/api/v1/certificates/{name}/renew", post(renew_certificate))
        .route(
            "/api/v1/certificates/_companions/revoke",
            post(revoke_companion_certificate),
        )
        .route(
            "/api/v1/certificates/{name}/clear-count",
            post(clear_certificate_count),
        )
        .with_state((backend, auth))
}

fn op(
    auth: &Auth,
    p: &crate::auth::Principal,
    ext: &axum::http::Extensions,
    headers: &HeaderMap,
    action: CertificateAction,
) -> CertificateOp {
    let actor = auth.actor(p, remote(auth, ext, headers), reason(headers));
    CertificateOp {
        action,
        by: actor.name,
        remote: actor.remote,
        reason: actor.reason,
    }
}

/// The certificates the cluster gets for its own names, and where each stands.
///
/// CLD-903. The state comes from the primary, which orders them; when it can't be reached the entries are
/// listed without it and `blocked` says so. A private key is never in the answer.
#[utoipa::path(get, path = "/api/v1/certificates", tag = "config",
    responses((status = 200, body = CertificateList, description = "The certificates.")))]
pub(crate) async fn list_certificates(
    State((b, auth)): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Json<CertificateList>, Problem> {
    let p = principal(&ext)?;
    let mut list = b.certificates();
    if !list.items.is_empty() || list.companions.is_some() {
        let asked = b
            .certificate_op(op(&auth, &p, &ext, &headers, CertificateAction::Status))
            .await
            .and_then(|v| {
                serde_json::from_value::<CertificateList>(v)
                    .map_err(|e| Problem::internal(e.to_string()))
            });
        match asked {
            Ok(from) => {
                // The listeners stay this node's own.
                for e in &mut list.items {
                    e.state = (from.items.iter())
                        .find(|f| f.name == e.name)
                        .and_then(|f| f.state.clone());
                }
                list.blocked = from.blocked;
                list.companions = from.companions;
            }
            Err(e) => list.blocked = Some(e.detail),
        }
    }
    Ok(Json(list))
}

/// Order a certificate now.
///
/// CLD-903. Starts an order without waiting for its time or for the wait after a failure; it runs for
/// some minutes, and its end is in `GET /api/v1/certificates`. Let's Encrypt's weekly limit for one set
/// of names stands (409, with when the next is possible). The one in use stays in use until a new one
/// has passed every check. Repeating the call while an order runs starts no second one. With `dryRun`
/// nothing is ordered or written: the answer says whether it could be. Admin only, never for agents.
#[utoipa::path(post, path = "/api/v1/certificates/{name}/renew", tag = "config",
    params(("name" = String, Path, description = "A location's slug, or `cluster`."), PlainDryRun),
    responses(
        (status = 200, body = CertificateRenewal, description = "Started (or, with dryRun, possible)."),
        (status = 403, body = Problem, description = "Only an admin can order a certificate (agents never)."),
        (status = 404, body = Problem, description = "There is no such certificate."),
        (status = 409, body = Problem, description = "The entry is off, the weekly limit is reached, the DNS provider is in dry run, this cluster has no node that may order, or `upgrade_required`."),
    ))]
pub(crate) async fn renew_certificate(
    State((b, auth)): State<Ctx>,
    Path(name): Path<String>,
    Query(q): Query<PlainDryRun>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Json<CertificateRenewal>, Problem> {
    let p = principal(&ext)?;
    if p.role != crate::auth::Role::Admin || p.agent.is_some() {
        return Err(Problem::new(
            Code::Forbidden,
            "only an admin can order a certificate",
        ));
    }
    let dry_run = q.dry_run.unwrap_or(false);
    let action = CertificateAction::Renew { name, dry_run };
    let v = b
        .certificate_op(op(&auth, &p, &ext, &headers, action))
        .await?;
    serde_json::from_value(v)
        .map(Json)
        .map_err(|e| Problem::internal(format!("unreadable answer from the node: {e}")))
}

/// Clear a count of orders that can't be read.
///
/// CLD-903. The cluster counts the orders of the last 7 days for each certificate, so that Let's Encrypt's
/// limit is not reached. A count that can't be read stops the orders of its entry; this removes it.
/// A count that can be read is never removed (409). Let's Encrypt's own limit still applies. With
/// `dryRun` nothing is removed. Admin only, never for agents.
#[utoipa::path(post, path = "/api/v1/certificates/{name}/clear-count", tag = "config",
    params(("name" = String, Path, description = "A location's slug, or `cluster`."), PlainDryRun),
    responses(
        (status = 200, body = CertificateCountCleared, description = "Removed (or, with dryRun, possible)."),
        (status = 403, body = Problem, description = "Only an admin can clear the count (agents never)."),
        (status = 404, body = Problem, description = "There is no such certificate."),
        (status = 409, body = Problem, description = "The count can be read, or this cluster has no node that may order."),
    ))]
pub(crate) async fn clear_certificate_count(
    State((b, auth)): State<Ctx>,
    Path(name): Path<String>,
    Query(q): Query<PlainDryRun>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Json<CertificateCountCleared>, Problem> {
    let p = principal(&ext)?;
    if p.role != crate::auth::Role::Admin || p.agent.is_some() {
        return Err(Problem::new(
            Code::Forbidden,
            "only an admin can clear the count of certificate orders",
        ));
    }
    let dry_run = q.dry_run.unwrap_or(false);
    let action = CertificateAction::ClearCount { name, dry_run };
    let v = b
        .certificate_op(op(&auth, &p, &ext, &headers, action))
        .await?;
    serde_json::from_value(v)
        .map(Json)
        .map_err(|e| Problem::internal(format!("unreadable answer from the node: {e}")))
}

/// Revoke a companion's certificates.
///
/// API-918. Every certificate that was issued for the name and hasn't ended is revoked, also when the
/// companion was removed since. The primary asks the authority at once and then every hour until it
/// accepts; the state is in `GET /api/v1/certificates`. Many phones and TVs don't check for revoked
/// certificates. With `dryRun` nothing is changed. A signed-in administrator at home only, with the
/// rules of a change of a grant: a sign-in of the last 10 minutes and, on another node than the primary,
/// the password. Never a token, an agent or the remote connection.
#[utoipa::path(post, path = "/api/v1/certificates/_companions/revoke", tag = "config",
    params(PlainDryRun),
    request_body = CertificateRevoke,
    responses(
        (status = 200, body = CertificateRevocation, description = "Marked to be revoked (or, with dryRun, what would be)."),
        (status = 403, body = Problem, description = "Only an administrator who is signed in at home, with a sign-in of the last 10 minutes (`reauth_required`) and, on another node than the primary, the password (`password_required`). Never a token or an agent."),
        (status = 404, body = Problem, description = "No certificate was issued for this name."),
        (status = 409, body = Problem, description = "This cluster has no node that may order, or `upgrade_required`."),
        (status = 503, body = Problem, description = "Certificates for companions can't be handled by this node or the primary."),
    ))]
pub(crate) async fn revoke_companion_certificate(
    State((backend, auth)): State<Ctx>,
    Query(query): Query<PlainDryRun>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    Json(revoke): Json<CertificateRevoke>,
) -> Result<Json<CertificateRevocation>, Problem> {
    let admin = admin_at_home(&ext)?;
    auth.identity_writable()?;
    let (a, who) = (Arc::clone(&auth), admin.clone());
    crate::auth::routes::blocking(move || a.recent_sign_in(&who, crate::auth::routes::now()))
        .await?;
    let action = CertificateAction::Revoke {
        name: revoke.name,
        dry_run: query.dry_run.unwrap_or(false),
    };
    let answer = backend
        .certificate_op(op(&auth, &admin, &ext, &headers, action))
        .await?;
    serde_json::from_value(answer)
        .map(Json)
        .map_err(|e| Problem::internal(format!("unreadable answer from the node: {e}")))
}
