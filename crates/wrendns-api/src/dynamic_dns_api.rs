// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-915 (T36.10e, ADR-1083, ADR-1230) - dynamic DNS: the state of each location's public
//! address record, and the admin's two actions (update now, withdraw). The entry itself is written
//! with `PUT` and `DELETE /api/v1/dynamic-dns/{location}` in `config_api`. Every write is an
//! admin's, never an agent's; everything runs on the primary, which holds the ownership ledger.
//!
//! REQ: DSC-917 (T36.10f, ADR-1097, ADR-1231) - and the published local names, the same way
//! (`/api/v1/public-names`).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};

use crate::auth::Auth;
use crate::auth::routes::{principal, reason, remote};
use crate::config_api::PlainDryRun;
use crate::model::{DynamicDnsList, DynamicDnsRecord, DynamicDnsResult, PublicNameList};
use crate::problem::{Code, Problem};
use crate::{DynamicDnsAction, DynamicDnsOp, Shared};

type Ctx = (Shared, Arc<Auth>);

pub(crate) fn routes(backend: Shared, auth: Arc<Auth>) -> axum::Router {
    axum::Router::new()
        .route("/api/v1/dynamic-dns", get(list_dynamic_dns))
        .route(
            "/api/v1/dynamic-dns/{location}/update",
            post(update_dynamic_dns),
        )
        .route(
            "/api/v1/dynamic-dns/{location}/withdraw",
            post(withdraw_dynamic_dns),
        )
        .route("/api/v1/public-names", get(list_public_names))
        .route(
            "/api/v1/public-names/{name}/update",
            post(update_public_name),
        )
        .route(
            "/api/v1/public-names/{name}/withdraw",
            post(withdraw_public_name),
        )
        .with_state((backend, auth))
}

/// Whether the caller is a person with the admin role (never an agent token).
fn is_admin(p: &crate::auth::Principal) -> bool {
    p.role == crate::auth::Role::Admin && p.agent.is_none()
}

fn op(
    auth: &Auth,
    p: &crate::auth::Principal,
    ext: &axum::http::Extensions,
    headers: &HeaderMap,
    action: DynamicDnsAction,
) -> DynamicDnsOp {
    let actor = auth.actor(p, remote(auth, ext, headers), reason(headers));
    DynamicDnsOp {
        action,
        session: matches!(p.via, crate::auth::Via::Session { .. }) && p.agent.is_none(),
        by: actor.name,
        remote: actor.remote,
        reason: actor.reason,
    }
}

async fn act(
    (b, auth): Ctx,
    ext: &axum::http::Extensions,
    headers: &HeaderMap,
    action: DynamicDnsAction,
) -> Result<Json<DynamicDnsResult>, Problem> {
    let p = principal(ext)?;
    if !is_admin(&p) {
        return Err(Problem::new(
            Code::Forbidden,
            "only an admin can publish or withdraw a public address record",
        ));
    }
    let v = b
        .dynamic_dns_op(op(&auth, &p, ext, headers, action))
        .await?;
    serde_json::from_value(v)
        .map(Json)
        .map_err(|e| Problem::internal(format!("unreadable answer from the node: {e}")))
}

/// Dynamic DNS: each location's public name and where its records stand.
///
/// DSC-915. The state comes from the primary, which does the writing; when it can't be reached the
/// entries are listed without it and `blocked` says so. `currentAddress` (the WAN address the router
/// reports, which may be one that is not published) is shown to admins only.
#[utoipa::path(get, path = "/api/v1/dynamic-dns", tag = "config",
    responses((status = 200, body = DynamicDnsList, description = "The dynamic DNS entries.")))]
pub(crate) async fn list_dynamic_dns(
    State((b, auth)): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Json<DynamicDnsList>, Problem> {
    let p = principal(&ext)?;
    let mut list = b.dynamic_dns();
    // Nothing configured here: the primary has nothing to say about it.
    if !list.items.is_empty() {
        let asked = b
            .dynamic_dns_op(op(&auth, &p, &ext, &headers, DynamicDnsAction::Status))
            .await
            .and_then(|v| {
                serde_json::from_value::<DynamicDnsList>(v)
                    .map_err(|e| Problem::internal(e.to_string()))
            });
        match asked {
            Ok(l) => list = l,
            Err(e) => list.blocked = Some(e.detail),
        }
    }
    hide_unpublished(&p, list.items.iter_mut().flat_map(|e| &mut e.records));
    Ok(Json(list))
}

/// An address that may not be published is an admin's to see only.
fn hide_unpublished<'a>(
    p: &crate::auth::Principal,
    records: impl Iterator<Item = &'a mut DynamicDnsRecord>,
) {
    if !is_admin(p) {
        for r in records {
            r.current_address = None;
        }
    }
}

/// Publish a location's WAN address now.
///
/// DSC-915. Writes the address the router reported last without waiting for the debounce. The
/// checks stand: an address that may not be published is refused, the provider's rate limits and dry
/// run apply, and a record this node did not make is left alone until an admin adopts it. With
/// `dryRun` nothing is sent and the answer says what would change (audited as a dry run). Admin
/// only, never for agents.
#[utoipa::path(post, path = "/api/v1/dynamic-dns/{location}/update", tag = "config",
    params(("location" = String, Path, description = "The location's slug."), PlainDryRun),
    responses(
        (status = 200, body = DynamicDnsResult, description = "What was done, or would be, to each record."),
        (status = 403, body = Problem, description = "Only an admin can publish an address (agents never)."),
        (status = 404, body = Problem, description = "The location has no dynamic DNS."),
        (status = 409, body = Problem, description = "The entry is off, this cluster has no node that may write, the record is not this node's to change, or `upgrade_required`."),
        (status = 429, body = Problem, description = "A write limit is reached; `Retry-After` says when to come back."),
        (status = 503, body = Problem, description = "The provider refused or did not answer the call."),
    ))]
pub(crate) async fn update_dynamic_dns(
    State(ctx): State<Ctx>,
    Path(location): Path<String>,
    Query(q): Query<PlainDryRun>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Json<DynamicDnsResult>, Problem> {
    let dry_run = q.dry_run.unwrap_or(false);
    act(
        ctx,
        &ext,
        &headers,
        DynamicDnsAction::Update { location, dry_run },
    )
    .await
}

/// Take a location's public records away.
///
/// DSC-915. Deletes the A and AAAA records of the entry's name at the DNS host, only while the entry is
/// off (otherwise it would publish them again), and only record sets this node made or an admin
/// adopted, unchanged since. With `dryRun` nothing is sent. Admin only, never for agents.
#[utoipa::path(post, path = "/api/v1/dynamic-dns/{location}/withdraw", tag = "config",
    params(("location" = String, Path, description = "The location's slug."), PlainDryRun),
    responses(
        (status = 200, body = DynamicDnsResult, description = "What was done, or would be, to each record."),
        (status = 403, body = Problem, description = "Only an admin can withdraw a record (agents never)."),
        (status = 404, body = Problem, description = "The location has no dynamic DNS."),
        (status = 409, body = Problem, description = "The entry is still on, the record is not this node's to delete, or `upgrade_required`."),
        (status = 429, body = Problem, description = "A write limit is reached; `Retry-After` says when to come back."),
        (status = 503, body = Problem, description = "The provider refused or did not answer the call."),
    ))]
pub(crate) async fn withdraw_dynamic_dns(
    State(ctx): State<Ctx>,
    Path(location): Path<String>,
    Query(q): Query<PlainDryRun>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Json<DynamicDnsResult>, Problem> {
    let dry_run = q.dry_run.unwrap_or(false);
    act(
        ctx,
        &ext,
        &headers,
        DynamicDnsAction::Withdraw { location, dry_run },
    )
    .await
}

/// The local names published in a public zone, and where their records stand.
///
/// DSC-917. Everything here is an admin's choice, one name at a time, and the names and addresses that
/// were published are visible to everyone on the internet. The state comes from the primary, as for
/// dynamic DNS; `currentAddress` is shown to admins only.
#[utoipa::path(get, path = "/api/v1/public-names", tag = "config",
    responses((status = 200, body = PublicNameList, description = "The published names.")))]
pub(crate) async fn list_public_names(
    State((b, auth)): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Json<PublicNameList>, Problem> {
    let p = principal(&ext)?;
    let mut list = b.public_names();
    if !list.items.is_empty() {
        let asked = b
            .dynamic_dns_op(op(&auth, &p, &ext, &headers, DynamicDnsAction::NameStatus))
            .await
            .and_then(|v| {
                serde_json::from_value::<PublicNameList>(v)
                    .map_err(|e| Problem::internal(e.to_string()))
            });
        match asked {
            Ok(l) => list = l,
            Err(e) => list.blocked = Some(e.detail),
        }
    }
    hide_unpublished(&p, list.items.iter_mut().flat_map(|e| &mut e.records));
    Ok(Json(list))
}

/// Publish a local name's address now.
///
/// DSC-917. Writes the address without waiting for the debounce. Every check stands: a private,
/// carrier-grade NAT, link-local or reserved address and anything of a private location is refused, so
/// is a device or record that changed since an admin confirmed it, and a record this node did not
/// make is left alone until an admin adopts it. With `dryRun` nothing is sent and the answer says
/// what would change (audited as a dry run). Admin only, never for agents; for a name that
/// stands for a location's WAN address, only from a signed-in session.
#[utoipa::path(post, path = "/api/v1/public-names/{name}/update", tag = "config",
    params(("name" = String, Path, description = "The public name."), PlainDryRun),
    responses(
        (status = 200, body = DynamicDnsResult, description = "What was done, or would be, to each record."),
        (status = 403, body = Problem, description = "Only an admin can publish an address (agents never)."),
        (status = 404, body = Problem, description = "The name is not published."),
        (status = 409, body = Problem, description = "The entry is off, this cluster has no node that may write, the record is not this node's to change, or `upgrade_required`."),
        (status = 429, body = Problem, description = "A write limit is reached; `Retry-After` says when to come back."),
        (status = 503, body = Problem, description = "The provider refused or did not answer the call."),
    ))]
pub(crate) async fn update_public_name(
    State(ctx): State<Ctx>,
    Path(name): Path<String>,
    Query(q): Query<PlainDryRun>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Json<DynamicDnsResult>, Problem> {
    let dry_run = q.dry_run.unwrap_or(false);
    let action = DynamicDnsAction::NameUpdate { name, dry_run };
    act(ctx, &ext, &headers, action).await
}

/// Take a published name's records away.
///
/// DSC-917. Deletes the A and AAAA records of the name at the DNS host, only while the entry is off, and
/// only record sets this node made or an admin adopted, unchanged since. With `dryRun` nothing is
/// sent. Admin only, never for agents.
#[utoipa::path(post, path = "/api/v1/public-names/{name}/withdraw", tag = "config",
    params(("name" = String, Path, description = "The public name."), PlainDryRun),
    responses(
        (status = 200, body = DynamicDnsResult, description = "What was done, or would be, to each record."),
        (status = 403, body = Problem, description = "Only an admin can withdraw a record (agents never)."),
        (status = 404, body = Problem, description = "The name is not published."),
        (status = 409, body = Problem, description = "The entry is still on, the record is not this node's to delete, or `upgrade_required`."),
        (status = 429, body = Problem, description = "A write limit is reached; `Retry-After` says when to come back."),
        (status = 503, body = Problem, description = "The provider refused or did not answer the call."),
    ))]
pub(crate) async fn withdraw_public_name(
    State(ctx): State<Ctx>,
    Path(name): Path<String>,
    Query(q): Query<PlainDryRun>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Result<Json<DynamicDnsResult>, Problem> {
    let dry_run = q.dry_run.unwrap_or(false);
    let action = DynamicDnsAction::NameWithdraw { name, dry_run };
    act(ctx, &ext, &headers, action).await
}
