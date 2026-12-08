// SPDX-License-Identifier: AGPL-3.0-or-later
//! REST API for custom RBAC roles (REQ: API-004; T36.3; ADR-1049 points 5, 6, 8).
//!
//! - `GET /api/v1/roles` — lists built-in presets, custom roles, and all object kinds (`require_viewer`, agent `config:read`).
//! - `GET /api/v1/roles/{name}` — reads one built-in or custom role (`require_viewer`, agent `config:read`).
//! - `POST /api/v1/roles` — creates a custom role (`require_admin_guarded`, LAN-only, primary-only, `Feature::CustomRoles` gate, audited `role.create`).
//! - `PATCH /api/v1/roles/{name}` — updates a custom role's description/permissions (`require_admin_guarded`, LAN-only, primary-only, audited `role.update`).
//! - `DELETE /api/v1/roles/{name}` — deletes an unused custom role (`require_admin_guarded`, LAN-only, primary-only, audited `role.delete`; `409 Conflict` if built-in or in use).

use std::sync::Arc;

use axum::Router;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Json;
use axum::routing::{get, patch, post};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use wrendns_store::state::{CustomRole, RoleError, StateError};

use super::roles::{ObjectKind, PermissionSet, RoleKindInfo};
use super::routes::{body, principal, reason, refuse_relayed, remote};
use super::{Auth, Role};
use crate::Shared;
use crate::problem::{Code, Problem};

type AuthState = Arc<Auth>;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(u64::MAX, |d| d.as_secs())
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, Problem> + Send + 'static,
) -> Result<T, Problem> {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|e| Err(Problem::internal(format!("request worker failed: {e}"))))
}

#[allow(clippy::needless_pass_by_value)]
fn db(e: StateError) -> Problem {
    Problem::internal(e.to_string())
}

fn map_role_err(e: RoleError) -> Problem {
    match e {
        RoleError::Invalid(msg) => Problem::invalid(msg),
        RoleError::Builtin(name) => Problem::new(
            Code::Conflict,
            format!("`{name}` is a built-in role and cannot be created, changed, or deleted"),
        )
        .hint("Create a custom role with its own name instead."),
        RoleError::AlreadyExists(name) => Problem::new(
            Code::Conflict,
            format!("a custom role named `{name}` already exists"),
        ),
        RoleError::NotFound(name) => Problem::not_found(format!("no custom role named `{name}`")),
        RoleError::LimitReached => Problem::new(Code::Conflict, e.to_string()),
        RoleError::InUse {
            name,
            users,
            hosted_subjects,
        } => Problem::new(
            Code::Conflict,
            format!(
                "role `{name}` is still assigned to {users} user(s) and {hosted_subjects} hosted subject(s)"
            ),
        )
        .hint("Reassign those users and hosted subjects to another role before deleting it."),
        RoleError::State(se) => db(se),
    }
}

/// One built-in or custom RBAC role (REQ: API-004).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RoleInfo {
    pub name: String,
    pub builtin: bool,
    pub description: String,
    /// Permission strings of the form `"<kind>:<verb>"`.
    pub permissions: Vec<String>,
    /// Number of local/OIDC users assigned this role.
    pub user_count: u64,
    /// Number of hosted OIDC subjects assigned this role.
    pub hosted_subject_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_unix_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_unix_seconds: Option<u64>,
}

/// Response of `GET /api/v1/roles` (REQ: API-004).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RoleList {
    pub items: Vec<RoleInfo>,
    pub kinds: Vec<RoleKindInfo>,
}

/// Request body for `POST /api/v1/roles` (REQ: API-004).
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateRoleRequest {
    /// Slug matching `^[a-z][a-z0-9_-]{0,63}$` (not `viewer`, `operator`, or `admin`).
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Permission strings of the form `"<kind>:<verb>"`.
    pub permissions: Vec<String>,
}

/// Request body for `PATCH /api/v1/roles/{name}` (REQ: API-004).
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateRoleRequest {
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub permissions: Option<Vec<String>>,
}

fn builtin_description(role: Role) -> &'static str {
    match role {
        Role::Viewer => "Read-only access to dashboards, configuration views, and the query log.",
        Role::Operator => {
            "Viewer access plus DNS configuration edits, blocking pause, cache flush, and operational actions."
        }
        Role::Admin => {
            "Full access including users, custom roles, secrets, guarded settings, and cluster administration."
        }
    }
}

fn builtin_info(auth: &Auth, role: Role) -> Result<RoleInfo, Problem> {
    let (user_count, hosted_subject_count) = auth
        .state()
        .role_assignee_counts(role.as_str())
        .map_err(db)?;
    Ok(RoleInfo {
        name: role.as_str().to_owned(),
        builtin: true,
        description: builtin_description(role).to_owned(),
        permissions: PermissionSet::preset(role).to_wire_strings(),
        user_count,
        hosted_subject_count,
        created_unix_seconds: None,
        updated_unix_seconds: None,
    })
}

fn custom_info(auth: &Auth, row: CustomRole) -> Result<RoleInfo, Problem> {
    let (user_count, hosted_subject_count) =
        auth.state().role_assignee_counts(&row.name).map_err(db)?;
    Ok(RoleInfo {
        name: row.name,
        builtin: false,
        description: row.description,
        permissions: row.permissions,
        user_count,
        hosted_subject_count,
        created_unix_seconds: Some(row.created),
        updated_unix_seconds: Some(row.updated),
    })
}

fn validate_permissions(list: &[String]) -> Result<Vec<String>, Problem> {
    let parsed = PermissionSet::parse_list(list).map_err(|bad| {
        Problem::invalid(format!("unknown permission `{bad}`"))
            .hint("Permissions use `<kind>:<verb>` where verb is `read`, `create`, `update`, or `remove`.")
    })?;
    Ok(parsed.to_wire_strings())
}

/// Read-only role routes (`GET /api/v1/roles`, `GET /api/v1/roles/{name}`).
pub(crate) fn read_routes(auth: AuthState) -> Router {
    Router::new()
        .route("/api/v1/roles", get(list_roles))
        .route("/api/v1/roles/{name}", get(get_role))
        .with_state(auth)
}

/// Admin-only role mutation routes (`POST /api/v1/roles`, `PATCH`/`DELETE /api/v1/roles/{name}`).
pub(crate) fn admin_routes(backend: Shared, auth: AuthState) -> Router {
    Router::new()
        .route("/api/v1/roles", post(create_role))
        .route(
            "/api/v1/roles/{name}",
            patch(update_role).delete(delete_role),
        )
        .with_state((backend, auth))
}

/// List built-in and custom RBAC roles.
///
/// Returns the three built-in presets (`viewer`, `operator`, `admin`), every custom role stored
/// on the node with its assignee counts, and the catalog of object kinds and verbs.
#[utoipa::path(
    get,
    path = "/api/v1/roles",
    tag = "auth",
    responses(
        (status = 200, body = RoleList, description = "Built-in presets, custom roles, and object kinds."),
    )
)]
pub(crate) async fn list_roles(State(auth): State<AuthState>) -> Result<Json<RoleList>, Problem> {
    blocking(move || {
        let mut items = Vec::new();
        for preset in [Role::Viewer, Role::Operator, Role::Admin] {
            items.push(builtin_info(&auth, preset)?);
        }
        for row in auth.state().roles().map_err(db)? {
            items.push(custom_info(&auth, row)?);
        }
        let kinds = ObjectKind::ALL.iter().map(|k| k.info()).collect();
        Ok(Json(RoleList { items, kinds }))
    })
    .await
}

/// Read one built-in or custom RBAC role.
///
/// Returns the role's description, permission strings, and current assignee counts, or `404` if
/// no role with that name exists.
#[utoipa::path(
    get,
    path = "/api/v1/roles/{name}",
    tag = "auth",
    params(("name" = String, Path, description = "Role name (built-in preset or custom slug)")),
    responses(
        (status = 200, body = RoleInfo, description = "Role details."),
        (status = 404, body = Problem, description = "No role with that name."),
    )
)]
pub(crate) async fn get_role(
    State(auth): State<AuthState>,
    Path(name): Path<String>,
) -> Result<Json<RoleInfo>, Problem> {
    blocking(move || {
        let lower = name.trim().to_ascii_lowercase();
        if let Some(preset) = Role::parse(&lower) {
            return builtin_info(&auth, preset).map(Json);
        }
        let Some(row) = auth.state().role(&lower).map_err(db)? else {
            return Err(Problem::not_found(format!("no role named `{name}`")));
        };
        custom_info(&auth, row).map(Json)
    })
    .await
}

/// Create a custom RBAC role.
///
/// Creates a named set of `<kind>:<verb>` permissions (at most 64 custom roles). Requires the
/// built-in `admin` role on the local network and primary node, waits until every cluster member
/// announces `custom_roles`, and is refused for agent tokens.
#[utoipa::path(
    post,
    path = "/api/v1/roles",
    tag = "auth",
    request_body = CreateRoleRequest,
    responses(
        (status = 201, body = RoleInfo, description = "Created."),
        (status = 400, body = Problem, description = "Invalid role name, description, or permission string."),
        (status = 403, body = Problem, description = "Requires built-in admin on the local network."),
        (status = 409, body = Problem, description = "Built-in name, duplicate name, 64-role cap, replica node, or cluster member too old (`upgrade_required`)."),
    )
)]
pub(crate) async fn create_role(
    State((backend, auth)): State<(Shared, AuthState)>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    b: Result<Json<CreateRoleRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<RoleInfo>), Problem> {
    refuse_relayed(&req_ext, "managing roles")?;
    auth.identity_writable()?;
    let req = body(b)?;
    let p = principal(&req_ext)?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        backend.check_custom_roles_gate()?;
        let perms = validate_permissions(&req.permissions)?;
        let row = auth
            .state()
            .create_role(&req.name, &req.description, &perms, now())
            .map_err(map_role_err)?;
        auth.record(
            &auth.actor(&p, ip, why),
            "role.create",
            &row.name,
            &serde_json::json!({
                "description": row.description,
                "permissions": row.permissions,
            }),
        );
        Ok((StatusCode::CREATED, Json(custom_info(&auth, row)?)))
    })
    .await
}

/// Update a custom RBAC role's description or permissions.
///
/// Replaces the description and/or permission set of an existing custom role and clears cached
/// HTTP Basic results so permission changes take effect immediately. Built-in roles cannot be
/// modified.
#[utoipa::path(
    patch,
    path = "/api/v1/roles/{name}",
    tag = "auth",
    params(("name" = String, Path, description = "Custom role slug")),
    request_body = UpdateRoleRequest,
    responses(
        (status = 200, body = RoleInfo, description = "Updated."),
        (status = 400, body = Problem, description = "Invalid description or permission string."),
        (status = 403, body = Problem, description = "Requires built-in admin on the local network."),
        (status = 404, body = Problem, description = "No custom role with that name."),
        (status = 409, body = Problem, description = "Built-in role or replica node."),
    )
)]
pub(crate) async fn update_role(
    State((_backend, auth)): State<(Shared, AuthState)>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    Path(name): Path<String>,
    b: Result<Json<UpdateRoleRequest>, JsonRejection>,
) -> Result<Json<RoleInfo>, Problem> {
    refuse_relayed(&req_ext, "managing roles")?;
    auth.identity_writable()?;
    let req = body(b)?;
    let p = principal(&req_ext)?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        let perms = match req.permissions.as_ref() {
            Some(list) => Some(validate_permissions(list)?),
            None => None,
        };
        let row = auth
            .state()
            .update_role(&name, req.description.as_deref(), perms.as_deref(), now())
            .map_err(map_role_err)?;
        auth.clear_basic_cache();
        auth.record(
            &auth.actor(&p, ip, why),
            "role.update",
            &row.name,
            &serde_json::json!({
                "description": row.description,
                "permissions": row.permissions,
            }),
        );
        custom_info(&auth, row).map(Json)
    })
    .await
}

/// Delete an unused custom RBAC role.
///
/// Removes a custom role from the node. Refuses with `409 Conflict` if the name is a built-in
/// role or if any local user or hosted OIDC subject is currently assigned to it.
#[utoipa::path(
    delete,
    path = "/api/v1/roles/{name}",
    tag = "auth",
    params(("name" = String, Path, description = "Custom role slug")),
    responses(
        (status = 204, description = "Deleted."),
        (status = 403, body = Problem, description = "Requires built-in admin on the local network."),
        (status = 404, body = Problem, description = "No custom role with that name."),
        (status = 409, body = Problem, description = "Built-in role, role still assigned, or replica node."),
    )
)]
pub(crate) async fn delete_role(
    State((_backend, auth)): State<(Shared, AuthState)>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    Path(name): Path<String>,
) -> Result<StatusCode, Problem> {
    refuse_relayed(&req_ext, "managing roles")?;
    auth.identity_writable()?;
    let p = principal(&req_ext)?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        auth.state().delete_role(&name).map_err(map_role_err)?;
        auth.clear_basic_cache();
        auth.record(
            &auth.actor(&p, ip, why),
            "role.delete",
            &name.to_ascii_lowercase(),
            &serde_json::json!({}),
        );
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}
