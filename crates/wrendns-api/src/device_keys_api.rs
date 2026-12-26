// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-923, FLT-006, DNS-901 (T36.8a, ADR-1177) - the keys of a roaming device:
//! `/api/v1/clients/{id}/keys`. A DoH key or a DoT label is made, rotated and revoked by an admin,
//! and its value is in the answer to the call that made it and nowhere after that. An agent may
//! list a device's keys and ask for a plan (`dryRun`), which makes nothing. Audited as
//! `device_key.create`, `device_key.rotate` and `device_key.revoke`, by key ID.

use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::Shared;
use crate::auth::routes::{body, principal, reason, remote};
use crate::auth::{Auth, Role};
use crate::problem::{Code, Problem};

/// The grace of a rotation when the call names none (ADR-1177 point 4).
pub const GRACE_SECS: u64 = 86_400;
/// The longest grace: 30 days.
pub const MAX_GRACE_SECS: u64 = 30 * 86_400;

/// The longest writer a stored key takes, in bytes: an actor name and ` via <entry node>`.
const BY_MAX: usize = 256 + 5 + 64;

/// Which of the two values a key is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKeyTransport {
    /// A DoT label: the first label of the server name that a phone's Private DNS setting takes.
    /// Sent in clear, so it opens DoT and DoQ only.
    Dot,
    /// A DoH key: the last part of the DoH address. Sent inside TLS.
    Doh,
}

/// A device key as every answer but the first shows it: never its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceKeyInfo {
    /// The key's ID: 32 hexadecimal characters that mean nothing else.
    #[schema(example = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")]
    pub key_id: String,
    pub transport: DeviceKeyTransport,
    /// When it was made (Unix seconds).
    #[schema(example = 1_800_000_000)]
    pub created: u64,
    /// After a rotation: when the old value ends (Unix seconds). Absent: it has no end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<u64>,
    /// WrenDNS Cloud holds this key as revoked, so it does not work away from home (`spec/14`
    /// §6.6). This happens after a restore from a backup that is older than the revocation:
    /// revoke it here too, or the node goes on accepting it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub revoked_in_cloud: bool,
}

/// The keys of one device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceKeys {
    /// The device's registry ID.
    #[schema(example = "dev_6f1c2a9e0b7d4c3f8a5e1d2c3b4a5f60")]
    pub id: String,
    pub keys: Vec<DeviceKeyInfo>,
    /// The most keys that a device may have.
    pub max: u32,
}

/// `POST /api/v1/clients/{id}/keys`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceKeyInput {
    pub transport: DeviceKeyTransport,
    /// Say what would be made, and make nothing. The only form that an agent may send.
    #[serde(default)]
    pub dry_run: bool,
}

/// `POST /api/v1/clients/{id}/keys/{keyId}/rotate`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceKeyRotateInput {
    /// How long the old value still works, in seconds: 0 to 2592000 (30 days). Absent: 86400.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(example = 86_400)]
    pub grace_secs: Option<u64>,
    /// Say what would be made, and make nothing. The only form that an agent may send.
    #[serde(default)]
    pub dry_run: bool,
}

/// What a call did, or with `dryRun` would do.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DeviceKeyChange {
    /// The device's registry ID.
    pub id: String,
    /// `false` for a dry run.
    pub applied: bool,
    /// What happens, in one sentence.
    pub summary: String,
    /// The configuration version after the call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_version: Option<u64>,
    /// The new key, or the one revoked. Absent for a dry run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<DeviceKeyInfo>,
    /// The new key's value: 26 characters. **Shown only here**: the node keeps a DoH key's hash
    /// alone, and no other call returns either value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

// The value is in no log line: a forwarded answer or an error may print the change.
impl std::fmt::Debug for DeviceKeyChange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceKeyChange")
            .field("id", &self.id)
            .field("applied", &self.applied)
            .field("config_version", &self.config_version)
            .field("key", &self.key)
            .field("value", &self.value.as_ref().map(|_| "(hidden)"))
            .finish_non_exhaustive()
    }
}

/// What to do, as the backend and a write forwarded to the primary take it. It holds no value: the
/// node that stores the key makes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "do")]
pub enum DeviceKeyAction {
    Create { transport: DeviceKeyTransport },
    Rotate { key_id: String, grace_secs: u64 },
    Revoke { key_id: String },
}

impl DeviceKeyAction {
    /// The audit record's action.
    #[must_use]
    pub const fn audit(&self) -> &'static str {
        match self {
            Self::Create { .. } => "device_key.create",
            Self::Rotate { .. } => "device_key.rotate",
            Self::Revoke { .. } => "device_key.revoke",
        }
    }
}

/// A checked call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKeyOp {
    /// The device's registry ID.
    pub id: String,
    pub action: DeviceKeyAction,
    #[serde(default)]
    pub dry_run: bool,
    /// Who asked (stored with the row).
    pub by: String,
    /// REQ: API-014 - the caller's role as the entry node vouches for it, checked again where the
    /// key is made. `None` is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
    /// The caller is an agent: only a dry run.
    #[serde(default)]
    pub agent: bool,
}

/// REQ: CLD-923, API-014, AGT-004 - the rules of a call, checked by the node asked and again by the node
/// that makes the key: an admin, or an agent's dry run; a registry ID; a key ID; a grace in range.
pub fn check(op: &DeviceKeyOp) -> Result<(), Problem> {
    let forbidden = |why: &str| Err(Problem::new(Code::Forbidden, why.to_owned()));
    if op.agent && !op.dry_run {
        return Err(Problem::new(
            Code::AgentNotAllowed,
            "an agent can't make, rotate or revoke a device key",
        )
        .hint("Send `dryRun: true` for a plan, and let an admin do it: the key would sit in the agent's transcript."));
    }
    match op.role {
        Some(Role::Admin) => {}
        Some(_) if op.agent => {}
        Some(_) => return forbidden("only an admin can make, rotate or revoke a device key"),
        None => return forbidden("a device key call must say the caller's role"),
    }
    if !wrendns_config::is_device_id(&op.id) {
        return Err(no_device(&op.id));
    }
    // The writer is stored with the key: a short name, as for the other writes.
    if op.by.trim().is_empty() || op.by.len() > BY_MAX || op.by.chars().any(char::is_control) {
        return Err(Problem::invalid(
            "the writer's name must be short and hold no control characters",
        ));
    }
    let key = match &op.action {
        DeviceKeyAction::Create { .. } => return Ok(()),
        DeviceKeyAction::Rotate { key_id, grace_secs } => {
            if *grace_secs > MAX_GRACE_SECS {
                return Err(Problem::invalid(format!(
                    "`graceSecs`: at most {MAX_GRACE_SECS} (30 days)"
                )));
            }
            key_id
        }
        DeviceKeyAction::Revoke { key_id } => key_id,
    };
    let is_id = key.len() == 32
        && key
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    if is_id { Ok(()) } else { Err(no_key()) }
}

/// 404 for a registry ID that no device holds.
#[must_use]
pub fn no_device(id: &str) -> Problem {
    Problem::not_found(format!("no device has the registry ID `{id}`"))
        .hint("GET /api/v1/clients lists the configured devices with their IDs.")
}

/// 404 for a key ID that is not one of the device's keys in force.
#[must_use]
pub fn no_key() -> Problem {
    Problem::not_found("the device has no key with this ID")
        .hint("GET /api/v1/clients/{id}/keys lists the device's keys.")
}

/// The read (viewers; agents: `config:read`).
pub(crate) fn read_routes(backend: Shared, auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/api/v1/clients/{id}/keys", get(list_device_keys))
        .with_state((backend, auth))
}

/// REQ: API-004, CLD-902 - an agent goes on to the handler, which lets it plan and no more; anyone else
/// needs the admin role, and on a hosted name the setting that allows an admin there.
async fn admin_or_agent(
    s: State<(Shared, Arc<Auth>)>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let agent = principal(req.extensions()).is_ok_and(|p| p.agent.is_some());
    if agent {
        next.run(req).await
    } else {
        crate::auth::routes::require_admin_guarded(s, req, next).await
    }
}

/// The changes (admin; agents plan with `dryRun`).
pub(crate) fn write_routes(backend: Shared, auth: Arc<Auth>) -> Router {
    let state = (Arc::clone(&backend), Arc::clone(&auth));
    Router::new()
        .route("/api/v1/clients/{id}/keys", post(create_device_key))
        .route(
            "/api/v1/clients/{id}/keys/{key_id}/rotate",
            post(rotate_device_key),
        )
        .route(
            "/api/v1/clients/{id}/keys/{key_id}",
            delete(revoke_device_key),
        )
        .with_state((backend, auth))
        .route_layer(axum::middleware::from_fn_with_state(state, admin_or_agent))
}

type Ctx = (Shared, Arc<Auth>);

/// Runs one call and audits it. The answer is never stored by a cache.
async fn run(
    (backend, auth): Ctx,
    headers: &HeaderMap,
    ext: &axum::http::Extensions,
    id: String,
    action: DeviceKeyAction,
    dry_run: bool,
) -> Response {
    let p = match principal(ext) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let actor = auth.actor(&p, remote(&auth, ext, headers), reason(headers));
    let op = DeviceKeyOp {
        id,
        action,
        dry_run,
        by: actor.name.clone(),
        role: Some(p.role),
        agent: p.agent.is_some(),
    };
    if let Err(e) = check(&op) {
        return e.into_response();
    }
    let (what, id) = (op.action.audit(), op.id.clone());
    match backend.device_key_op(op).await {
        Ok(c) => {
            if c.applied {
                auth.record(&actor, what, &id, &audit_detail(&c));
            }
            let mut r = Json(c).into_response();
            r.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            r
        }
        Err(e) => e.into_response(),
    }
}

/// What the audit log keeps of a change: the key's ID, transport and end, never its value.
#[must_use]
pub fn audit_detail(c: &DeviceKeyChange) -> serde_json::Value {
    serde_json::json!({ "key": c.key, "configVersion": c.config_version })
}

/// The keys of a device.
///
/// CLD-923. Each key's ID, which value it is, when it was made and, after a rotation, when the old
/// value ends. Neither a value nor its hash is in the answer. A revoked key is not listed.
#[utoipa::path(get, path = "/api/v1/clients/{id}/keys", tag = "config",
    params(("id" = String, Path, description = "The device's registry ID (`ci_…` or `dev_…`).")),
    responses(
        (status = 200, body = DeviceKeys, description = "The device's keys in force."),
        (status = 404, body = Problem, description = "No configured device has this registry ID."),
    ))]
pub(crate) async fn list_device_keys(
    State((backend, _)): State<Ctx>,
    Path(id): Path<String>,
) -> Result<Json<DeviceKeys>, Problem> {
    if !wrendns_config::is_device_id(&id) {
        return Err(no_device(&id));
    }
    backend.device_keys(&id).map(Json)
}

/// Make a DoH key or a DoT label for a device.
///
/// CLD-923, FLT-006. The answer holds the value, 26 random characters, **once**: the node keeps the
/// SHA-256 of a DoH key, and no later call returns either value. The key identifies the device on a
/// listener that asks for a key and through the home relay, from any network. A device has at most 8
/// keys and a cluster 1,024. The first key waits until every cluster member's build knows device
/// keys. Admin only; an agent may send `dryRun: true` for a plan. Audited as `device_key.create`.
#[utoipa::path(post, path = "/api/v1/clients/{id}/keys", tag = "config",
    params(("id" = String, Path, description = "The device's registry ID (`ci_…` or `dev_…`).")),
    request_body = DeviceKeyInput,
    responses(
        (status = 200, body = DeviceKeyChange, description = "The key with its value, or the plan of a dry run."),
        (status = 403, body = Problem, description = "Only an admin can make a key (an agent gets a plan with `dryRun`)."),
        (status = 404, body = Problem, description = "No configured device has this registry ID."),
        (status = 409, body = Problem, description = "The device or the cluster has its most keys, or `upgrade_required`: a member's build does not know device keys."),
    ))]
pub(crate) async fn create_device_key(
    State(ctx): State<Ctx>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    b: Result<Json<DeviceKeyInput>, JsonRejection>,
) -> Response {
    let i = match body(b) {
        Ok(i) => i,
        Err(p) => return p.into_response(),
    };
    let action = DeviceKeyAction::Create {
        transport: i.transport,
    };
    run(ctx, &headers, &ext, id, action, i.dry_run).await
}

/// Rotate a device key: make a new value, and let the old one end after a grace.
///
/// CLD-923 (ADR-1177 point 4). Both values work until `graceSecs` is over (24 hours when absent), so
/// that the device can be changed in between; 0 ends the old value at once. The answer holds the new
/// value once. A key that is in its grace already cannot be rotated again. Admin only; an agent may
/// send `dryRun: true` for a plan. Audited as `device_key.rotate`.
#[utoipa::path(post, path = "/api/v1/clients/{id}/keys/{key_id}/rotate", tag = "config",
    params(
        ("id" = String, Path, description = "The device's registry ID (`ci_…` or `dev_…`)."),
        ("key_id" = String, Path, description = "The key's ID."),
    ),
    request_body = DeviceKeyRotateInput,
    responses(
        (status = 200, body = DeviceKeyChange, description = "The new key with its value, or the plan of a dry run."),
        (status = 400, body = Problem, description = "A grace of more than 30 days."),
        (status = 403, body = Problem, description = "Only an admin can rotate a key (an agent gets a plan with `dryRun`)."),
        (status = 404, body = Problem, description = "No such device, or no such key in force."),
        (status = 409, body = Problem, description = "The key is in its grace already, or the device or the cluster has its most keys."),
    ))]
pub(crate) async fn rotate_device_key(
    State(ctx): State<Ctx>,
    Path((id, key_id)): Path<(String, String)>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    b: Result<Json<DeviceKeyRotateInput>, JsonRejection>,
) -> Response {
    let i = match body(b) {
        Ok(i) => i,
        Err(p) => return p.into_response(),
    };
    let action = DeviceKeyAction::Rotate {
        key_id,
        grace_secs: i.grace_secs.unwrap_or(GRACE_SECS),
    };
    run(ctx, &headers, &ext, id, action, i.dry_run).await
}

/// Revoke a device key.
///
/// CLD-923. The key is refused from the next query on, on every node that has the new configuration
/// version. It cannot be taken back: make a new key instead. It works while the cluster is pinned to
/// a version, too. Admin only, never for agents. Audited as `device_key.revoke`.
#[utoipa::path(delete, path = "/api/v1/clients/{id}/keys/{key_id}", tag = "config",
    params(
        ("id" = String, Path, description = "The device's registry ID (`ci_…` or `dev_…`)."),
        ("key_id" = String, Path, description = "The key's ID."),
    ),
    responses(
        (status = 200, body = DeviceKeyChange, description = "The key that was revoked."),
        (status = 403, body = Problem, description = "Only an admin can revoke a key."),
        (status = 404, body = Problem, description = "No such device, or no such key in force."),
    ))]
pub(crate) async fn revoke_device_key(
    State(ctx): State<Ctx>,
    Path((id, key_id)): Path<(String, String)>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Response {
    let action = DeviceKeyAction::Revoke { key_id };
    run(ctx, &headers, &ext, id, action, false).await
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "dev_00000000000000000000000000000001";
    const KEY: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";

    fn op(action: DeviceKeyAction, role: Role, agent: bool, dry_run: bool) -> DeviceKeyOp {
        DeviceKeyOp {
            id: ID.to_owned(),
            action,
            dry_run,
            by: "ada".to_owned(),
            role: Some(role),
            agent,
        }
    }

    // REQ: CLD-923 AC 5, API-014 - only an admin makes, rotates or revokes; an agent gets a plan and
    // nothing else, whatever its role.
    #[test]
    fn cld_923_who_may_change_a_key() {
        let all = [
            DeviceKeyAction::Create {
                transport: DeviceKeyTransport::Doh,
            },
            DeviceKeyAction::Rotate {
                key_id: KEY.into(),
                grace_secs: 0,
            },
            DeviceKeyAction::Revoke { key_id: KEY.into() },
        ];
        for a in all {
            let code = |r, agent, dry| check(&op(a.clone(), r, agent, dry)).map_err(|p| p.code);
            assert_eq!(code(Role::Admin, false, false), Ok(()));
            assert_eq!(code(Role::Operator, false, false), Err(Code::Forbidden));
            assert_eq!(code(Role::Operator, false, true), Err(Code::Forbidden));
            assert_eq!(code(Role::Admin, true, false), Err(Code::AgentNotAllowed));
            assert_eq!(code(Role::Operator, true, true), Ok(()));
            let mut no_role = op(a, Role::Admin, false, false);
            no_role.role = None;
            assert_eq!(check(&no_role).map_err(|p| p.code), Err(Code::Forbidden));
        }
    }

    // REQ: CLD-923 - a name is no registry ID, a key ID has 32 lowercase hexadecimal characters, and
    // a grace is at most 30 days.
    #[test]
    fn cld_923_a_call_is_checked() {
        let revoke = |k: &str| {
            let a = DeviceKeyAction::Revoke { key_id: k.into() };
            check(&op(a, Role::Admin, false, false)).map_err(|p| p.code)
        };
        assert_eq!(revoke(KEY), Ok(()));
        assert_eq!(revoke(&KEY.to_uppercase()), Err(Code::NotFound));
        assert_eq!(revoke(&KEY[1..]), Err(Code::NotFound));
        let rotate = |grace_secs| {
            let a = DeviceKeyAction::Rotate {
                key_id: KEY.into(),
                grace_secs,
            };
            check(&op(a, Role::Admin, false, false)).map_err(|p| p.code)
        };
        assert_eq!(rotate(MAX_GRACE_SECS), Ok(()));
        for by in ["", "a\nb", &"a".repeat(BY_MAX + 1)] {
            let a = DeviceKeyAction::Revoke { key_id: KEY.into() };
            let mut o = op(a, Role::Admin, false, false);
            o.by = by.to_owned();
            assert_eq!(check(&o).map_err(|p| p.code), Err(Code::InvalidParameter));
        }
        assert_eq!(rotate(MAX_GRACE_SECS + 1), Err(Code::InvalidParameter));
        let mut named = op(
            DeviceKeyAction::Revoke { key_id: KEY.into() },
            Role::Admin,
            false,
            false,
        );
        named.id = "tablet".into();
        assert_eq!(check(&named).map_err(|p| p.code), Err(Code::NotFound));
    }

    // REQ: CLD-923 AC 2 - the value is in the answer alone: not in the audit record, not in a log.
    #[test]
    fn cld_923_the_value_stays_out_of_audit_and_logs() {
        let c = DeviceKeyChange {
            id: ID.into(),
            applied: true,
            summary: "made".into(),
            config_version: Some(7),
            key: Some(DeviceKeyInfo {
                key_id: KEY.into(),
                transport: DeviceKeyTransport::Doh,
                created: 1,
                until: None,
                revoked_in_cloud: false,
            }),
            value: Some("abcdefghijklmnopqrstuvwxyz".into()),
        };
        let audit = audit_detail(&c).to_string();
        assert!(audit.contains(KEY));
        for s in [audit, format!("{c:?}")] {
            assert!(!s.contains("abcdefghijklmnopqrstuvwxyz"), "{s}");
        }
    }
}
