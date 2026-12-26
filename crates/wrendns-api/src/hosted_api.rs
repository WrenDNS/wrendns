// SPDX-License-Identifier: AGPL-3.0-or-later
//! Hosted OIDC sign-in verification and LAN-only administrator routes (REQ: API-004, API-016,
//! CLD-902; T36.6, ADR-1049, ADR-1065, ADR-1067).
//!
//! - `POST /api/v1/auth/hosted/verify` — public second-factor verification completing a relayed
//!   hosted OIDC sign-in (TOTP or `WebAuthn` passkey, bound by factor cookie).
//! - `/api/v1/auth/hosted/totp/*` & `/api/v1/auth/hosted/passkeys/*` — LAN-only self-service node
//!   factor enrollment for an approved hosted user's own session.
//! - `/api/v1/cloud/hosted*` — admin-only management of pending subjects, subject-to-role
//!   mappings, node-local `max_role` / `verified_custom_hosts` / `sync_allowlist`, per-subject
//!   node factors, and CT-alert acknowledgement. All mutating routes require an interactive admin
//!   session created directly on the LAN (`session_made_on_lan`), and every route is refused for
//!   agent tokens (`403 agent_not_allowed`, zero MCP tools).

use std::sync::Arc;

use axum::Router;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{delete, get, post, put};

use crate::auth::hosted::{
    ApprovePendingRequest, CtAlertAckRequest, HostedAuthState, HostedPasskeyInfo,
    HostedSettingsUpdateRequest, HostedSubjectInfo, HostedVerifyRequest, HostedVerifyResponse,
    PasskeyRegisterBeginResponse, PasskeyRegisterFinishRequest, SessionAuthKind,
    UpsertHostedSubjectRequest, normalize_host,
};
use crate::auth::routes::{
    TotpCode, TotpSetup, body, factor_cookie, factor_cookie_from, is_https, principal, reason,
    remote, require_lan_admin_session, session_cookie, session_made_on_lan,
};
use crate::auth::{Auth, RelayContext, Role, crypto};
use crate::problem::{Code, Problem};

type AuthState = Arc<Auth>;

const ISSUER_LABEL: &str = "WrenDNS";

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
fn db(e: wrendns_store::state::StateError) -> Problem {
    Problem::internal(e.to_string())
}

/// Public route: completes a relayed hosted OIDC sign-in with a node-held second factor.
pub(crate) fn public_routes(auth: AuthState) -> Router {
    Router::new()
        .route("/api/v1/auth/hosted/verify", post(hosted_verify))
        .with_state(auth)
}

/// Self-service LAN-only routes for a hosted user to enroll their own TOTP or passkey.
pub(crate) fn self_service_routes(auth: AuthState) -> Router {
    Router::new()
        .route("/api/v1/auth/hosted/totp/setup", post(self_totp_setup))
        .route("/api/v1/auth/hosted/totp/enable", post(self_totp_enable))
        .route(
            "/api/v1/auth/hosted/passkeys/begin",
            post(self_passkey_begin),
        )
        .route(
            "/api/v1/auth/hosted/passkeys/finish",
            post(self_passkey_finish),
        )
        .with_state(auth)
}

/// Admin-only routes for managing hosted subjects, pending approvals, settings, factors, and CT
/// alerts. Every mutating route requires `session_made_on_lan`; zero agent scopes, zero MCP tools.
pub(crate) fn admin_routes(backend: crate::Shared, auth: AuthState) -> Router {
    let role_assign = Router::new()
        .route(
            "/api/v1/cloud/hosted/pending/{subject}/approve",
            post(approve_pending),
        )
        .route(
            "/api/v1/cloud/hosted/subjects/{subject}",
            put(upsert_subject),
        )
        .with_state((backend, Arc::clone(&auth)));
    Router::new()
        .route("/api/v1/cloud/hosted", get(get_hosted_state))
        .route(
            "/api/v1/cloud/hosted/pending/{subject}",
            delete(reject_pending),
        )
        .route(
            "/api/v1/cloud/hosted/subjects/{subject}",
            delete(delete_subject),
        )
        .route(
            "/api/v1/cloud/hosted/subjects/{subject}/totp/setup",
            post(admin_subject_totp_setup),
        )
        .route(
            "/api/v1/cloud/hosted/subjects/{subject}/totp/enable",
            post(admin_subject_totp_enable),
        )
        .route(
            "/api/v1/cloud/hosted/subjects/{subject}/totp",
            delete(admin_subject_totp_disable),
        )
        .route(
            "/api/v1/cloud/hosted/subjects/{subject}/passkeys/begin",
            post(admin_subject_passkey_begin),
        )
        .route(
            "/api/v1/cloud/hosted/subjects/{subject}/passkeys/finish",
            post(admin_subject_passkey_finish),
        )
        .route(
            "/api/v1/cloud/hosted/subjects/{subject}/passkeys/{credential_id}",
            delete(admin_subject_passkey_delete),
        )
        .route("/api/v1/cloud/hosted/settings", put(update_hosted_settings))
        .route("/api/v1/cloud/hosted/ct-alert/ack", post(ack_ct_alert))
        .with_state(auth)
        .merge(role_assign)
}

fn require_self_lan_hosted_subject(
    auth: &Auth,
    req_ext: &axum::http::Extensions,
    headers: &HeaderMap,
    what: &str,
) -> Result<(crate::auth::Principal, String), Problem> {
    let p = principal(req_ext)?;
    if p.agent.is_some() {
        return Err(Problem::new(
            Code::AgentNotAllowed,
            format!("{what} is not available to agents"),
        ));
    }
    if crate::auth::is_relayed(req_ext) {
        return Err(Problem::new(
            Code::RemoteNotAllowed,
            format!("{what} can't be done through the remote connection"),
        )
        .hint("Sign in to the node's own web UI on your local network."));
    }
    if !session_made_on_lan(auth, &p, req_ext, headers) {
        return Err(Problem::new(
            Code::LanSessionRequired,
            format!("{what} requires a session created directly on the local network"),
        ));
    }
    let subject = p
        .session
        .as_ref()
        .filter(|s| s.auth_kind == SessionAuthKind::HostedOidc)
        .and_then(|s| s.hosted_subject.clone())
        .ok_or_else(|| {
            Problem::new(
                Code::Forbidden,
                "this endpoint is only for signed-in hosted OIDC sessions",
            )
        })?;
    Ok((p, subject))
}

fn build_subject_info(auth: &Auth, subject: &str) -> Result<HostedSubjectInfo, Problem> {
    let state = auth.hosted_auth_state(now())?;
    state
        .subjects
        .into_iter()
        .find(|s| s.subject == subject)
        .ok_or_else(|| Problem::not_found(format!("no mapped hosted subject `{subject}`")))
}

// ---- Public relayed factor verification

/// Complete relayed hosted sign-in with a node-held second factor.
///
/// Verifies a node-enrolled TOTP code or `WebAuthn` passkey assertion against the single-use
/// challenge issued by the hosted OIDC callback (bound by the `__Host-wrendns_factor` cookie).
/// Enforces per-account relayed step-up lockout across rotating client addresses and refuses while
/// an unacknowledged CT alert is active. Sets the relayed session cookie on success.
#[utoipa::path(
    post,
    path = "/api/v1/auth/hosted/verify",
    tag = "auth",
    request_body = HostedVerifyRequest,
    responses(
        (status = 200, body = HostedVerifyResponse, description = "Verified: relayed session cookie set."),
        (status = 400, body = Problem, description = "Malformed request body."),
        (status = 401, body = Problem, description = "Expired challenge, wrong browser binding, or invalid TOTP/passkey."),
        (status = 403, body = Problem, description = "Refused (for example, `ct_alert_active` or disabled subject)."),
        (status = 429, body = Problem, description = "Too many failed second-factor attempts for this account."),
    )
)]
pub(crate) async fn hosted_verify(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    b: Result<Json<HostedVerifyRequest>, JsonRejection>,
) -> Result<Response, Problem> {
    let req = body(b)?;
    let ip = remote(&auth, &req_ext, &headers);
    let relay = req_ext.get::<RelayContext>().copied();
    let https = is_https(&auth, &req_ext, &headers);
    let ttl = auth.settings().session_ttl_secs;
    let browser = factor_cookie_from(&headers);
    let (sess, resp) =
        blocking(move || auth.verify_hosted_factor(&req, browser.as_deref(), ip, relay, now()))
            .await?;
    let mut r = Json(resp).into_response();
    let h = r.headers_mut();
    h.append(header::SET_COOKIE, session_cookie(&sess, ttl, https));
    h.append(header::SET_COOKIE, factor_cookie("", 0, https));
    Ok(r)
}

// ---- Self-service LAN factor enrollment (hosted users)

/// Start node-held TOTP enrollment for the signed-in hosted user.
///
/// Generates a fresh TOTP secret and `otpauth://` URI for the signed-in hosted subject; requires
/// a session created directly on the local network (`session_made_on_lan`) and refuses agents.
#[utoipa::path(
    post,
    path = "/api/v1/auth/hosted/totp/setup",
    tag = "auth",
    responses(
        (status = 200, body = TotpSetup, description = "Secret and otpauth URL; confirm with `/api/v1/auth/hosted/totp/enable`."),
        (status = 403, body = Problem, description = "Requires a LAN hosted OIDC session."),
    )
)]
pub(crate) async fn self_totp_setup(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
) -> Result<Json<TotpSetup>, Problem> {
    let (_, subject) =
        require_self_lan_hosted_subject(&auth, &req_ext, &headers, "enrolling TOTP")?;
    auth.identity_writable()?;
    blocking(move || {
        let Some(hs) = auth.state().hosted_subject(&subject).map_err(db)? else {
            return Err(Problem::not_found(format!(
                "no mapped hosted subject `{subject}`"
            )));
        };
        let secret = crypto::new_totp_secret();
        auth.state()
            .set_hosted_totp(&subject, Some(&secret), false, now())
            .map_err(db)?;
        let account = hs.email.as_deref().unwrap_or(&subject);
        let url = crypto::otpauth_url(ISSUER_LABEL, account, &secret);
        Ok(Json(TotpSetup {
            secret_base32: crypto::base32(&secret),
            otpauth_url: url,
        }))
    })
    .await
}

/// Enable node-held TOTP for the signed-in hosted user.
///
/// Verifies a 6-digit TOTP code against the staged secret and activates TOTP as a node-held second
/// factor for future relayed sign-ins; requires a LAN session and refuses agents.
#[utoipa::path(
    post,
    path = "/api/v1/auth/hosted/totp/enable",
    tag = "auth",
    request_body = TotpCode,
    responses(
        (status = 204, description = "TOTP enabled."),
        (status = 401, body = Problem, description = "Wrong or reused TOTP code."),
        (status = 403, body = Problem, description = "Requires a LAN hosted OIDC session."),
    )
)]
pub(crate) async fn self_totp_enable(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    b: Result<Json<TotpCode>, JsonRejection>,
) -> Result<StatusCode, Problem> {
    let (p, subject) = require_self_lan_hosted_subject(&auth, &req_ext, &headers, "enabling TOTP")?;
    auth.identity_writable()?;
    let req = body(b)?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        enable_hosted_totp_for(&auth, &subject, &req.code, &p, ip, why)?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// Begin node-held passkey registration for the signed-in hosted user.
///
/// Issues a single-use `WebAuthn` registration challenge scoped to the tenant's `<slug>.<suffix>`
/// Relying Party ID; requires a session created directly on the local network and refuses agents.
#[utoipa::path(
    post,
    path = "/api/v1/auth/hosted/passkeys/begin",
    tag = "auth",
    responses(
        (status = 200, body = PasskeyRegisterBeginResponse, description = "WebAuthn registration options scoped to `<slug>.<suffix>`."),
        (status = 403, body = Problem, description = "Requires a LAN hosted OIDC session."),
    )
)]
pub(crate) async fn self_passkey_begin(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
) -> Result<Json<PasskeyRegisterBeginResponse>, Problem> {
    let (_, subject) =
        require_self_lan_hosted_subject(&auth, &req_ext, &headers, "enrolling a passkey")?;
    auth.identity_writable()?;
    blocking(move || auth.begin_hosted_passkey_registration(&subject).map(Json)).await
}

/// Finish node-held passkey registration for the signed-in hosted user.
///
/// Verifies the `WebAuthn` registration response (`ES256` or `EdDSA`) against the pending challenge
/// and stores the public key on the node for relayed sign-ins; requires a LAN session.
#[utoipa::path(
    post,
    path = "/api/v1/auth/hosted/passkeys/finish",
    tag = "auth",
    request_body = PasskeyRegisterFinishRequest,
    responses(
        (status = 201, body = HostedPasskeyInfo, description = "Registered."),
        (status = 400, body = Problem, description = "Invalid passkey payload."),
        (status = 403, body = Problem, description = "Requires a LAN hosted OIDC session."),
    )
)]
pub(crate) async fn self_passkey_finish(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    b: Result<Json<PasskeyRegisterFinishRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<HostedPasskeyInfo>), Problem> {
    let (p, subject) =
        require_self_lan_hosted_subject(&auth, &req_ext, &headers, "enrolling a passkey")?;
    auth.identity_writable()?;
    let req = body(b)?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        let info = auth.finish_hosted_passkey_registration(&subject, &req, now())?;
        auth.record(
            &auth.actor(&p, ip, why),
            "hosted.passkey.add",
            &subject,
            &serde_json::json!({ "credentialId": info.credential_id, "label": info.label, "rpId": info.rp_id, "alg": info.alg }),
        );
        Ok((StatusCode::CREATED, Json(info)))
    })
    .await
}

// ---- Admin routes (LAN-only, never for agents, zero MCP tools)

/// Inspect hosted sign-in mappings, pending approvals, settings, and CT-alert state (admin only).
///
/// Refused for agent tokens (`403 agent_not_allowed`).
#[utoipa::path(
    get,
    path = "/api/v1/cloud/hosted",
    tag = "cloud",
    responses(
        (status = 200, body = HostedAuthState, description = "Current hosted sign-in state."),
        (status = 403, body = Problem, description = "Admin session required; refused for agents."),
    )
)]
pub(crate) async fn get_hosted_state(
    State(auth): State<AuthState>,
    req_ext: axum::http::Extensions,
) -> Result<Json<HostedAuthState>, Problem> {
    let p = principal(&req_ext)?;
    if p.agent.is_some() {
        return Err(Problem::new(
            Code::AgentNotAllowed,
            "hosted sign-in administration is not available to agents",
        ));
    }
    blocking(move || auth.hosted_auth_state(now()).map(Json)).await
}

/// Approve a pending hosted subject and assign a local role.
///
/// Moves an unmapped hosted subject out of the pending queue into the node's subject-to-role
/// table with the chosen local role; requires an interactive LAN admin session and refuses agents.
#[utoipa::path(
    post,
    path = "/api/v1/cloud/hosted/pending/{subject}/approve",
    tag = "cloud",
    params(("subject" = String, Path, description = "Portal-minted subject ID (`sub`)")),
    request_body = ApprovePendingRequest,
    responses(
        (status = 200, body = HostedSubjectInfo, description = "Approved and mapped."),
        (status = 403, body = Problem, description = "Requires a LAN interactive admin session (`lan_session_required`, `remote_not_allowed`, or `agent_not_allowed`)."),
        (status = 404, body = Problem, description = "No unexpired pending entry for that subject."),
    )
)]
pub(crate) async fn approve_pending(
    State((backend, auth)): State<(crate::Shared, AuthState)>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    Path(subject): Path<String>,
    b: Result<Json<ApprovePendingRequest>, JsonRejection>,
) -> Result<Json<HostedSubjectInfo>, Problem> {
    let p = principal(&req_ext)?;
    require_lan_admin_session(&auth, &p, &req_ext, &headers, "approving hosted subjects")?;
    auth.identity_writable()?;
    let req = body(b)?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        let (role_name, is_custom) = auth.validate_role_name(&req.role)?;
        if is_custom {
            backend.check_custom_roles_gate()?;
        }
        let ts = now();
        let Some(pending) = auth.state().hosted_pending(&subject, ts).map_err(db)? else {
            return Err(Problem::not_found(format!(
                "no pending hosted subject `{subject}`"
            )));
        };
        auth.state()
            .upsert_hosted_subject(
                &pending.subject,
                &pending.issuer,
                &role_name,
                pending.email.as_deref(),
                false,
                &p.username,
                ts,
            )
            .map_err(db)?;
        auth.record(
            &auth.actor(&p, ip, why),
            "hosted.subject.approve",
            &subject,
            &serde_json::json!({ "issuer": pending.issuer, "role": role_name }),
        );
        build_subject_info(&auth, &subject).map(Json)
    })
    .await
}

/// Reject and remove a pending hosted subject.
///
/// Deletes an unapproved hosted subject from the node's pending queue without creating any local
/// account or role mapping; requires an interactive LAN admin session and refuses agents.
#[utoipa::path(
    delete,
    path = "/api/v1/cloud/hosted/pending/{subject}",
    tag = "cloud",
    params(("subject" = String, Path, description = "Portal-minted subject ID (`sub`)")),
    responses(
        (status = 204, description = "Removed."),
        (status = 403, body = Problem, description = "Requires a LAN interactive admin session."),
        (status = 404, body = Problem, description = "Not found."),
    )
)]
pub(crate) async fn reject_pending(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    Path(subject): Path<String>,
) -> Result<StatusCode, Problem> {
    let p = principal(&req_ext)?;
    require_lan_admin_session(&auth, &p, &req_ext, &headers, "rejecting hosted subjects")?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        if !auth.state().delete_hosted_pending(&subject).map_err(db)? {
            return Err(Problem::not_found(format!(
                "no pending hosted subject `{subject}`"
            )));
        }
        auth.record(
            &auth.actor(&p, ip, why),
            "hosted.subject.reject",
            &subject,
            &serde_json::json!({}),
        );
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// Create or update a hosted subject-to-role mapping.
///
/// Maps a portal-minted subject ID (`sub`) to a local role (capped by `maxRole`) or disables an
/// existing subject; requires an interactive LAN admin session and refuses agents.
#[utoipa::path(
    put,
    path = "/api/v1/cloud/hosted/subjects/{subject}",
    tag = "cloud",
    params(("subject" = String, Path, description = "Portal-minted subject ID (`sub`)")),
    request_body = UpsertHostedSubjectRequest,
    responses(
        (status = 200, body = HostedSubjectInfo, description = "Saved."),
        (status = 400, body = Problem, description = "Invalid subject or missing issuer."),
        (status = 403, body = Problem, description = "Requires a LAN interactive admin session."),
    )
)]
pub(crate) async fn upsert_subject(
    State((backend, auth)): State<(crate::Shared, AuthState)>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    Path(subject): Path<String>,
    b: Result<Json<UpsertHostedSubjectRequest>, JsonRejection>,
) -> Result<Json<HostedSubjectInfo>, Problem> {
    let p = principal(&req_ext)?;
    require_lan_admin_session(&auth, &p, &req_ext, &headers, "managing hosted subjects")?;
    auth.identity_writable()?;
    let req = body(b)?;
    let subject = subject.trim().to_owned();
    if subject.is_empty() || subject.len() > 256 || subject.chars().any(char::is_control) {
        return Err(Problem::invalid("`subject`: 1-256 characters"));
    }
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        let (role_name, is_custom) = auth.validate_role_name(&req.role)?;
        if is_custom {
            backend.check_custom_roles_gate()?;
        }
        let ts = now();
        let existing = auth.state().hosted_subject(&subject).map_err(db)?;
        let issuer = req
            .issuer
            .or_else(|| existing.as_ref().map(|e| e.issuer.clone()))
            .or_else(|| auth.hosted_issuer())
            .ok_or_else(|| {
                Problem::invalid("`issuer` is required when no hosted OIDC provider is active")
            })?;
        let disabled = req
            .disabled
            .unwrap_or_else(|| existing.as_ref().is_some_and(|e| e.disabled));
        auth.state()
            .upsert_hosted_subject(
                &subject,
                &issuer,
                &role_name,
                req.email.as_deref(),
                disabled,
                &p.username,
                ts,
            )
            .map_err(db)?;
        if disabled {
            let _ = auth.state().delete_hosted_subject_sessions(&subject);
        }
        auth.record(
            &auth.actor(&p, ip, why),
            "hosted.subject.upsert",
            &subject,
            &serde_json::json!({ "issuer": issuer, "role": role_name, "disabled": disabled }),
        );
        build_subject_info(&auth, &subject).map(Json)
    })
    .await
}

/// Revoke a hosted subject mapping, its node factors, and its active sessions.
///
/// Removes the subject from the node's approval table, deletes its TOTP secret and passkeys, and
/// immediately ends all sessions belonging to that subject; requires a LAN admin session.
#[utoipa::path(
    delete,
    path = "/api/v1/cloud/hosted/subjects/{subject}",
    tag = "cloud",
    params(("subject" = String, Path, description = "Portal-minted subject ID (`sub`)")),
    responses(
        (status = 204, description = "Revoked."),
        (status = 403, body = Problem, description = "Requires a LAN interactive admin session."),
        (status = 404, body = Problem, description = "Not found."),
    )
)]
pub(crate) async fn delete_subject(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    Path(subject): Path<String>,
) -> Result<StatusCode, Problem> {
    let p = principal(&req_ext)?;
    require_lan_admin_session(&auth, &p, &req_ext, &headers, "revoking hosted subjects")?;
    auth.identity_writable()?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        if !auth.state().delete_hosted_subject(&subject).map_err(db)? {
            return Err(Problem::not_found(format!(
                "no mapped hosted subject `{subject}`"
            )));
        }
        auth.record(
            &auth.actor(&p, ip, why),
            "hosted.subject.revoke",
            &subject,
            &serde_json::json!({}),
        );
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// Start TOTP enrollment for a mapped hosted subject.
///
/// Generates a fresh node-held TOTP secret and `otpauth://` URI for an approved hosted subject;
/// requires an interactive LAN admin session and refuses agent tokens.
#[utoipa::path(
    post,
    path = "/api/v1/cloud/hosted/subjects/{subject}/totp/setup",
    tag = "cloud",
    params(("subject" = String, Path, description = "Portal-minted subject ID (`sub`)")),
    responses(
        (status = 200, body = TotpSetup, description = "TOTP secret and otpauth URL."),
        (status = 403, body = Problem, description = "Requires a LAN interactive admin session."),
        (status = 404, body = Problem, description = "Not found."),
    )
)]
pub(crate) async fn admin_subject_totp_setup(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    Path(subject): Path<String>,
) -> Result<Json<TotpSetup>, Problem> {
    let p = principal(&req_ext)?;
    require_lan_admin_session(
        &auth,
        &p,
        &req_ext,
        &headers,
        "enrolling a hosted subject's TOTP",
    )?;
    auth.identity_writable()?;
    blocking(move || {
        let Some(hs) = auth.state().hosted_subject(&subject).map_err(db)? else {
            return Err(Problem::not_found(format!(
                "no mapped hosted subject `{subject}`"
            )));
        };
        let secret = crypto::new_totp_secret();
        auth.state()
            .set_hosted_totp(&subject, Some(&secret), false, now())
            .map_err(db)?;
        let account = hs.email.as_deref().unwrap_or(&subject);
        let url = crypto::otpauth_url(ISSUER_LABEL, account, &secret);
        Ok(Json(TotpSetup {
            secret_base32: crypto::base32(&secret),
            otpauth_url: url,
        }))
    })
    .await
}

/// Confirm and enable TOTP for a mapped hosted subject.
///
/// Verifies a 6-digit TOTP code against the subject's staged secret and enables node-held TOTP
/// for relayed sign-ins; requires an interactive LAN admin session and refuses agent tokens.
#[utoipa::path(
    post,
    path = "/api/v1/cloud/hosted/subjects/{subject}/totp/enable",
    tag = "cloud",
    params(("subject" = String, Path, description = "Portal-minted subject ID (`sub`)")),
    request_body = TotpCode,
    responses(
        (status = 204, description = "TOTP enabled."),
        (status = 401, body = Problem, description = "Wrong or reused TOTP code."),
        (status = 403, body = Problem, description = "Requires a LAN interactive admin session."),
        (status = 404, body = Problem, description = "Not found."),
    )
)]
pub(crate) async fn admin_subject_totp_enable(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    Path(subject): Path<String>,
    b: Result<Json<TotpCode>, JsonRejection>,
) -> Result<StatusCode, Problem> {
    let p = principal(&req_ext)?;
    require_lan_admin_session(
        &auth,
        &p,
        &req_ext,
        &headers,
        "enabling a hosted subject's TOTP",
    )?;
    auth.identity_writable()?;
    let req = body(b)?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        enable_hosted_totp_for(&auth, &subject, &req.code, &p, ip, why)?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

fn enable_hosted_totp_for(
    auth: &Auth,
    subject: &str,
    code: &str,
    p: &crate::auth::Principal,
    ip: std::net::IpAddr,
    why: Option<String>,
) -> Result<(), Problem> {
    let ts = now();
    let Some(hs) = auth.state().hosted_subject(subject).map_err(db)? else {
        return Err(Problem::not_found(format!(
            "no mapped hosted subject `{subject}`"
        )));
    };
    let Some(secret) = hs.totp_secret.as_deref() else {
        return Err(Problem::new(
            Code::Conflict,
            "start TOTP setup before enabling it",
        ));
    };
    let Some(step) = crypto::totp_step(secret, code, ts) else {
        return Err(Problem::new(
            Code::Unauthorized,
            "wrong or expired TOTP code",
        ));
    };
    auth.state()
        .set_hosted_totp(subject, Some(secret), true, ts)
        .map_err(db)?;
    let _ = auth.state().advance_hosted_totp_step(subject, step);
    auth.record(
        &auth.actor(p, ip, why),
        "hosted.totp.enable",
        subject,
        &serde_json::json!({}),
    );
    Ok(())
}

/// Revoke TOTP for a mapped hosted subject.
///
/// Clears the subject's node-held TOTP secret and ends relayed sessions if no other node-held
/// factor remains enrolled; requires an interactive LAN admin session and refuses agent tokens.
#[utoipa::path(
    delete,
    path = "/api/v1/cloud/hosted/subjects/{subject}/totp",
    tag = "cloud",
    params(("subject" = String, Path, description = "Portal-minted subject ID (`sub`)")),
    responses(
        (status = 204, description = "TOTP disabled."),
        (status = 403, body = Problem, description = "Requires a LAN interactive admin session."),
        (status = 404, body = Problem, description = "Not found."),
    )
)]
pub(crate) async fn admin_subject_totp_disable(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    Path(subject): Path<String>,
) -> Result<StatusCode, Problem> {
    let p = principal(&req_ext)?;
    require_lan_admin_session(
        &auth,
        &p,
        &req_ext,
        &headers,
        "revoking a hosted subject's TOTP",
    )?;
    auth.identity_writable()?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        if !auth
            .state()
            .set_hosted_totp(&subject, None, false, now())
            .map_err(db)?
        {
            return Err(Problem::not_found(format!(
                "no mapped hosted subject `{subject}`"
            )));
        }
        if !auth
            .state()
            .hosted_subject_has_factor(&subject)
            .map_err(db)?
        {
            let _ = auth.state().delete_hosted_subject_sessions(&subject);
        }
        auth.record(
            &auth.actor(&p, ip, why),
            "hosted.totp.disable",
            &subject,
            &serde_json::json!({}),
        );
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// Begin passkey registration for a mapped hosted subject.
///
/// Issues a single-use `WebAuthn` registration challenge scoped to `<slug>.<suffix>` for an
/// approved hosted subject; requires an interactive LAN admin session and refuses agent tokens.
#[utoipa::path(
    post,
    path = "/api/v1/cloud/hosted/subjects/{subject}/passkeys/begin",
    tag = "cloud",
    params(("subject" = String, Path, description = "Portal-minted subject ID (`sub`)")),
    responses(
        (status = 200, body = PasskeyRegisterBeginResponse, description = "WebAuthn registration options."),
        (status = 403, body = Problem, description = "Requires a LAN interactive admin session."),
        (status = 404, body = Problem, description = "Not found."),
    )
)]
pub(crate) async fn admin_subject_passkey_begin(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    Path(subject): Path<String>,
) -> Result<Json<PasskeyRegisterBeginResponse>, Problem> {
    let p = principal(&req_ext)?;
    require_lan_admin_session(
        &auth,
        &p,
        &req_ext,
        &headers,
        "enrolling a hosted subject's passkey",
    )?;
    auth.identity_writable()?;
    blocking(move || auth.begin_hosted_passkey_registration(&subject).map(Json)).await
}

/// Complete passkey registration for a mapped hosted subject.
///
/// Verifies the `WebAuthn` registration response (`ES256` or `EdDSA`) and stores the public key on
/// this node; requires an interactive LAN admin session and refuses agent tokens.
#[utoipa::path(
    post,
    path = "/api/v1/cloud/hosted/subjects/{subject}/passkeys/finish",
    tag = "cloud",
    params(("subject" = String, Path, description = "Portal-minted subject ID (`sub`)")),
    request_body = PasskeyRegisterFinishRequest,
    responses(
        (status = 201, body = HostedPasskeyInfo, description = "Registered."),
        (status = 400, body = Problem, description = "Invalid passkey payload."),
        (status = 403, body = Problem, description = "Requires a LAN interactive admin session."),
    )
)]
pub(crate) async fn admin_subject_passkey_finish(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    Path(subject): Path<String>,
    b: Result<Json<PasskeyRegisterFinishRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<HostedPasskeyInfo>), Problem> {
    let p = principal(&req_ext)?;
    require_lan_admin_session(
        &auth,
        &p,
        &req_ext,
        &headers,
        "enrolling a hosted subject's passkey",
    )?;
    auth.identity_writable()?;
    let req = body(b)?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        let info = auth.finish_hosted_passkey_registration(&subject, &req, now())?;
        auth.record(
            &auth.actor(&p, ip, why),
            "hosted.passkey.add",
            &subject,
            &serde_json::json!({ "credentialId": info.credential_id, "label": info.label, "rpId": info.rp_id, "alg": info.alg }),
        );
        Ok((StatusCode::CREATED, Json(info)))
    })
    .await
}

/// Revoke a registered passkey for a mapped hosted subject.
///
/// Removes the named passkey credential from this node and ends relayed sessions if the subject
/// no longer holds any node factor; requires an interactive LAN admin session and refuses agents.
#[utoipa::path(
    delete,
    path = "/api/v1/cloud/hosted/subjects/{subject}/passkeys/{credential_id}",
    tag = "cloud",
    params(
        ("subject" = String, Path, description = "Portal-minted subject ID (`sub`)"),
        ("credential_id" = String, Path, description = "Passkey credential ID"),
    ),
    responses(
        (status = 204, description = "Passkey removed."),
        (status = 403, body = Problem, description = "Requires a LAN interactive admin session."),
        (status = 404, body = Problem, description = "Not found."),
    )
)]
pub(crate) async fn admin_subject_passkey_delete(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    Path((subject, credential_id)): Path<(String, String)>,
) -> Result<StatusCode, Problem> {
    let p = principal(&req_ext)?;
    require_lan_admin_session(
        &auth,
        &p,
        &req_ext,
        &headers,
        "revoking a hosted subject's passkey",
    )?;
    auth.identity_writable()?;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        if !auth
            .state()
            .delete_hosted_passkey(&subject, &credential_id)
            .map_err(db)?
        {
            return Err(Problem::not_found(format!(
                "no passkey `{credential_id}` for `{subject}`"
            )));
        }
        if !auth
            .state()
            .hosted_subject_has_factor(&subject)
            .map_err(db)?
        {
            let _ = auth.state().delete_hosted_subject_sessions(&subject);
        }
        auth.record(
            &auth.actor(&p, ip, why),
            "hosted.passkey.delete",
            &subject,
            &serde_json::json!({ "credentialId": credential_id }),
        );
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// Update node-local hosted sign-in settings.
///
/// Updates node-local `maxRole`, `verifiedCustomHosts`, and `syncAllowlist` controlling hosted
/// role caps and hosted-name write guards; requires an interactive LAN admin session.
#[utoipa::path(
    put,
    path = "/api/v1/cloud/hosted/settings",
    tag = "cloud",
    request_body = HostedSettingsUpdateRequest,
    responses(
        (status = 200, body = HostedAuthState, description = "Updated hosted sign-in state."),
        (status = 400, body = Problem, description = "Invalid hostname or sync kind."),
        (status = 403, body = Problem, description = "Requires a LAN interactive admin session."),
    )
)]
pub(crate) async fn update_hosted_settings(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    b: Result<Json<HostedSettingsUpdateRequest>, JsonRejection>,
) -> Result<Json<HostedAuthState>, Problem> {
    let p = principal(&req_ext)?;
    require_lan_admin_session(
        &auth,
        &p,
        &req_ext,
        &headers,
        "changing hosted sign-in settings",
    )?;
    let req = body(b)?;
    let verified_hosts = match req.verified_custom_hosts {
        Some(hosts) => {
            let mut clean = Vec::with_capacity(hosts.len());
            for h in hosts {
                let norm = normalize_host(&h).ok_or_else(|| {
                    Problem::invalid(format!(
                        "`verifiedCustomHosts`: `{h}` is not a valid hostname"
                    ))
                })?;
                if !clean.contains(&norm) {
                    clean.push(norm);
                }
            }
            Some(clean)
        }
        None => None,
    };
    let sync_kinds = match req.sync_allowlist {
        Some(kinds) => {
            let mut clean = Vec::with_capacity(kinds.len());
            for k in kinds {
                let k = k.trim().to_ascii_lowercase();
                if k.is_empty()
                    || k.len() > 64
                    || !k.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.'
                    })
                {
                    return Err(Problem::invalid(format!(
                        "`syncAllowlist`: `{k}` is not a valid configuration kind"
                    )));
                }
                if !clean.contains(&k) {
                    clean.push(k);
                }
            }
            Some(clean)
        }
        None => None,
    };
    let max_role: Option<Role> = req.max_role;
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        auth.state()
            .update_hosted_settings(
                max_role.map(Role::as_str),
                verified_hosts.as_deref(),
                sync_kinds.as_deref(),
            )
            .map_err(db)?;
        auth.record(
            &auth.actor(&p, ip, why),
            "hosted.settings.update",
            "hosted",
            &serde_json::json!({
                "maxRole": max_role.map(Role::as_str),
                "verifiedCustomHosts": verified_hosts,
                "syncAllowlist": sync_kinds,
            }),
        );
        auth.hosted_auth_state(now()).map(Json)
    })
    .await
}

/// Acknowledge an active Certificate Transparency alert on the LAN.
///
/// Clears the unacknowledged CT-alert block and re-enables relayed hosted sign-in after a local
/// administrator inspects the certificate event (REQ: API-004, CLD-902; T36.6 AC 8).
#[utoipa::path(
    post,
    path = "/api/v1/cloud/hosted/ct-alert/ack",
    tag = "cloud",
    request_body(content = Option<CtAlertAckRequest>, description = "Optional acknowledgement note."),
    responses(
        (status = 200, body = HostedAuthState, description = "CT alert acknowledged; relayed sign-in re-enabled."),
        (status = 403, body = Problem, description = "Requires a LAN interactive admin session."),
        (status = 409, body = Problem, description = "The certificate watch raised it: acknowledge the certificate itself."),
    )
)]
pub(crate) async fn ack_ct_alert(
    State(auth): State<AuthState>,
    headers: HeaderMap,
    req_ext: axum::http::Extensions,
    body: Result<Json<CtAlertAckRequest>, JsonRejection>,
) -> Result<Json<HostedAuthState>, Problem> {
    let p = principal(&req_ext)?;
    require_lan_admin_session(
        &auth,
        &p,
        &req_ext,
        &headers,
        "acknowledging a Certificate Transparency alert",
    )?;
    let req: CtAlertAckRequest = match body {
        Ok(Json(v)) => v,
        Err(JsonRejection::MissingJsonContentType(_)) => CtAlertAckRequest::default(),
        Err(JsonRejection::JsonSyntaxError(e))
            if e.body_text()
                .contains("EOF while parsing a value at line 1 column 0") =>
        {
            CtAlertAckRequest::default()
        }
        Err(_) => return Err(Problem::invalid("the request body isn't valid JSON")),
    };
    let (ip, why) = (remote(&auth, &req_ext, &headers), reason(&headers));
    blocking(move || {
        let ts = now();
        // REQ: CLD-929 (ADR-1183 point 9) — an alarm of the certificate watch ends with the certificate it
        // is about; ended here it would come back within a minute.
        let alert = auth.hosted_settings()?;
        if alert.ct_alert_active
            && (alert.ct_alert_reason)
                .is_some_and(|r| r.starts_with(crate::cloud_api::CT_WATCH_ALARM))
        {
            return Err(Problem::new(
                Code::Conflict,
                "this alert is about a certificate that the watch found",
            )
            .hint(
                "Acknowledge the certificate itself: Settings → WrenDNS Cloud → Certificate watch.",
            ));
        }
        auth.state().ack_ct_alert(&p.username, ts).map_err(db)?;
        auth.record(
            &auth.actor(&p, ip, why),
            "cloud.ct_alert.ack",
            "hosted",
            &serde_json::json!({ "note": req.note }),
        );
        auth.hosted_auth_state(ts).map(Json)
    })
    .await
}
