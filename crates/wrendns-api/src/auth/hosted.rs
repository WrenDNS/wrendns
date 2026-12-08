// SPDX-License-Identifier: AGPL-3.0-or-later
//! Hosted OIDC sign-in, subject-to-role approval, node-held second factors (TOTP + passkeys),
//! CT-alert gating, and host classification (REQ: API-004, API-016, CLD-902; T36.6, ADR-1049,
//! ADR-1065, ADR-1067).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::PoisonError;
use std::time::{Duration, Instant};

use axum::http::{Extensions, HeaderMap};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{self, SHA256};
use ring::signature::{ECDSA_P256_SHA256_ASN1, ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use wrendns_store::state::{
    HostedPasskey, HostedPending, HostedSettings, HostedSubject, SessionMeta, User,
};

use super::oidc::Identity;
use super::{Actor, Auth, NewSession, Principal, RelayContext, Role, crypto, db};
use crate::problem::{Code, Problem};

/// Node-managed OIDC provider ID for WrenDNS Cloud hosted sign-in.
pub const HOSTED_PROVIDER_ID: &str = "wrendns-cloud";
/// Human-readable label for the hosted OIDC provider.
pub const HOSTED_PROVIDER_NAME: &str = "WrenDNS Cloud";
/// Short-lived cookie binding a relayed factor challenge to the browser that completed OIDC.
pub const FACTOR_COOKIE: &str = "wrendns_factor";
/// Label attached to email addresses received from the hosted issuer (unverified display hint).
pub const EMAIL_UNVERIFIED_LABEL: &str = "unverified, from the cloud";
/// Pending unmapped subjects expire after 7 days (ADR-1049, docs/design/hosted.md).
pub const PENDING_TTL_SECS: u64 = 7 * 86_400;
/// Single-use factor challenge lifetime during relayed hosted sign-in.
pub const FACTOR_CHALLENGE_TTL_SECS: u64 = 300;
/// Single-use passkey registration challenge lifetime on the LAN.
pub const PASSKEY_REG_TTL_SECS: u64 = 300;
const MAX_CHALLENGES: usize = 1000;

/// Where a UI session was opened (REQ: API-004, API-016; T36.6 AC 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionOrigin {
    /// Opened directly on the node's own listener (never accepted over the cloud relay).
    Lan,
    /// Opened through the cloud relay (requires a verified node-held second factor).
    Relayed,
}

impl SessionOrigin {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lan => "lan",
            Self::Relayed => "relayed",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s {
            "relayed" => Self::Relayed,
            _ => Self::Lan,
        }
    }
}

/// Which sign-in mechanism opened a UI session (REQ: API-004, API-016).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionAuthKind {
    Password,
    Oidc,
    HostedOidc,
    Display,
}

impl SessionAuthKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Oidc => "oidc",
            Self::HostedOidc => "hosted_oidc",
            Self::Display => "display",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s {
            "oidc" => Self::Oidc,
            "hosted_oidc" => Self::HostedOidc,
            "display" => Self::Display,
            _ => Self::Password,
        }
    }
}

/// Trust classification of the hostname a request or session uses (REQ: API-004, CLD-902;
/// T36.6 AC 3, AC 10; ADR-1049).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum HostClass {
    /// Direct local / LAN access (not through a hosted suffix or custom domain).
    Direct,
    /// WrenDNS Cloud hosted suffix (`<slug>.<suffix>` or `<node>.<slug>.<suffix>`).
    Hosted,
    /// Operator-owned custom hostname verified on the node.
    CustomVerified,
}

impl HostClass {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Hosted => "hosted",
            Self::CustomVerified => "custom_verified",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s {
            "hosted" => Self::Hosted,
            "custom_verified" => Self::CustomVerified,
            _ => Self::Direct,
        }
    }
}

/// Provenance attached to a session-authenticated [`Principal`] (REQ: API-004, API-016, CLD-902).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionProvenance {
    pub origin: SessionOrigin,
    pub auth_kind: SessionAuthKind,
    pub host_class: HostClass,
    pub node_factor_verified: bool,
    pub made_on_lan: bool,
    pub hosted_subject: Option<String>,
    pub oidc_issuer: Option<String>,
}

/// REQ: API-004, API-016 (T36.6 AC 11, ADR-1049) — request extension injected by the HTTP listener
/// describing whether the listener is bound publicly or accepts PROXY protocol. Never set from any
/// client header.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ListenerMeta {
    /// True when the listener accepts connections from public / routable addresses.
    pub public: bool,
    /// True when the listener parses a PROXY protocol header (sessions opened through it are NEVER
    /// treated as LAN sessions, even if the header claims a private or loopback IP).
    pub proxy_protocol: bool,
}

/// REQ: CLD-902, API-004 (T36.6 AC 3, AC 10) — TLS SNI hostname observed by the relayed UI
/// acceptor on the tunnel TLS handshake. Never set from any client header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayedSni(pub String);

/// Extra configuration for the node-managed hosted OIDC provider (`wrendns-cloud`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedProviderConfig {
    /// Cloud tenant ID bound to this node (verified against `tenant_id` claim when present).
    pub tenant_id: String,
    /// Tenant slug (`<slug>.<suffix>`).
    pub slug: String,
    /// Hosted suffix (e.g. `wrendns.cloud`).
    pub suffix: String,
    /// Validated per-node label (`<node>.<slug>.<suffix>`), when set.
    pub node_name: Option<String>,
    /// Redirect URI scheme (`"https"` in production; `"http"` allowed in plain-HTTP tests).
    pub scheme: String,
}

impl HostedProviderConfig {
    /// `WebAuthn` Relying Party ID shared across the tenant's hosted names (`<slug>.<suffix>`).
    #[must_use]
    pub fn rp_id(&self) -> String {
        format!(
            "{}.{}",
            self.slug.trim().to_ascii_lowercase(),
            self.suffix
                .trim()
                .trim_start_matches('.')
                .to_ascii_lowercase()
        )
    }

    /// The allowlisted hosted hostnames for this node: `<slug>.<suffix>` and (when configured)
    /// `<node>.<slug>.<suffix>`.
    #[must_use]
    pub fn hosted_hosts(&self) -> Vec<String> {
        let primary = self.rp_id();
        let mut out = vec![primary.clone()];
        if let Some(node) = self
            .node_name
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
        {
            out.push(format!("{}.{}", node.to_ascii_lowercase(), primary));
        }
        out
    }

    /// Classifies `raw_host` against this node's hosted hosts and `verified_custom_hosts`.
    #[must_use]
    pub fn classify_host(&self, raw_host: &str, verified_custom: &[String]) -> Option<HostClass> {
        let host = normalize_host(raw_host)?;
        if verified_custom
            .iter()
            .filter_map(|c| normalize_host(c))
            .any(|c| c == host)
        {
            return Some(HostClass::CustomVerified);
        }
        if self.hosted_hosts().iter().any(|h| h == &host) {
            return Some(HostClass::Hosted);
        }
        None
    }

    /// Resolves `(redirect_uri, canonical_host, host_class)` strictly from the allowlist for
    /// `raw_host` (REQ: API-004, T36.6 AC 7). An absent or non-allowlisted `Host` header is never
    /// reflected and falls back to the primary `<slug>.<suffix>` hosted redirect URI.
    #[must_use]
    pub fn resolve_redirect(
        &self,
        raw_host: Option<&str>,
        verified_custom: &[String],
        provider_id: &str,
    ) -> (String, String, HostClass) {
        let scheme = if self.scheme.eq_ignore_ascii_case("http") {
            "http"
        } else {
            "https"
        };
        let primary = self.rp_id();
        if let Some(candidate) = raw_host.and_then(normalize_host)
            && let Some(class) = self.classify_host(&candidate, verified_custom)
        {
            let uri = format!("{scheme}://{candidate}/api/v1/auth/oidc/{provider_id}/callback");
            return (uri, candidate, class);
        }
        let uri = format!("{scheme}://{primary}/api/v1/auth/oidc/{provider_id}/callback");
        (uri, primary, HostClass::Hosted)
    }
}

/// Normalizes an HTTP `Host` header or hostname (strips optional `:port`, trailing dot, lowercases;
/// rejects whitespace, control characters, path separators, or userinfo).
#[must_use]
pub fn normalize_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b"/\\@?".contains(&b))
    {
        return None;
    }
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split_once(']')?.0
    } else if let Some((h, port)) = trimmed.rsplit_once(':') {
        if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            h
        } else {
            return None;
        }
    } else {
        trimmed
    };
    let clean = host.trim_end_matches('.').to_ascii_lowercase();
    (!clean.is_empty()).then_some(clean)
}

/// Extracts the `Host` header value from `headers`.
#[must_use]
pub fn request_host(headers: &HeaderMap) -> Option<&str> {
    headers.get(axum::http::header::HOST)?.to_str().ok()
}

/// Formats the audit actor name for a hosted OIDC subject (`oidc:<issuer>/<sub>`, ADR-1049 §7).
#[must_use]
pub fn hosted_actor_name(issuer: &str, subject: &str) -> String {
    format!("oidc:{}/{}", issuer.trim_end_matches('/'), subject)
}

/// Single-use in-memory challenge created after a relayed hosted OIDC callback when the subject
/// must verify a node-held second factor before receiving a session.
#[derive(Debug, Clone)]
struct PendingFactorChallenge {
    subject: String,
    issuer: String,
    return_to: String,
    host_class: HostClass,
    rp_id: String,
    browser_hash: Vec<u8>,
    created_at: Instant,
}

/// Single-use in-memory `WebAuthn` registration challenge (LAN enrollment).
#[derive(Debug, Clone)]
struct PendingPasskeyReg {
    subject: String,
    rp_id: String,
    created_at: Instant,
}

/// Bounded in-memory challenge stores attached to [`Auth`].
#[derive(Debug, Default)]
pub(crate) struct HostedChallenges {
    factor: Mutex<HashMap<Vec<u8>, PendingFactorChallenge>>,
    passkey_reg: Mutex<HashMap<String, PendingPasskeyReg>>,
}

/// Outcome of completing the OIDC callback for the hosted provider.
#[derive(Debug)]
pub enum HostedCallbackOutcome {
    /// Approved subject on the LAN: session opened immediately.
    Session {
        session: NewSession,
        return_to: String,
        role: String,
    },
    /// Approved subject with an enrolled node factor arriving over the cloud relay: must complete
    /// `POST /api/v1/auth/hosted/verify` with a TOTP code or passkey assertion.
    FactorRequired {
        challenge: HostedFactorChallenge,
        browser_cookie: String,
    },
}

// ---- API models (OpenAPI)

/// Challenge returned when relayed hosted sign-in requires verifying a node-held second factor.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HostedFactorChallenge {
    pub factor_required: bool,
    pub challenge: String,
    pub subject: String,
    pub rp_id: String,
    pub totp_available: bool,
    pub passkey_ids: Vec<String>,
    pub return_to: String,
    pub expires_unix_seconds: u64,
}

/// `WebAuthn`/passkey assertion payload for `POST /api/v1/auth/hosted/verify`.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasskeyAssertionInput {
    pub credential_id: String,
    /// Base64url-encoded `clientDataJSON` bytes.
    pub client_data_json: String,
    /// Base64url-encoded `WebAuthn` `authenticatorData` bytes.
    pub authenticator_data: String,
    /// Base64url-encoded signature bytes (ASN.1 DER for ES256, 64-byte raw for `EdDSA`).
    pub signature: String,
}

/// Request body for `POST /api/v1/auth/hosted/verify`.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostedVerifyRequest {
    pub challenge: String,
    /// 6-digit TOTP code from the user's node-enrolled authenticator app.
    #[serde(default)]
    pub totp: Option<String>,
    /// `WebAuthn`/passkey assertion signed by a node-registered credential.
    #[serde(default)]
    pub passkey: Option<PasskeyAssertionInput>,
}

/// Response body for `POST /api/v1/auth/hosted/verify`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HostedVerifyResponse {
    pub subject: String,
    pub role: String,
    pub csrf_token: String,
    pub expires_unix_seconds: u64,
    pub return_to: String,
    pub factor: String,
}

/// Response body for beginning node-held passkey registration on the LAN.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyRegisterBeginResponse {
    pub challenge: String,
    pub rp_id: String,
    pub rp_name: String,
    pub user_id: String,
    pub user_name: String,
    pub timeout_ms: u64,
    /// Supported COSE algorithm identifiers (`-7` ES256, `-8` `EdDSA`).
    pub pub_key_cred_params: Vec<i32>,
}

/// Request body for finishing node-held passkey registration on the LAN.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasskeyRegisterFinishRequest {
    pub challenge: String,
    pub credential_id: String,
    /// Human-readable credential name (e.g. `"YubiKey 5"`).
    pub label: String,
    /// `"ES256"` (65-byte uncompressed P-256 point) or `"EdDSA"` (32-byte Ed25519 public key).
    pub alg: String,
    /// Base64url-encoded raw public key bytes.
    pub public_key: String,
    /// Base64url-encoded `clientDataJSON` bytes (`type: "webauthn.create"`).
    pub client_data_json: String,
    /// Optional base64url-encoded `authenticatorData` bytes (checked for RP ID hash and UP flag).
    #[serde(default)]
    pub authenticator_data: Option<String>,
}

/// Registered passkey metadata shown in the admin API (never includes private material).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HostedPasskeyInfo {
    pub credential_id: String,
    pub label: String,
    pub rp_id: String,
    pub alg: String,
    pub sign_count: u32,
    pub created_unix_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_unix_seconds: Option<u64>,
}

/// An approved hosted subject mapping in `GET /api/v1/cloud/hosted`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HostedSubjectInfo {
    pub subject: String,
    pub issuer: String,
    /// Assigned local role (`viewer`, `operator`, `admin`, or custom role name) before applying `maxRole`.
    pub role: String,
    /// Effective role after applying `maxRole` (presets are capped by `maxRole`; custom roles
    /// keep their name and have their permissions intersected with `maxRole` at request time).
    pub effective_role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Always `"unverified, from the cloud"` when `email` is present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_label: Option<String>,
    pub disabled: bool,
    pub approved_by: String,
    pub approved_unix_seconds: u64,
    pub updated_unix_seconds: u64,
    pub totp_enabled: bool,
    pub passkeys: Vec<HostedPasskeyInfo>,
    pub has_node_factor: bool,
}

/// An unmapped hosted subject awaiting LAN administrator approval.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HostedPendingInfo {
    pub subject: String,
    pub issuer: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Always `"unverified, from the cloud"`.
    pub email_label: String,
    pub first_seen_unix_seconds: u64,
    pub last_seen_unix_seconds: u64,
    pub expires_unix_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote: Option<String>,
}

/// Certificate Transparency alert state blocking relayed sign-in until acknowledged on the LAN.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CtAlertInfo {
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since_unix_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acknowledged_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acknowledged_unix_seconds: Option<u64>,
}

/// Complete hosted sign-in state returned by `GET /api/v1/cloud/hosted`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HostedAuthState {
    pub max_role: Role,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rp_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    pub ct_alert: CtAlertInfo,
    pub verified_custom_hosts: Vec<String>,
    pub sync_allowlist: Vec<String>,
    pub subjects: Vec<HostedSubjectInfo>,
    pub pending: Vec<HostedPendingInfo>,
}

/// Request body for `POST /api/v1/cloud/hosted/pending/{subject}/approve`.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApprovePendingRequest {
    /// Built-in role (`viewer`, `operator`, `admin`) or custom role name.
    pub role: String,
}

/// Request body for `PUT /api/v1/cloud/hosted/subjects/{subject}`.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpsertHostedSubjectRequest {
    /// Built-in role (`viewer`, `operator`, `admin`) or custom role name.
    pub role: String,
    #[serde(default)]
    pub disabled: Option<bool>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub issuer: Option<String>,
}

/// Request body for `PUT /api/v1/cloud/hosted/settings`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostedSettingsUpdateRequest {
    #[serde(default)]
    pub max_role: Option<Role>,
    #[serde(default)]
    pub verified_custom_hosts: Option<Vec<String>>,
    #[serde(default)]
    pub sync_allowlist: Option<Vec<String>>,
}

/// Request body for `POST /api/v1/cloud/hosted/ct-alert/ack`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CtAlertAckRequest {
    #[serde(default)]
    pub note: Option<String>,
}

// ---- WebAuthn / passkey verification (ring, zero external crates)

#[derive(Debug, Deserialize)]
struct ClientDataJson {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
}

fn origin_matches_rp(
    origin: &str,
    rp_id: &str,
    verified_custom: &[String],
    allow_http: bool,
) -> bool {
    let rest = if let Some(r) = origin.strip_prefix("https://") {
        r
    } else if allow_http {
        let Some(r) = origin.strip_prefix("http://") else {
            return false;
        };
        r
    } else {
        return false;
    };
    let Some(host) = normalize_host(rest) else {
        return false;
    };
    let rp = rp_id.to_ascii_lowercase();
    host == rp
        || host
            .strip_suffix(&rp)
            .is_some_and(|prefix| prefix.ends_with('.'))
        || verified_custom
            .iter()
            .filter_map(|c| normalize_host(c))
            .any(|c| c == host)
        || (allow_http && matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1"))
}

fn verify_authenticator_data(auth_data: &[u8], rp_id: &str) -> Result<u32, Problem> {
    if auth_data.len() < 37 {
        return Err(Problem::invalid("authenticatorData is too short"));
    }
    let expected_rp_hash = digest::digest(&SHA256, rp_id.to_ascii_lowercase().as_bytes());
    if !crypto::ct_eq(&auth_data[..32], expected_rp_hash.as_ref()) {
        return Err(Problem::new(
            Code::Unauthorized,
            "passkey RP ID hash does not match this node's hosted name",
        ));
    }
    let flags = auth_data[32];
    if (flags & 0x01) == 0 {
        return Err(Problem::new(
            Code::Unauthorized,
            "passkey user-presence flag is not set",
        ));
    }
    let sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    Ok(sign_count)
}

fn verify_passkey_assertion(
    passkey: &HostedPasskey,
    expected_challenge: &str,
    input: &PasskeyAssertionInput,
    verified_custom: &[String],
    allow_http: bool,
) -> Result<u32, Problem> {
    let client_bytes = URL_SAFE_NO_PAD
        .decode(input.client_data_json.trim())
        .map_err(|_| Problem::invalid("passkey clientDataJson is not valid base64url"))?;
    let client_data: ClientDataJson = serde_json::from_slice(&client_bytes)
        .map_err(|_| Problem::invalid("passkey clientDataJson is not valid JSON"))?;
    if client_data.kind != "webauthn.get" {
        return Err(Problem::new(
            Code::Unauthorized,
            "passkey clientDataJson type must be webauthn.get",
        ));
    }
    if !crypto::ct_eq(
        client_data.challenge.as_bytes(),
        expected_challenge.as_bytes(),
    ) {
        return Err(Problem::new(
            Code::Unauthorized,
            "passkey challenge does not match",
        ));
    }
    if !origin_matches_rp(
        &client_data.origin,
        &passkey.rp_id,
        verified_custom,
        allow_http,
    ) {
        return Err(Problem::new(
            Code::Unauthorized,
            "passkey origin does not match this node's relying party",
        ));
    }
    let auth_data = URL_SAFE_NO_PAD
        .decode(input.authenticator_data.trim())
        .map_err(|_| Problem::invalid("passkey authenticatorData is not valid base64url"))?;
    let sign_count = verify_authenticator_data(&auth_data, &passkey.rp_id)?;
    if (passkey.sign_count > 0 || sign_count > 0) && sign_count <= passkey.sign_count {
        return Err(Problem::new(
            Code::Unauthorized,
            "passkey signature counter did not advance",
        ));
    }
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(input.signature.trim())
        .map_err(|_| Problem::invalid("passkey signature is not valid base64url"))?;
    let client_hash = digest::digest(&SHA256, &client_bytes);
    let mut signed = Vec::with_capacity(auth_data.len() + 32);
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(client_hash.as_ref());
    let alg: &dyn ring::signature::VerificationAlgorithm = match passkey.alg.as_str() {
        "ES256" => &ECDSA_P256_SHA256_ASN1,
        "EdDSA" => &ED25519,
        _ => {
            return Err(Problem::new(
                Code::Unauthorized,
                "unsupported passkey algorithm",
            ));
        }
    };
    UnparsedPublicKey::new(alg, &passkey.public_key)
        .verify(&signed, &sig_bytes)
        .map_err(|_| Problem::new(Code::Unauthorized, "passkey signature verification failed"))?;
    Ok(sign_count)
}

// ---- Auth methods for hosted sign-in

impl Auth {
    /// Returns the hosted OIDC provider configuration when linked and active.
    #[must_use]
    pub fn hosted_provider_config(&self) -> Option<(String, HostedProviderConfig)> {
        let oidc = self.oidc()?;
        oidc.hosted_config()
    }

    /// Returns the hosted provider's `WebAuthn` RP ID (`<slug>.<suffix>`), if configured.
    #[must_use]
    pub fn hosted_rp_id(&self) -> Option<String> {
        self.hosted_provider_config().map(|(_, cfg)| cfg.rp_id())
    }

    /// Returns the hosted provider's issuer URL, if configured.
    #[must_use]
    pub fn hosted_issuer(&self) -> Option<String> {
        self.hosted_provider_config().map(|(issuer, _)| issuer)
    }

    /// Reads the node-local `hosted_settings` row.
    pub fn hosted_settings(&self) -> Result<HostedSettings, Problem> {
        self.state.hosted_settings().map_err(db)
    }

    /// True when an unacknowledged Certificate Transparency alert is active on this node
    /// (REQ: API-004, CLD-902; T36.6 AC 8).
    #[must_use]
    pub fn ct_alert_active(&self) -> bool {
        self.state
            .hosted_settings()
            .is_ok_and(|s| s.ct_alert_active)
    }

    /// Activates an unacknowledged CT alert, blocking relayed sign-in and ending active relayed
    /// sessions until acknowledged on the LAN (REQ: API-004, CLD-902; T36.6 AC 8).
    pub fn raise_ct_alert(&self, reason: &str, now: u64) -> Result<HostedSettings, Problem> {
        let settings = self.state.set_ct_alert(reason, now).map_err(db)?;
        self.record(
            &Actor::system("cloud-ct"),
            "cloud.ct_alert.raised",
            "hosted",
            &serde_json::json!({ "reason": reason }),
        );
        Ok(settings)
    }

    /// Classifies a hostname against the node's hosted names and verified custom domains.
    #[must_use]
    pub fn classify_host(&self, raw_host: Option<&str>) -> HostClass {
        let Some(raw) = raw_host else {
            return HostClass::Direct;
        };
        let settings = self.state.hosted_settings().unwrap_or_default();
        if let Some(host) = normalize_host(raw)
            && settings
                .verified_custom_hosts
                .iter()
                .filter_map(|c| normalize_host(c))
                .any(|c| c == host)
        {
            return HostClass::CustomVerified;
        }
        if let Some((_, cfg)) = self.hosted_provider_config()
            && let Some(class) = cfg.classify_host(raw, &settings.verified_custom_hosts)
        {
            return class;
        }
        HostClass::Direct
    }

    /// Effective host class for a request: prefers verified custom / hosted classification from
    /// the TLS SNI (`RelayedSni`) or `Host` header, falling back to the session's recorded
    /// `host_class` (and treating any relayed request without a verified custom host as
    /// `HostClass::Hosted` — fail closed for AC 3 and AC 10!).
    #[must_use]
    pub fn effective_host_class(
        &self,
        p: &Principal,
        headers: &HeaderMap,
        ext: &Extensions,
    ) -> HostClass {
        if !super::is_relayed(ext) {
            return HostClass::Direct;
        }
        let sni = ext.get::<RelayedSni>().map(|s| s.0.as_str());
        let host = request_host(headers);
        let settings = self.state.hosted_settings().unwrap_or_default();
        let is_custom = |raw: &str| {
            normalize_host(raw).is_some_and(|h| {
                settings
                    .verified_custom_hosts
                    .iter()
                    .filter_map(|c| normalize_host(c))
                    .any(|c| c == h)
            })
        };
        // Require SNI (when present) and Host (when present) to both agree if CustomVerified,
        // so a client cannot spoof a custom Host header over a hosted SNI connection!
        match (sni, host) {
            (Some(s), Some(h)) => {
                if is_custom(s) && is_custom(h) {
                    return HostClass::CustomVerified;
                }
                return HostClass::Hosted;
            }
            (Some(s), None) => {
                if is_custom(s) {
                    return HostClass::CustomVerified;
                }
                return HostClass::Hosted;
            }
            (None, Some(h)) => {
                if is_custom(h) {
                    return HostClass::CustomVerified;
                }
                if self.classify_host(Some(h)) == HostClass::Hosted {
                    return HostClass::Hosted;
                }
            }
            (None, None) => {}
        }
        match p.session.as_ref().map(|s| s.host_class) {
            Some(HostClass::CustomVerified) => HostClass::CustomVerified,
            _ => HostClass::Hosted,
        }
    }

    /// True when `kind` is in the node's synced-configuration allowlist (AC 10).
    #[must_use]
    pub fn is_kind_in_sync_allowlist(&self, kind: &str) -> bool {
        let settings = self.state.hosted_settings().unwrap_or_default();
        settings
            .sync_allowlist
            .iter()
            .any(|k| k.eq_ignore_ascii_case(kind))
    }

    /// Ensures a backing `users` row exists for an approved hosted subject (never called for
    /// pending/unmapped subjects!).
    pub fn ensure_hosted_user(
        &self,
        hs: &HostedSubject,
        effective_role: &str,
        now: u64,
    ) -> Result<User, Problem> {
        if let Some(existing) = self
            .state
            .user_by_oidc(HOSTED_PROVIDER_ID, &hs.subject)
            .map_err(db)?
        {
            if existing.oidc_issuer.as_deref() != Some(hs.issuer.as_str()) {
                self.state
                    .set_user_issuer(existing.id, &hs.issuer)
                    .map_err(db)?;
            }
            if existing.role != effective_role || existing.disabled != hs.disabled {
                self.state
                    .update_user(existing.id, Some(effective_role), Some(hs.disabled), None)
                    .map_err(db)?;
            }
            return self
                .state
                .user(existing.id)
                .map_err(db)?
                .ok_or_else(|| Problem::internal("hosted user vanished"));
        }
        let clean: String = hs
            .subject
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || "._-@".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .take(36)
            .collect();
        let base = if clean.is_empty() {
            "cloud_user".to_owned()
        } else {
            format!("cloud_{clean}")
        };
        let suffix = crypto::hex(&crypto::secret_hash(&hs.subject)[..4]);
        let candidates = [base.clone(), format!("{base}_{suffix}")];
        let mut chosen = None;
        for candidate in candidates {
            if self.state.user_by_name(&candidate).map_err(db)?.is_none() {
                chosen = Some(candidate);
                break;
            }
        }
        let username = chosen.unwrap_or_else(|| format!("cloud_{suffix}_{}", crypto::random_id()));
        let user = self
            .state
            .create_oidc_user(
                &username,
                effective_role,
                HOSTED_PROVIDER_ID,
                &hs.subject,
                now,
            )
            .map_err(db)?;
        self.state
            .set_user_issuer(user.id, &hs.issuer)
            .map_err(db)?;
        Ok(user)
    }

    /// Completes the OIDC callback for the node-managed hosted provider (`wrendns-cloud`).
    ///
    /// - Group claims from the ID token are ALWAYS ignored (AC 1).
    /// - Effective role is capped by `hosted_settings.max_role` (AC 2).
    /// - Unmapped subjects are recorded in `hosted_pending` (with email labelled unverified) and
    ///   refused `403 pending_approval` with no session or user created (AC 4).
    /// - Relayed sign-ins are blocked by an active CT alert (`403 ct_alert_active`, AC 8) and
    ///   require an enrolled node-held factor (`403 node_factor_required`, AC 5).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn complete_hosted_oidc_callback(
        &self,
        issuer: &str,
        cfg: &HostedProviderConfig,
        who: &Identity,
        host_class: HostClass,
        remote: IpAddr,
        relay: Option<RelayContext>,
        made_on_lan: bool,
        now: u64,
    ) -> Result<HostedCallbackOutcome, Problem> {
        let relayed = relay.is_some();
        let settings = self.hosted_settings()?;
        if relayed && settings.ct_alert_active {
            return Err(Problem::new(
                Code::CtAlertActive,
                "relayed sign-in is blocked while an unacknowledged Certificate Transparency alert is active",
            )
            .hint("Inspect and acknowledge the CT alert on your local network before signing in remotely."));
        }
        if who.subject.is_empty() {
            return Err(Problem::new(
                Code::Unauthorized,
                "the ID token has no subject",
            ));
        }
        if let Some(tid) = who.tenant_id.as_deref()
            && !tid.is_empty()
            && tid != cfg.tenant_id
        {
            return Err(Problem::new(
                Code::Forbidden,
                "the ID token's tenant does not match this node's cloud binding",
            ));
        }
        let actor_name = hosted_actor_name(issuer, &who.subject);
        let actor = Actor {
            name: actor_name,
            kind: "oidc",
            remote: Some(remote.to_string()),
            reason: None,
            relay,
        };
        let Some(hs) = self.state.hosted_subject(&who.subject).map_err(db)? else {
            // REQ: API-004 (T36.6 AC 4) — record pending entry; never create a user or session.
            let _ = self.state.upsert_hosted_pending(
                &who.subject,
                issuer,
                who.email.as_deref(),
                Some(&remote.to_string()),
                now,
                now.saturating_add(PENDING_TTL_SECS),
            );
            self.record(
                &actor,
                "hosted.pending",
                &who.subject,
                &serde_json::json!({
                    "issuer": issuer,
                    "subject": who.subject,
                    "email": who.email,
                    "emailLabel": EMAIL_UNVERIFIED_LABEL,
                }),
            );
            return Err(Problem::new(
                Code::PendingApproval,
                "this account is waiting for a local administrator to approve it and assign a role",
            )
            .hint("Ask an administrator on the node's local network to approve your account in Settings → Cloud."));
        };
        if hs.disabled {
            return Err(Problem::new(
                Code::Forbidden,
                "this hosted account is disabled on this node",
            ));
        }
        if hs.issuer != issuer {
            return Err(Problem::new(
                Code::Forbidden,
                "this hosted subject is mapped to a different issuer",
            ));
        }
        // REQ: API-004 (T36.6 AC 1, AC 2; T36.3) — ignore all OIDC group claims; cap by max_role.
        let max_role = Role::parse(&settings.max_role).unwrap_or(Role::Operator);
        let effective_role = match Role::parse(&hs.role) {
            Some(preset) => preset.min(max_role).as_str().to_owned(),
            None => hs.role.clone(),
        };

        if relayed {
            // REQ: API-004 (T36.6 AC 5) — every relayed sign-in requires a node-held second factor.
            let passkeys = self.state.list_hosted_passkeys(&hs.subject).map_err(db)?;
            let totp_available = hs.totp_enabled && hs.totp_secret.is_some();
            if !totp_available && passkeys.is_empty() {
                self.record(
                    &actor,
                    "hosted.factor_required",
                    &hs.subject,
                    &serde_json::json!({
                        "issuer": issuer,
                        "subject": hs.subject,
                        "reason": "no_node_factor_enrolled",
                    }),
                );
                return Err(Problem::new(
                    Code::NodeFactorRequired,
                    "relayed sign-in requires a node-held second factor (TOTP or passkey)",
                )
                .hint("Sign in on the node's local network and enroll TOTP or a passkey for this account first."));
            }
            let challenge_token = crypto::random_secret();
            let browser_cookie = crypto::random_secret();
            let expires_unix = now.saturating_add(FACTOR_CHALLENGE_TTL_SECS);
            let rp_id = cfg.rp_id();
            let passkey_ids: Vec<String> = passkeys.into_iter().map(|p| p.credential_id).collect();
            let mut map = self
                .hosted_challenges
                .factor
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            map.retain(|_, c| {
                c.created_at.elapsed() < Duration::from_secs(FACTOR_CHALLENGE_TTL_SECS)
            });
            if map.len() >= MAX_CHALLENGES {
                return Err(Problem::new(
                    Code::RateLimited,
                    "too many sign-in challenges in progress; try again shortly",
                ));
            }
            map.insert(
                crypto::secret_hash(&challenge_token),
                PendingFactorChallenge {
                    subject: hs.subject.clone(),
                    issuer: issuer.to_owned(),
                    return_to: "/#/".to_owned(),
                    host_class,
                    rp_id: rp_id.clone(),
                    browser_hash: crypto::secret_hash(&browser_cookie),
                    created_at: Instant::now(),
                },
            );
            return Ok(HostedCallbackOutcome::FactorRequired {
                challenge: HostedFactorChallenge {
                    factor_required: true,
                    challenge: challenge_token,
                    subject: hs.subject,
                    rp_id,
                    totp_available,
                    passkey_ids,
                    return_to: "/#/".to_owned(),
                    expires_unix_seconds: expires_unix,
                },
                browser_cookie,
            });
        }

        // LAN sign-in for an approved hosted subject: factor is optional on LAN (AC 5).
        let user = self.ensure_hosted_user(&hs, &effective_role, now)?;
        let sess = self.start_session_with_meta(
            &user,
            remote,
            now,
            SessionMeta {
                origin: SessionOrigin::Lan.as_str(),
                auth_kind: SessionAuthKind::HostedOidc.as_str(),
                host_class: host_class.as_str(),
                node_factor_verified: false,
                made_on_lan,
                hosted_subject: Some(&hs.subject),
            },
        )?;
        self.state
            .set_session_provider(
                &crypto::secret_hash(&sess.cookie),
                HOSTED_PROVIDER_ID,
                issuer,
            )
            .map_err(db)?;
        self.record(
            &actor,
            "auth.login",
            &hs.subject,
            &serde_json::json!({
                "via": "hosted_oidc",
                "provider": HOSTED_PROVIDER_ID,
                "issuer": issuer,
                "subject": hs.subject,
                "role": effective_role,
                "hostClass": host_class.as_str(),
                "factor": "none_lan",
            }),
        );
        Ok(HostedCallbackOutcome::Session {
            session: sess,
            return_to: "/#/".to_owned(),
            role: effective_role,
        })
    }

    /// Updates `return_to` stored inside an active factor challenge (called right after creation).
    pub(crate) fn set_factor_challenge_return_to(&self, challenge_token: &str, return_to: &str) {
        let key = crypto::secret_hash(challenge_token);
        let mut map = self
            .hosted_challenges
            .factor
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(c) = map.get_mut(&key) {
            return_to.clone_into(&mut c.return_to);
        }
    }

    /// Completes a relayed hosted sign-in by verifying a node-held TOTP code or `WebAuthn` passkey
    /// assertion against a pending factor challenge (REQ: API-004, CLD-902; T36.6 AC 5, AC 8).
    #[allow(clippy::too_many_lines)]
    pub fn verify_hosted_factor(
        &self,
        req: &HostedVerifyRequest,
        browser_cookie: Option<&str>,
        remote: IpAddr,
        relay: Option<RelayContext>,
        now: u64,
    ) -> Result<(NewSession, HostedVerifyResponse), Problem> {
        let settings = self.hosted_settings()?;
        if settings.ct_alert_active {
            return Err(Problem::new(
                Code::CtAlertActive,
                "relayed sign-in is blocked while an unacknowledged Certificate Transparency alert is active",
            )
            .hint("Inspect and acknowledge the CT alert on your local network before signing in remotely."));
        }
        let key = crypto::secret_hash(req.challenge.trim());
        let pending = {
            let mut map = self
                .hosted_challenges
                .factor
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            map.retain(|_, c| {
                c.created_at.elapsed() < Duration::from_secs(FACTOR_CHALLENGE_TTL_SECS)
            });
            map.get(&key).cloned()
        }
        .ok_or_else(|| {
            Problem::new(
                Code::Unauthorized,
                "this second-factor challenge expired or was already used",
            )
            .hint("Start sign-in again.")
        })?;
        let same_browser = browser_cookie
            .is_some_and(|b| crypto::ct_eq(&crypto::secret_hash(b), &pending.browser_hash));
        if !same_browser {
            return Err(Problem::new(
                Code::Unauthorized,
                "this second-factor challenge belongs to another browser",
            )
            .hint("Start sign-in again in this browser."));
        }
        let lock_key = format!("hosted:{}", pending.subject);
        self.check_relayed_step_up(&lock_key, now)?;

        let Some(hs) = self.state.hosted_subject(&pending.subject).map_err(db)? else {
            return Err(Problem::new(
                Code::Forbidden,
                "this hosted account is no longer approved on this node",
            ));
        };
        if hs.disabled || hs.issuer != pending.issuer {
            return Err(Problem::new(
                Code::Forbidden,
                "this hosted account is disabled on this node",
            ));
        }

        let allow_http = self
            .hosted_provider_config()
            .is_some_and(|(_, c)| c.scheme.eq_ignore_ascii_case("http"));
        let factor_result: Result<&'static str, Problem> = if let Some(pk_input) = &req.passkey {
            let pk = self
                .state
                .hosted_passkey(&pk_input.credential_id)
                .map_err(db)?
                .filter(|p| p.subject == hs.subject && p.rp_id == pending.rp_id)
                .ok_or_else(|| {
                    Problem::new(Code::Unauthorized, "unknown passkey for this account")
                })?;
            let new_count = verify_passkey_assertion(
                &pk,
                req.challenge.trim(),
                pk_input,
                &settings.verified_custom_hosts,
                allow_http,
            )?;
            self.state
                .update_hosted_passkey_use(&pk.credential_id, new_count, now)
                .map_err(db)?;
            Ok("passkey")
        } else if let Some(code) = req.totp.as_deref().filter(|c| !c.trim().is_empty()) {
            if hs.totp_enabled {
                let secret = hs.totp_secret.as_deref().unwrap_or_default();
                match crypto::totp_step(secret, code, now) {
                    Some(step)
                        if self
                            .state
                            .advance_hosted_totp_step(&hs.subject, step)
                            .map_err(db)? =>
                    {
                        Ok("totp")
                    }
                    _ => Err(Problem::new(Code::Unauthorized, "wrong or reused code")),
                }
            } else {
                Err(Problem::new(
                    Code::Unauthorized,
                    "TOTP is not enabled for this hosted account",
                ))
            }
        } else {
            Err(Problem::invalid("provide either `totp` or `passkey`"))
        };

        let factor_used = match factor_result {
            Ok(f) => f,
            Err(e) => {
                if e.code == Code::Unauthorized
                    && let Some(wait) =
                        self.record_relayed_step_up_failure(&lock_key, relay.as_ref(), now)
                {
                    return Err(Problem::new(
                        Code::RateLimited,
                        format!(
                            "too many failed second-factor attempts for this account over the remote connection; try again in {wait} s"
                        ),
                    )
                    .retry_after(wait));
                }
                return Err(e);
            }
        };

        // Consume the single-use challenge and clear step-up failure window.
        self.hosted_challenges
            .factor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key);
        self.clear_relayed_step_up(&lock_key);

        let max_role = Role::parse(&settings.max_role).unwrap_or(Role::Operator);
        let effective_role = match Role::parse(&hs.role) {
            Some(preset) => preset.min(max_role).as_str().to_owned(),
            None => hs.role.clone(),
        };
        let user = self.ensure_hosted_user(&hs, &effective_role, now)?;
        let sess = self.start_session_with_meta(
            &user,
            remote,
            now,
            SessionMeta {
                origin: SessionOrigin::Relayed.as_str(),
                auth_kind: SessionAuthKind::HostedOidc.as_str(),
                host_class: pending.host_class.as_str(),
                node_factor_verified: true,
                made_on_lan: false,
                hosted_subject: Some(&hs.subject),
            },
        )?;
        self.state
            .set_session_provider(
                &crypto::secret_hash(&sess.cookie),
                HOSTED_PROVIDER_ID,
                &pending.issuer,
            )
            .map_err(db)?;
        let actor = Actor {
            name: hosted_actor_name(&pending.issuer, &hs.subject),
            kind: "oidc",
            remote: Some(remote.to_string()),
            reason: None,
            relay,
        };
        self.record(
            &actor,
            "auth.login",
            &hs.subject,
            &serde_json::json!({
                "via": "hosted_oidc",
                "provider": HOSTED_PROVIDER_ID,
                "issuer": pending.issuer,
                "subject": hs.subject,
                "role": effective_role,
                "hostClass": pending.host_class.as_str(),
                "factor": factor_used,
            }),
        );
        let resp = HostedVerifyResponse {
            subject: hs.subject,
            role: effective_role,
            csrf_token: sess.csrf.clone(),
            expires_unix_seconds: sess.expires,
            return_to: pending.return_to,
            factor: factor_used.to_owned(),
        };
        Ok((sess, resp))
    }

    /// Starts node-held passkey registration for `subject` on the LAN, returning a single-use
    /// challenge scoped to the tenant's RP ID (`<slug>.<suffix>`).
    pub fn begin_hosted_passkey_registration(
        &self,
        subject: &str,
    ) -> Result<PasskeyRegisterBeginResponse, Problem> {
        let Some(hs) = self.state.hosted_subject(subject).map_err(db)? else {
            return Err(Problem::not_found(format!(
                "no mapped hosted subject `{subject}`"
            )));
        };
        let rp_id = self
            .hosted_rp_id()
            .unwrap_or_else(|| "wrendns.local".to_owned());
        let challenge = crypto::random_secret();
        let mut map = self
            .hosted_challenges
            .passkey_reg
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        map.retain(|_, c| c.created_at.elapsed() < Duration::from_secs(PASSKEY_REG_TTL_SECS));
        if map.len() >= MAX_CHALLENGES {
            return Err(Problem::new(
                Code::RateLimited,
                "too many passkey registrations in progress; try again shortly",
            ));
        }
        map.insert(
            challenge.clone(),
            PendingPasskeyReg {
                subject: hs.subject.clone(),
                rp_id: rp_id.clone(),
                created_at: Instant::now(),
            },
        );
        Ok(PasskeyRegisterBeginResponse {
            challenge,
            rp_id,
            rp_name: "WrenDNS".to_owned(),
            user_id: URL_SAFE_NO_PAD.encode(hs.subject.as_bytes()),
            user_name: hs.email.unwrap_or(hs.subject),
            timeout_ms: PASSKEY_REG_TTL_SECS * 1000,
            pub_key_cred_params: vec![-7, -8],
        })
    }

    /// Completes node-held passkey registration for `subject` on the LAN.
    pub fn finish_hosted_passkey_registration(
        &self,
        subject: &str,
        req: &PasskeyRegisterFinishRequest,
        now: u64,
    ) -> Result<HostedPasskeyInfo, Problem> {
        let label = req.label.trim();
        if label.is_empty() || label.len() > 64 || label.chars().any(char::is_control) {
            return Err(Problem::invalid("`label`: 1-64 characters"));
        }
        let cred_id = req.credential_id.trim();
        if cred_id.is_empty() || cred_id.len() > 256 || cred_id.chars().any(char::is_control) {
            return Err(Problem::invalid("`credentialId`: 1-256 characters"));
        }
        let pending = {
            let mut map = self
                .hosted_challenges
                .passkey_reg
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            map.retain(|_, c| c.created_at.elapsed() < Duration::from_secs(PASSKEY_REG_TTL_SECS));
            map.remove(req.challenge.trim())
        }
        .filter(|p| p.subject == subject)
        .ok_or_else(|| {
            Problem::new(
                Code::Unauthorized,
                "passkey registration challenge expired or does not match",
            )
        })?;

        let settings = self.hosted_settings()?;
        let client_bytes = URL_SAFE_NO_PAD
            .decode(req.client_data_json.trim())
            .map_err(|_| Problem::invalid("`clientDataJson` is not valid base64url"))?;
        let client_data: ClientDataJson = serde_json::from_slice(&client_bytes)
            .map_err(|_| Problem::invalid("`clientDataJson` is not valid JSON"))?;
        if client_data.kind != "webauthn.create" {
            return Err(Problem::invalid(
                "`clientDataJson.type` must be `webauthn.create`",
            ));
        }
        if !crypto::ct_eq(
            client_data.challenge.as_bytes(),
            req.challenge.trim().as_bytes(),
        ) {
            return Err(Problem::invalid(
                "`clientDataJson.challenge` does not match",
            ));
        }
        if !origin_matches_rp(
            &client_data.origin,
            &pending.rp_id,
            &settings.verified_custom_hosts,
            true,
        ) {
            return Err(Problem::invalid(
                "`clientDataJson.origin` does not match this node's relying party",
            ));
        }
        let sign_count = if let Some(auth_b64) = req.authenticator_data.as_deref() {
            let auth_bytes = URL_SAFE_NO_PAD
                .decode(auth_b64.trim())
                .map_err(|_| Problem::invalid("`authenticatorData` is not valid base64url"))?;
            verify_authenticator_data(&auth_bytes, &pending.rp_id)?
        } else {
            0
        };
        let pubkey = URL_SAFE_NO_PAD
            .decode(req.public_key.trim())
            .map_err(|_| Problem::invalid("`publicKey` is not valid base64url"))?;
        match req.alg.as_str() {
            "ES256" => {
                if pubkey.len() != 65 || pubkey.first() != Some(&0x04) {
                    return Err(Problem::invalid(
                        "ES256 `publicKey` must be a 65-byte uncompressed P-256 point (0x04 || X || Y)",
                    ));
                }
            }
            "EdDSA" => {
                if pubkey.len() != 32 {
                    return Err(Problem::invalid(
                        "EdDSA `publicKey` must be a 32-byte Ed25519 public key",
                    ));
                }
            }
            _ => {
                return Err(Problem::invalid("`alg` must be `ES256` or `EdDSA`"));
            }
        }
        let row = self
            .state
            .add_hosted_passkey(
                cred_id,
                subject,
                label,
                &pending.rp_id,
                &req.alg,
                &pubkey,
                sign_count,
                now,
            )
            .map_err(db)?;
        Ok(passkey_info(&row))
    }

    /// Builds the full [`HostedAuthState`] view for `GET /api/v1/cloud/hosted`.
    pub fn hosted_auth_state(&self, now: u64) -> Result<HostedAuthState, Problem> {
        let settings = self.hosted_settings()?;
        let max_role = Role::parse(&settings.max_role).unwrap_or(Role::Operator);
        let subjects_raw = self.state.list_hosted_subjects().map_err(db)?;
        let mut subjects = Vec::with_capacity(subjects_raw.len());
        for hs in subjects_raw {
            let passkeys: Vec<HostedPasskeyInfo> = self
                .state
                .list_hosted_passkeys(&hs.subject)
                .map_err(db)?
                .iter()
                .map(passkey_info)
                .collect();
            let effective_role = match Role::parse(&hs.role) {
                Some(preset) => preset.min(max_role).as_str().to_owned(),
                None => hs.role.clone(),
            };
            let has_node_factor =
                (hs.totp_enabled && hs.totp_secret.is_some()) || !passkeys.is_empty();
            let email_label = hs.email.as_ref().map(|_| EMAIL_UNVERIFIED_LABEL.to_owned());
            subjects.push(HostedSubjectInfo {
                subject: hs.subject,
                issuer: hs.issuer,
                role: hs.role,
                effective_role,
                email: hs.email,
                email_label,
                disabled: hs.disabled,
                approved_by: hs.approved_by,
                approved_unix_seconds: hs.approved_at,
                updated_unix_seconds: hs.updated_at,
                totp_enabled: hs.totp_enabled,
                passkeys,
                has_node_factor,
            });
        }
        let pending = self
            .state
            .list_hosted_pending(now)
            .map_err(db)?
            .into_iter()
            .map(pending_info)
            .collect();
        Ok(HostedAuthState {
            max_role,
            rp_id: self.hosted_rp_id(),
            issuer: self.hosted_issuer(),
            ct_alert: CtAlertInfo {
                active: settings.ct_alert_active,
                reason: settings.ct_alert_reason,
                since_unix_seconds: settings.ct_alert_since,
                acknowledged_by: settings.ct_alert_acked_by,
                acknowledged_unix_seconds: settings.ct_alert_acked_at,
            },
            verified_custom_hosts: settings.verified_custom_hosts,
            sync_allowlist: settings.sync_allowlist,
            subjects,
            pending,
        })
    }
}

pub(crate) fn passkey_info(pk: &HostedPasskey) -> HostedPasskeyInfo {
    HostedPasskeyInfo {
        credential_id: pk.credential_id.clone(),
        label: pk.label.clone(),
        rp_id: pk.rp_id.clone(),
        alg: pk.alg.clone(),
        sign_count: pk.sign_count,
        created_unix_seconds: pk.created_at,
        last_used_unix_seconds: pk.last_used_at,
    }
}

pub(crate) fn pending_info(p: HostedPending) -> HostedPendingInfo {
    HostedPendingInfo {
        subject: p.subject,
        issuer: p.issuer,
        email: p.email,
        email_label: EMAIL_UNVERIFIED_LABEL.to_owned(),
        first_seen_unix_seconds: p.first_seen,
        last_seen_unix_seconds: p.last_seen,
        expires_unix_seconds: p.expires_at,
        remote: p.remote,
    }
}
