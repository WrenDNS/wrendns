// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-910 (T43.6; ADR-1124 point 18, design 8.1 steps 2 to 5, D5) — an OIDC administrator's
//! proof for one update operation, on the primary, through the sign-in code's own pieces: the same
//! store of flows ([`super::Shared`]), the same discovery, key set, token request and ID-token
//! checks. What differs is only what a flow is bound to and what is read from the token:
//!
//! - **Begin** ([`Oidc::begin_update`]): a state `upd_` and 128 random bits, a nonce and a PKCE
//!   verifier that stay in this process; bound to the operation, the user, the entry node, the
//!   entry node's callback (a redirect URI of the registered shape), the hash of the browser
//!   binding, the cluster epoch and the start time; at most [`UPDATE_FLOWS_PER_USER`] open per user
//!   (a new begin removes that user's oldest), each for [`UPDATE_FLOW_TTL`]. The authorization
//!   request asks for `prompt=login` and `max_age=0`.
//! - **Take, then complete** ([`Oidc::take_update`], [`Oidc::complete_update`]): the flow is removed
//!   by its state (single use) before anything else, the binding compared in constant time, the
//!   code exchanged with the flow's own verifier and redirect URI, and the ID token verified as at
//!   a sign-in (`iss`, `aud`, `azp`, `exp`, `iat`, `nbf`, the flow's nonce); `auth_time` is read
//!   (absent: `None`; not a whole number: refused). The ID token is neither kept nor passed on.
//! - **Who and when**: [`Auth::update_oidc_user`] maps the token to the user who began the flow
//!   and checks that the primary counts them as an admin; [`fresh_sign_in`] is the `auth_time`
//!   window.
//! - **A code wait** ([`Oidc::park_code`], [`Oidc::take_code`]): when the provider reports no
//!   sign-in time, a new random handle, kept only as its hash, for [`UPDATE_CODE_TTL`], used once.
//!
//! Nothing here logs a state, a nonce, a verifier, a code, a handle or a token.

use std::sync::PoisonError;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{self, SHA256};
use serde_json::Value;
use wrendns_store::state::User;

use super::{Flow, Identity, MAX_FLOWS, Oidc, claims, crypto, enc, id_token_algs, identity, jose};
use crate::auth::{Auth, Role};
use crate::problem::Code;

/// An update proof flow's state begins with this; a node that receives a callback with such a
/// state never exchanges its code (it has no verifier) and forwards it to the primary.
pub const UPDATE_STATE_PREFIX: &str = "upd_";
/// How long an update proof flow lasts (design 8.1 step 2).
pub const UPDATE_FLOW_TTL: Duration = Duration::from_secs(300);
/// How long a code wait lasts (design 8.1 step 5).
pub const UPDATE_CODE_TTL: Duration = Duration::from_secs(120);
/// The most open update proof flows per user; a new begin removes the oldest (design 8.1 step 2).
pub const UPDATE_FLOWS_PER_USER: usize = 2;

/// What an update proof flow is bound to, beyond its provider. Kept only in the primary's memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateBinding {
    /// The user who began it (the session's user on the entry node).
    pub user: String,
    /// The entry node that began it.
    pub entry: String,
    /// The operation and its fields, as the rollout encodes them (opaque here).
    pub operation: Value,
    /// The cluster epoch at the begin: a primary change loses the flow.
    pub epoch: u64,
    /// The hash of the browser binding value (`crypto::secret_hash`).
    pub binding_hash: Vec<u8>,
    /// When the flow began (Unix seconds, the primary's clock).
    pub started_unix: u64,
}

/// Why an update proof flow went no further. Each is a `reauth_failed` reason except
/// `Unreachable` (503 `provider_unreachable`) and `Busy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateFlowError {
    /// The provider isn't configured here under that ID and issuer.
    ProviderUnknown,
    /// No such flow: unknown, already used, replaced by newer ones, or older than 5 minutes.
    FlowExpired,
    /// The binding value isn't the one the flow was begun with.
    BindingMismatch,
    /// The provider can't be reached, or its discovery read.
    Unreachable(String),
    /// The provider refused the code, or its ID token isn't valid (the reason, never the token).
    InvalidToken(String),
    /// Too many sign-ins and proofs in progress on this node.
    Busy,
    /// The redirect URI isn't a callback of the registered shape.
    BadRedirect,
}

impl UpdateFlowError {
    /// The `reauth_failed` reason, when it is one.
    pub fn reason(&self) -> Option<&'static str> {
        match self {
            Self::ProviderUnknown => Some("provider_unknown"),
            Self::FlowExpired => Some("flow_expired"),
            Self::BindingMismatch => Some("binding_mismatch"),
            Self::InvalidToken(_) => Some("invalid_token"),
            Self::BadRedirect => Some("bad_redirect"),
            Self::Unreachable(_) | Self::Busy => None,
        }
    }
}

/// A flow taken from the store (single use), not yet completed.
#[derive(Debug)]
pub struct PendingUpdate {
    provider: String,
    issuer: String,
    verifier: String,
    nonce: String,
    redirect: String,
    /// What the flow is bound to.
    pub binding: UpdateBinding,
}

/// A completed flow: who the provider says signed in, when (`auth_time`), and the binding.
#[derive(Debug)]
pub struct UpdateSignIn {
    pub provider: String,
    pub identity: Identity,
    /// `None`: the provider reported no sign-in time.
    pub auth_time: Option<u64>,
    pub binding: UpdateBinding,
}

/// An update proof waiting for an authenticator code.
#[derive(Debug, Clone)]
pub struct CodeWait {
    pub binding: UpdateBinding,
    /// The node the callback came through (the code must come through it too).
    pub via: String,
    pub provider: String,
    /// The token's `sub`, for the audit row.
    pub subject: String,
    at: Instant,
    /// When it began (Unix seconds).
    at_unix: u64,
}

/// Why the primary does not take a sign-in for the user who began the flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateUserRefusal {
    /// The token's subject maps to no user here, or to another than the one who began the flow.
    WrongUser,
    /// The user is disabled, or not an admin by the stored role or the provider's group rules.
    NotAdmin,
    /// The user was linked at another issuer of this provider.
    ProviderUnknown,
    /// The user store can't be read.
    Unavailable,
}

/// REQ: API-910 (ADR-1124 point 18) — a sign-in made for this flow: `auth_time` at most 2 minutes
/// before `now`, at most 60 s ahead of it (the `iat` allowance), and not earlier than 30 s before
/// the flow began.
pub fn fresh_sign_in(auth_time: u64, now: u64, started: u64) -> bool {
    auth_time.saturating_add(120) >= now
        && auth_time <= now.saturating_add(60)
        && auth_time.saturating_add(30) >= started
}

/// REQ: API-910 (T43.6, ADR-1125 point 27) — the redirect URI an entry node names for its callback:
/// `http(s)://host[:port]/api/v1/auth/oidc/{id}/callback` for the flow's own provider, the path
/// every node registers at the provider (ADR-062), with no user information, query or fragment.
/// The provider holds the registered list; this keeps a compromised entry node from naming any
/// other path of a registered host.
pub fn valid_callback(uri: &str, id: &str) -> bool {
    let Some(rest) = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))
    else {
        return false;
    };
    let Some((host, path)) = rest.split_once('/') else {
        return false;
    };
    !host.is_empty()
        && !host.contains(['@', '\\', '?', '#', '%', ' '])
        && host.chars().all(|c| c.is_ascii_graphic())
        && format!("/{path}") == format!("/api/v1/auth/oidc/{id}/callback")
        && !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

impl Oidc {
    /// REQ: API-910 (T43.6, ADR-1124 point 18) — this node's callback for provider `id` (what an
    /// entry node sends as its redirect URI), when it serves the provider.
    pub fn callback_uri(&self, id: &str) -> Option<String> {
        self.provider(id).ok().map(|_| self.redirect_uri(id))
    }

    /// REQ: API-910 (T43.6, design 8.1 step 2) — begins an update proof flow on the primary: the
    /// provider's authorization URL with `prompt=login`, `max_age=0`, the state, the nonce and the
    /// S256 challenge. The provider must be configured here under `id` with `issuer` (the entry
    /// node's), and `redirect` a callback of the registered shape.
    pub async fn begin_update(
        &self,
        id: &str,
        issuer: &str,
        redirect: &str,
        binding: UpdateBinding,
    ) -> Result<String, UpdateFlowError> {
        let p = self
            .provider(id)
            .map_err(|_| UpdateFlowError::ProviderUnknown)?;
        if p.issuer != issuer {
            return Err(UpdateFlowError::ProviderUnknown);
        }
        if !valid_callback(redirect, id) {
            return Err(UpdateFlowError::BadRedirect);
        }
        let d = self
            .discover(p)
            .await
            .map_err(|e| UpdateFlowError::Unreachable(e.detail))?;
        let verifier = crypto::random_secret();
        let challenge = URL_SAFE_NO_PAD.encode(digest::digest(&SHA256, verifier.as_bytes()));
        let state = format!(
            "{UPDATE_STATE_PREFIX}{}",
            crypto::hex(&rand::random::<[u8; 16]>())
        );
        let nonce = crypto::random_secret();
        let mut scope = String::from("openid");
        for s in p.scopes.iter().filter(|s| s.as_str() != "openid") {
            scope.push(' ');
            scope.push_str(s);
        }
        let query = [
            ("response_type", "code"),
            ("client_id", p.client_id.as_str()),
            ("redirect_uri", redirect),
            ("scope", scope.as_str()),
            ("state", state.as_str()),
            ("nonce", nonce.as_str()),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("prompt", "login"),
            ("max_age", "0"),
        ]
        .iter()
        .map(|(k, v)| format!("{k}={}", enc(v)))
        .collect::<Vec<_>>()
        .join("&");
        let sep = if d.meta.authorization_endpoint.contains('?') {
            '&'
        } else {
            '?'
        };
        let url = format!("{}{sep}{query}", d.meta.authorization_endpoint);
        let mut flows = self
            .shared
            .flows
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        flows.retain(|_, f| f.alive());
        // A new begin for a user who has the most open removes that user's oldest: a refusal
        // would let a stolen session, or a compromised entry node, keep the admin from beginning.
        let user = binding.user.to_lowercase();
        loop {
            let mine: Vec<(&String, Instant)> = flows
                .iter()
                .filter(|(_, f)| {
                    f.update
                        .as_ref()
                        .is_some_and(|(_, b)| b.user.to_lowercase() == user)
                })
                .map(|(k, f)| (k, f.started))
                .collect();
            if mine.len() < UPDATE_FLOWS_PER_USER {
                break;
            }
            let Some(oldest) = mine
                .into_iter()
                .min_by_key(|(_, at)| *at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            flows.remove(&oldest);
        }
        // REQ: API-910 (design 8.1 step 2, ADR-1125 point 28b) — a store full of sign-ins does not
        // refuse a begin: anyone can start a sign-in without signing in, so a refusal would let them
        // keep every OIDC admin from beginning. Update flows are bounded per admin above; when the
        // store is full, the oldest sign-in in progress goes (that person starts it again).
        make_room(&mut flows)?;
        flows.insert(
            state,
            Flow {
                provider: id.to_owned(),
                issuer: p.issuer.clone(),
                verifier,
                nonce,
                return_to: String::new(),
                redirect_uri: redirect.to_owned(),
                canonical_host: None,
                host_class: crate::auth::hosted::HostClass::Direct,
                browser: Vec::new(),
                started: Instant::now(),
                client: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                update: Some((redirect.to_owned(), binding)),
            },
        );
        Ok(url)
    }

    /// REQ: API-910 (T43.6, design 8.1 step 4) — removes the update proof flow of `state` (single
    /// use, whatever follows): `None` when there is none, it is a sign-in's, or it is older than
    /// [`UPDATE_FLOW_TTL`] (by this process's clock, and by `now`, Unix seconds, against the
    /// binding's start).
    pub fn take_update(&self, state: &str, now: u64) -> Option<PendingUpdate> {
        if !state.starts_with(UPDATE_STATE_PREFIX) {
            return None;
        }
        let f = self
            .shared
            .flows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(state)?;
        if !f.alive() {
            return None;
        }
        let (redirect, binding) = f.update?;
        if now.saturating_sub(binding.started_unix) >= UPDATE_FLOW_TTL.as_secs() {
            return None;
        }
        Some(PendingUpdate {
            provider: f.provider,
            issuer: f.issuer,
            verifier: f.verifier,
            nonce: f.nonce,
            redirect,
            binding,
        })
    }

    /// REQ: API-910 (T43.6, design 8.1 step 4) — completes a taken flow: the callback's provider
    /// is the flow's, the binding value hashes to the flow's (constant time), the code is exchanged
    /// with the flow's verifier and redirect URI, and the ID token is verified as at a sign-in. The
    /// token's `auth_time` is read; the token itself is dropped here.
    pub async fn complete_update(
        &self,
        pending: PendingUpdate,
        callback_provider: &str,
        code: &str,
        binding: &str,
        now: u64,
    ) -> Result<UpdateSignIn, UpdateFlowError> {
        if pending.provider != callback_provider {
            return Err(UpdateFlowError::ProviderUnknown);
        }
        if binding.is_empty()
            || !crypto::ct_eq(&crypto::secret_hash(binding), &pending.binding.binding_hash)
        {
            return Err(UpdateFlowError::BindingMismatch);
        }
        let p = self
            .provider(&pending.provider)
            .map_err(|_| UpdateFlowError::ProviderUnknown)?;
        if p.issuer != pending.issuer {
            return Err(UpdateFlowError::ProviderUnknown);
        }
        let d = self
            .discover(p)
            .await
            .map_err(|e| UpdateFlowError::Unreachable(e.detail))?;
        let id_token = self
            .exchange(p, &d.meta, code, &pending.verifier, &pending.redirect)
            .await
            .map_err(|e| {
                if e.code == Code::Unavailable {
                    UpdateFlowError::Unreachable(e.detail)
                } else {
                    UpdateFlowError::InvalidToken(e.detail)
                }
            })?;
        let allowed =
            id_token_algs(&d.meta).map_err(|e| UpdateFlowError::InvalidToken(e.detail))?;
        let verified = self
            .verified(p, &d, &id_token, jose::Kind::IdToken, &allowed)
            .await
            .map_err(|e| UpdateFlowError::InvalidToken(e.reason().to_string()))?;
        claims::id_token(
            &verified.payload,
            &claims::IdCheck {
                issuer: &p.issuer,
                client_id: &p.client_id,
                nonce: &pending.nonce,
                now,
            },
        )
        .map_err(UpdateFlowError::InvalidToken)?;
        let auth_time =
            claims::date(&verified.payload, "auth_time").map_err(UpdateFlowError::InvalidToken)?;
        Ok(UpdateSignIn {
            provider: pending.provider,
            identity: identity(&verified.payload, &p.username_claim, &p.groups_claim),
            auth_time,
            binding: pending.binding,
        })
    }

    /// REQ: API-910 (T43.6, design 8.1 step 5) — turns a completed flow into a code wait: a new
    /// random handle (returned once; only its hash is kept), the same binding, for
    /// [`UPDATE_CODE_TTL`]. `None` when too many are waiting.
    pub fn park_code(
        &self,
        binding: UpdateBinding,
        via: &str,
        provider: &str,
        subject: &str,
        now: u64,
    ) -> Option<String> {
        let handle = crypto::random_secret();
        let mut waits = self
            .shared
            .waits
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        waits.retain(|_, w| w.at.elapsed() < UPDATE_CODE_TTL);
        if waits.len() >= MAX_FLOWS {
            return None;
        }
        waits.insert(
            crypto::secret_hash(&handle),
            CodeWait {
                binding,
                via: via.to_owned(),
                provider: provider.to_owned(),
                subject: subject.to_owned(),
                at: Instant::now(),
                at_unix: now,
            },
        );
        Some(handle)
    }

    /// REQ: API-910 (T43.6, design 8.1 step 5) — removes the code wait of `handle` (single use,
    /// whatever follows): `None` when there is none or it is older than [`UPDATE_CODE_TTL`] (by
    /// this process's clock, and by `now`, Unix seconds).
    pub fn take_code(&self, handle: &str, now: u64) -> Option<CodeWait> {
        if handle.is_empty() {
            return None;
        }
        self.shared
            .waits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&crypto::secret_hash(handle))
            .filter(|w| {
                w.at.elapsed() < UPDATE_CODE_TTL
                    && now.saturating_sub(w.at_unix) < UPDATE_CODE_TTL.as_secs()
            })
    }
}

/// REQ: API-910 (design 8.1 step 2, ADR-1125 point 28b) — room for one update flow in a store that
/// is full: the oldest sign-ins in progress go. `Busy` only when every flow is an update flow.
fn make_room(flows: &mut std::collections::HashMap<String, Flow>) -> Result<(), UpdateFlowError> {
    while flows.len() >= MAX_FLOWS {
        let Some(oldest) = flows
            .iter()
            .filter(|(_, f)| f.update.is_none())
            .min_by_key(|(_, f)| f.started)
            .map(|(k, _)| k.clone())
        else {
            return Err(UpdateFlowError::Busy);
        };
        flows.remove(&oldest);
    }
    Ok(())
}

/// Lowercase user names, as the user store compares them.
fn same_user(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

impl Auth {
    /// REQ: API-910 (T43.6, design 8.1 step 4) — the user `who` stands for on this node (the
    /// primary), through its own users (ADR-045), never created here: it must be `flow_user` (who
    /// began the flow), enabled, and an admin by both its stored role and the provider's group
    /// rules. Blocking.
    pub fn update_oidc_user(
        &self,
        oidc: &Oidc,
        id: &str,
        who: &Identity,
        flow_user: &str,
    ) -> Result<User, UpdateUserRefusal> {
        if who.subject.is_empty() {
            return Err(UpdateUserRefusal::WrongUser);
        }
        let user = self
            .state()
            .user_by_oidc(id, &who.subject)
            .map_err(|_| UpdateUserRefusal::Unavailable)?
            .ok_or(UpdateUserRefusal::WrongUser)?;
        let user = self
            .check_link(oidc, id, user)
            .map_err(|_| UpdateUserRefusal::ProviderUnknown)?;
        if !same_user(&user.username, flow_user) {
            return Err(UpdateUserRefusal::WrongUser);
        }
        if user.disabled
            || Role::parse(&user.role) != Some(Role::Admin)
            || oidc.role(id, who).ok() != Some(Role::Admin)
        {
            return Err(UpdateUserRefusal::NotAdmin);
        }
        Ok(user)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ: API-910 (T43.6 AC 4, ADR-1124 point 18) — the `auth_time` window: at most 2 minutes
    /// old, at most 60 s ahead, and not earlier than 30 s before the flow began.
    #[test]
    fn api_910_fresh_sign_in_window() {
        let (now, started) = (10_000, 9_990);
        assert!(fresh_sign_in(now, now, started));
        assert!(fresh_sign_in(now - 120, now, now - 120));
        assert!(!fresh_sign_in(now - 180, now, now - 200), "3 minutes old");
        assert!(
            !fresh_sign_in(started - 31, now, started),
            "before the flow began"
        );
        assert!(fresh_sign_in(started - 30, now, started));
        assert!(fresh_sign_in(now + 60, now, started));
        assert!(!fresh_sign_in(now + 120, now, started), "2 minutes ahead");
    }

    /// REQ: API-910 (T43.6, ADR-1125 point 27) — an entry node's redirect URI is its OIDC callback
    /// for the flow's own provider, nothing else of a registered host.
    #[test]
    fn api_910_a_callback_of_the_registered_shape() {
        for ok in [
            "https://pi-b.example/api/v1/auth/oidc/corp/callback",
            "http://192.0.2.7:8080/api/v1/auth/oidc/corp/callback",
        ] {
            assert!(valid_callback(ok, "corp"), "{ok}");
        }
        for bad in [
            "https://pi-b.example/api/v1/auth/oidc/other/callback",
            "https://pi-b.example/api/v1/auth/oidc/corp/callback?x=1",
            "https://pi-b.example/api/v1/auth/oidc/corp/callback#x",
            "https://user@pi-b.example/api/v1/auth/oidc/corp/callback",
            "https://pi-b.example/#/api/v1/auth/oidc/corp/callback",
            "https://pi-b.example/elsewhere",
            "javascript:alert(1)//api/v1/auth/oidc/corp/callback",
            "https:///api/v1/auth/oidc/corp/callback",
            "ftp://pi-b.example/api/v1/auth/oidc/corp/callback",
        ] {
            assert!(!valid_callback(bad, "corp"), "{bad}");
        }
    }

    /// REQ: API-910 (T43.6 AC 4) — every reason a flow ends without a sign-in is a `reauth_failed`
    /// reason of ADR-1124 point 19 or ADR-1125 point 27, except an unreachable provider.
    #[test]
    fn api_910_flow_errors_and_their_reasons() {
        assert_eq!(
            UpdateFlowError::BindingMismatch.reason(),
            Some("binding_mismatch")
        );
        assert_eq!(UpdateFlowError::FlowExpired.reason(), Some("flow_expired"));
        assert_eq!(
            UpdateFlowError::ProviderUnknown.reason(),
            Some("provider_unknown")
        );
        assert_eq!(UpdateFlowError::Unreachable("x".into()).reason(), None);
    }
}
