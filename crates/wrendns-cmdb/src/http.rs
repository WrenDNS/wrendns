// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.11a; ADR-1118 note (e) of 2026-11-30) - the trimmed copy of the node API's
//! helpers (design section 8.2: a copy, not a link to `wrendns-api`): RFC 9457 problems with a
//! stable `code`, the bearer token and a constant-time comparison.

use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;

/// Stable error codes (a subset of the node's, same spelling).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    InvalidParameter,
    Unauthorized,
    Forbidden,
    AgentNotAllowed,
    NotFound,
    Conflict,
    RateLimited,
    PayloadTooLarge,
    Unavailable,
    Internal,
}

/// A problem, as `application/problem+json`.
#[derive(Debug, Clone, Serialize)]
pub struct Problem {
    pub status: u16,
    pub code: Code,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(skip)]
    pub retry_after: Option<u64>,
}

impl Problem {
    pub fn new(status: u16, code: Code, detail: impl Into<String>) -> Self {
        Self {
            status,
            code,
            detail: detail.into(),
            hint: None,
            retry_after: None,
        }
    }

    #[must_use]
    pub fn hint(mut self, h: impl Into<String>) -> Self {
        self.hint = Some(h.into());
        self
    }

    #[must_use]
    pub fn retry_after(mut self, secs: u64) -> Self {
        self.retry_after = Some(secs);
        self
    }

    pub fn invalid(detail: impl Into<String>) -> Self {
        Self::new(422, Code::InvalidParameter, detail)
    }

    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::new(404, Code::NotFound, detail)
    }

    pub fn agent_not_allowed(detail: impl Into<String>) -> Self {
        Self::new(403, Code::AgentNotAllowed, detail)
    }

    pub fn unauthorized() -> Self {
        Self::new(401, Code::Unauthorized, "sign in first").hint(
            "Sign in through WrenDNS (the CMDB's pages do it for you), or send `Authorization: Bearer <token>` with a WrenDNS token limited to this companion (scope `companion:cmdb:<role>`).",
        )
    }

    pub fn internal(detail: impl Into<String>) -> Self {
        Self::new(500, Code::Internal, detail)
    }
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = serde_json::to_vec(&self).unwrap_or_default();
        let mut resp = (
            status,
            [(header::CONTENT_TYPE, "application/problem+json")],
            body,
        )
            .into_response();
        if let Some(secs) = self.retry_after
            && let Ok(v) = header::HeaderValue::from_str(&secs.to_string())
        {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
        resp
    }
}

/// Equal bytes, in time that does not depend on where they differ.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The token of an `Authorization: Bearer` header.
pub fn bearer(h: &HeaderMap) -> Option<&str> {
    let v = h.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}
