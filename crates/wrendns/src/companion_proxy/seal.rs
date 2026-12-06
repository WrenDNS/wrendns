// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906 (T31.27; ADR-1121 point 18, §8.3, §8.6) — The `/c/` response seal, header
//! allow-lists, CSP directive stripper, path validator, and WHATWG `Location` rewriter.
//!
//! [`Sealed`] has NO public constructor outside this module and NO conversion except [`seal`],
//! guaranteeing by construction that every response leaving `/c/` — upstream answers, redirects,
//! preflights, and node-generated errors — carries the node's sandbox policy, `nosniff`, and
//! `no-referrer`, with every disallowed header stripped.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::Body;
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::response::{IntoResponse, Response};
use url::Url;

/// Opaque wrapper guaranteeing every `/c/` response has passed through [`seal`].
/// No code outside this module can construct a `Sealed`.
pub(crate) struct Sealed(Response);

impl Sealed {
    /// Consumes the sealed response at the listener boundary (the sole exit into hyper).
    pub(crate) fn into_response(self) -> Response {
        self.0
    }
}

/// Context applied when sealing a `/c/` response.
#[derive(Debug, Clone)]
pub(crate) struct SealContext {
    /// Exact verified shell origin (`https://host[:port]` or `http://localhost[:port]`), or
    /// `None` for `421 misdirected_request` / unverified hosts (yields `frame-ancestors 'none'`).
    pub(crate) shell_origin: Option<String>,
    /// True iff the incoming request carried `Origin: null`.
    pub(crate) origin_is_null: bool,
    /// Prefix (`/c/<id>/p/<pass>/` or `/c/<id>/a/`) for `Location` rewriting on upstream answers.
    pub(crate) prefix: Option<String>,
    /// Canonical upstream origin (`https://xdr.home.example.net`) for rewriting absolute upstream
    /// `Location` values back into `prefix`.
    pub(crate) upstream_origin: Option<String>,
    /// Exact browser request path (including `prefix`) used as the WHATWG base URL for relative
    /// `Location` headers.
    pub(crate) request_path: String,
    /// True for node-generated answers (errors, preflights, top-level 303 redirect): preserves
    /// node-set `Location` and CORS preflight headers without running upstream redirect rules.
    pub(crate) is_node_generated: bool,
    /// Optional `WrenDNS-Proxy-Error` code set only by the node itself.
    pub(crate) proxy_error: Option<&'static str>,
    /// Counters for dropped companion headers (metrics/diagnostics).
    pub(crate) set_cookie_drops: Option<Arc<AtomicU64>>,
    pub(crate) bad_csp_drops: Option<Arc<AtomicU64>>,
}

/// Response headers allowed to pass through from an upstream companion (§8.6).
/// `content-security-policy` and `location` are handled specially.
const ALLOWED_RESPONSE_HEADERS: &[&str] = &[
    "content-type",
    "content-length",
    "content-encoding",
    "content-language",
    "content-disposition",
    "content-range",
    "accept-ranges",
    "cache-control",
    "etag",
    "expires",
    "last-modified",
    "vary",
    "retry-after",
    "permissions-policy",
    "x-request-id",
];

/// Request headers allowed to be forwarded on the browser path (§8.4).
/// `content-length` is never copied blindly (recomputed/chunked by hyper).
pub(crate) const ALLOWED_BROWSER_REQUEST_HEADERS: &[&str] = &[
    "accept",
    "accept-encoding",
    "accept-language",
    "cache-control",
    "content-type",
    "if-match",
    "if-none-match",
    "if-modified-since",
    "if-unmodified-since",
    "if-range",
    "range",
    "pragma",
    "user-agent",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "sec-fetch-user",
    "last-event-id",
];

/// Request headers allowed on the API-client path (`/c/<id>/a/`) — same allow-list without
/// `Sec-Fetch-*` (§8.4).
pub(crate) const ALLOWED_CLIENT_REQUEST_HEADERS: &[&str] = &[
    "accept",
    "accept-encoding",
    "accept-language",
    "cache-control",
    "content-type",
    "if-match",
    "if-none-match",
    "if-modified-since",
    "if-unmodified-since",
    "if-range",
    "range",
    "pragma",
    "user-agent",
    "last-event-id",
];

/// REQ: API-906 (T31.27, §8.3) — validates the raw path portion after `/c/<id>/p/<pass>/` or
/// `/c/<id>/a/` BEFORE any percent-decoding. Query strings are NOT passed here and travel
/// byte-for-byte untouched.
pub(crate) fn validate_raw_subpath(raw_subpath: &str) -> Result<(), &'static str> {
    if raw_subpath
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'\\' || b == b';')
    {
        return Err("path contains forbidden control character, backslash, or semicolon");
    }
    if raw_subpath.contains("//") || raw_subpath.starts_with('/') {
        return Err("path contains an empty segment");
    }
    let lower = raw_subpath.to_ascii_lowercase();
    if lower.contains("%2f") || lower.contains("%5c") || lower.contains("%2e") {
        return Err("path contains forbidden percent-encoded slash, backslash, or dot");
    }
    for seg in raw_subpath.split('/') {
        if seg == "." || seg == ".." {
            return Err("path contains dot segment");
        }
    }
    Ok(())
}

/// REQ: API-906 (T31.27, §8.6) — parses a companion's `Content-Security-Policy` header value and
/// removes `frame-ancestors`, `sandbox`, `report-uri`, and `report-to` from every comma-separated
/// policy. Returns `None` if the header is malformed (dropped whole and counted).
pub(crate) fn sanitize_companion_csp(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.len() > 8192
        || raw
            .bytes()
            .any(|b| b == 0x00 || b == b'\r' || b == b'\n' || (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return None;
    }
    let mut kept_policies = Vec::new();
    for policy in raw.split(',') {
        let mut kept_dirs = Vec::new();
        for dir in policy.split(';') {
            let trimmed = dir.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut tokens = trimmed.split_ascii_whitespace();
            let Some(name) = tokens.next() else {
                continue;
            };
            // RFC / CSP3 directive-name = 1*( ALPHA / DIGIT / "-" )
            if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return None;
            }
            let lower = name.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "frame-ancestors" | "sandbox" | "report-uri" | "report-to"
            ) {
                continue;
            }
            kept_dirs.push(trimmed);
        }
        if !kept_dirs.is_empty() {
            kept_policies.push(kept_dirs.join("; "));
        }
    }
    Some(kept_policies.join(", "))
}

/// REQ: API-906 (T31.27, §8.6) — rewrites an upstream companion's `Location` header using the
/// WHATWG URL parser (`url::Url`).
///
/// - Rejects values starting with `//` or `\`, or containing `\` or ASCII control characters.
/// - Rewrites absolute companion-root paths (`/x`) into `<prefix>x` and absolute URLs matching
///   `upstream_origin` into `<prefix>...`.
/// - Resolves the candidate against `<shell_origin><request_path>` and verifies the final origin
///   equals `shell_origin` and the final path begins with `prefix` (preventing dot-segment escapes).
/// - Returns the rewritten absolute-path form (`<prefix>...[?query][#fragment]`).
pub(crate) fn rewrite_location(
    raw_loc: &str,
    shell_origin: &str,
    prefix: &str,
    upstream_origin: Option<&str>,
    request_path: &str,
) -> Result<String, String> {
    let loc = raw_loc.trim();
    if loc.is_empty() {
        return Err("empty Location header".to_owned());
    }
    if loc.starts_with("//")
        || loc.starts_with('\\')
        || loc.contains('\\')
        || loc.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(loc.to_owned());
    }
    let base_shell = Url::parse(shell_origin).map_err(|_| loc.to_owned())?;
    let base_url = base_shell.join(request_path).map_err(|_| loc.to_owned())?;
    let prefix_trimmed = prefix.trim_end_matches('/');

    // Map companion-root `/foo` and upstream-origin `https://companion/foo` into `<prefix>/foo`
    // before resolving dot segments via WHATWG URL resolution.
    let candidate = if let Some(rest) = loc.strip_prefix('/') {
        if loc.starts_with(prefix) {
            loc.to_owned()
        } else {
            format!("{prefix_trimmed}/{rest}")
        }
    } else if let Some(up_origin) = upstream_origin
        && let Ok(up_url) = Url::parse(up_origin)
        && let Ok(parsed_loc) = Url::parse(loc)
        && parsed_loc.origin() == up_url.origin()
    {
        let mut rewritten = format!(
            "{prefix_trimmed}/{}",
            parsed_loc.path().trim_start_matches('/')
        );
        if let Some(q) = parsed_loc.query() {
            rewritten.push('?');
            rewritten.push_str(q);
        }
        if let Some(f) = parsed_loc.fragment() {
            rewritten.push('#');
            rewritten.push_str(f);
        }
        rewritten
    } else {
        loc.to_owned()
    };

    let resolved = base_url.join(&candidate).map_err(|_| loc.to_owned())?;
    if resolved.origin() != base_shell.origin() {
        return Err(loc.to_owned());
    }
    if !resolved.path().starts_with(prefix) {
        return Err(loc.to_owned());
    }
    let mut out = resolved.path().to_owned();
    if let Some(q) = resolved.query() {
        out.push('?');
        out.push_str(q);
    }
    if let Some(f) = resolved.fragment() {
        out.push('#');
        out.push_str(f);
    }
    Ok(out)
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Builds a sealed node-generated JSON error response (`{"error", "code"}` + `WrenDNS-Proxy-Error`)
/// or small HTML notice for iframe document errors (§8.7, §8.8).
pub(crate) fn node_error_response(
    status: StatusCode,
    code: &'static str,
    message: &str,
    retry_after: Option<u64>,
    html_document: bool,
    ctx: &SealContext,
) -> Sealed {
    let mut resp = if html_document {
        let escaped = escape_html(message);
        let body = format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>WrenDNS Companion</title></head>\
             <body style=\"font-family:system-ui,sans-serif;padding:24px\"><h1>Companion unavailable</h1>\
             <p>{escaped}</p><p>DNS answering is not affected.</p></body></html>"
        );
        (
            status,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            body,
        )
            .into_response()
    } else {
        let payload = serde_json::json!({
            "error": message,
            "code": code,
        });
        let bytes = serde_json::to_vec(&payload).unwrap_or_default();
        (status, [(header::CONTENT_TYPE, "application/json")], bytes).into_response()
    };
    if let Some(secs) = retry_after
        && let Ok(v) = HeaderValue::from_str(&secs.to_string())
    {
        resp.headers_mut().insert(header::RETRY_AFTER, v);
    }
    let mut node_ctx = ctx.clone();
    node_ctx.is_node_generated = true;
    node_ctx.proxy_error = Some(code);
    seal(resp, &node_ctx)
}

/// REQ: API-906 (T31.27, §8.6) — THE SOLE EXIT for every response under `/c/`.
///
/// Applies the strict response header allow-list, strips forbidden directives from any companion
/// CSP, refuses `multipart/x-mixed-replace`, rewrites `Location` (or replaces with 502
/// `redirect_off_companion`), and appends the node's sandbox CSP, `nosniff`, `no-referrer`, and
/// opaque-origin CORS headers.
#[allow(clippy::too_many_lines)] // single cohesive sealing pipeline guarantees one sole exit
pub(crate) fn seal(raw: Response, ctx: &SealContext) -> Sealed {
    let (mut parts, body) = raw.into_parts();

    // Refuse `multipart/x-mixed-replace` on upstream responses (§8.6).
    if !ctx.is_node_generated
        && let Some(ct) = parts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
        && ct
            .to_ascii_lowercase()
            .starts_with("multipart/x-mixed-replace")
    {
        return node_error_response(
            StatusCode::BAD_GATEWAY,
            "companion_unreachable",
            "companion returned disallowed content type multipart/x-mixed-replace",
            None,
            false,
            ctx,
        );
    }

    // Rewrite `Location` on upstream answers; refuse off-companion redirects with 502 and drop body.
    let mut rewritten_location: Option<HeaderValue> = None;
    let mut drop_body = false;
    if !ctx.is_node_generated {
        if let Some(loc_val) = parts.headers.get(header::LOCATION) {
            let raw_loc = loc_val.to_str().unwrap_or("");
            match (ctx.shell_origin.as_deref(), ctx.prefix.as_deref()) {
                (Some(shell), Some(prefix)) => {
                    match rewrite_location(
                        raw_loc,
                        shell,
                        prefix,
                        ctx.upstream_origin.as_deref(),
                        &ctx.request_path,
                    ) {
                        Ok(new_loc) => {
                            if let Ok(hv) = HeaderValue::from_str(&new_loc) {
                                rewritten_location = Some(hv);
                                drop_body = parts.status.is_redirection();
                            } else {
                                return redirect_off_companion(raw_loc, ctx);
                            }
                        }
                        Err(_) => {
                            return redirect_off_companion(raw_loc, ctx);
                        }
                    }
                }
                _ => {
                    return redirect_off_companion(raw_loc, ctx);
                }
            }
        }
    } else if let Some(loc) = parts.headers.get(header::LOCATION) {
        rewritten_location = Some(loc.clone());
    }

    let mut clean = HeaderMap::new();
    let mut had_content_type = false;
    let mut had_vary_origin = false;

    for (name_opt, val) in &parts.headers {
        let name = name_opt.as_str();
        if name == "set-cookie" {
            if let Some(c) = &ctx.set_cookie_drops {
                c.fetch_add(1, Ordering::Relaxed);
            }
            continue;
        }
        if name == "content-security-policy" {
            if let Ok(s) = val.to_str()
                && let Some(sanitized) = sanitize_companion_csp(s)
            {
                if !sanitized.is_empty()
                    && let Ok(hv) = HeaderValue::from_str(&sanitized)
                {
                    clean.append(header::CONTENT_SECURITY_POLICY, hv);
                }
            } else if let Some(c) = &ctx.bad_csp_drops {
                c.fetch_add(1, Ordering::Relaxed);
            }
            continue;
        }
        if name == "location" {
            continue;
        }
        if ctx.is_node_generated
            && matches!(
                name,
                "access-control-allow-methods"
                    | "access-control-allow-headers"
                    | "access-control-max-age"
            )
        {
            clean.append(name_opt.clone(), val.clone());
            continue;
        }
        if ALLOWED_RESPONSE_HEADERS.contains(&name) {
            if name == "content-type" {
                had_content_type = true;
            }
            if name == "vary"
                && val.to_str().is_ok_and(|v| {
                    v.split(',')
                        .any(|p| p.trim().eq_ignore_ascii_case("origin"))
                })
            {
                had_vary_origin = true;
            }
            // If we drop the body of a redirect, do not forward the old Content-Length.
            if drop_body && name == "content-length" {
                continue;
            }
            clean.append(name_opt.clone(), val.clone());
        }
    }

    if let Some(loc) = rewritten_location {
        clean.insert(header::LOCATION, loc);
    }
    if drop_body {
        clean.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    }

    // Always append the node's own sealing headers last (§8.6).
    let frame_ancestors = ctx.shell_origin.as_deref().unwrap_or("'none'");
    let node_csp = format!(
        "sandbox allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox allow-downloads; \
         frame-ancestors {frame_ancestors}; object-src 'none'"
    );
    let csp_val = HeaderValue::from_str(&node_csp).unwrap_or_else(|_| {
        HeaderValue::from_static(
            "sandbox allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox allow-downloads; frame-ancestors 'none'; object-src 'none'",
        )
    });
    clean.append(header::CONTENT_SECURITY_POLICY, csp_val);
    clean.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if !had_content_type {
        clean.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
    }
    clean.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if let Some(err_code) = ctx.proxy_error
        && let Ok(hv) = HeaderValue::from_str(err_code)
    {
        clean.insert(HeaderName::from_static("wrendns-proxy-error"), hv);
    }

    // Opaque-origin CORS on `/c/` ONLY when the browser sent `Origin: null` (§8.6).
    // Never `Access-Control-Allow-Credentials`.
    if ctx.origin_is_null {
        clean.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("null"),
        );
        if !had_vary_origin {
            clean.append(header::VARY, HeaderValue::from_static("Origin"));
        }
        clean.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static(
                "ETag, Content-Disposition, Content-Range, Retry-After, WrenDNS-Proxy-Error",
            ),
        );
    }

    parts.headers = clean;
    let out_body = if drop_body { Body::empty() } else { body };
    Sealed(Response::from_parts(parts, out_body))
}

fn redirect_off_companion(target: &str, ctx: &SealContext) -> Sealed {
    let short: String = target.chars().take(256).collect();
    let msg = format!("companion attempted to redirect outside its prefix: {short}");
    node_error_response(
        StatusCode::BAD_GATEWAY,
        "redirect_off_companion",
        &msg,
        None,
        false,
        ctx,
    )
}
