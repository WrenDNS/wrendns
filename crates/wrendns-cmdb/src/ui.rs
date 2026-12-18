// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.11c; ADR-1118 note (e) of 2026-11-30) - the companion's own pages: the UI's
//! second entry (`ui/src/cmdb/`, built by `npm run build:cmdb` into `ui/dist-cmdb` under its own
//! 256 KiB budget) compiled into the binary, served on every `GET` no route claims. A trimmed copy
//! of the node's `wrendns-api` UI server (design section 8.2: a copy, not a link): the stored
//! `.gz` to a browser that accepts gzip, inflated for any other client; hashed assets cached for a
//! year, `index.html` never. A build without `ui/dist-cmdb` still compiles and serves a short page
//! saying so.
//!
//! The pages may be framed only by the node origins of the pairing bundle (`frame-ancestors`, the
//! bundle's `frame_origins`); while the companion is not paired nothing may frame them
//! (`frame-ancestors 'none'` and `X-Frame-Options: DENY`). Paths under `/api/` and
//! `/.well-known/` that no route claims are 404 here, never a page; the contract's `embed` entry
//! is the same page ([`embed`]).

use std::borrow::Cow;

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};

use crate::api::App;

#[derive(rust_embed::Embed)]
#[folder = "../../ui/dist-cmdb"]
#[allow_missing = true]
struct Assets;

const MISSING: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>WrenDNS CMDB</title></head>\
    <body><h1>WrenDNS CMDB</h1><p>This build has no pages. Build them with <code>npm --prefix ui ci &amp;&amp; \
    npm --prefix ui run build:cmdb</code>, then rebuild the companion. The API answers at \
    <code>/api/v1/status</code>.</p></body></html>";

/// The most one embedded file may inflate to: a damaged stream cannot grow past it.
const MAX_INFLATED: usize = 4 << 20;

/// Whether this build has its pages (the status's `ui`).
pub fn built() -> bool {
    Assets::get("index.html.gz").is_some() || Assets::get("index.html").is_some()
}

/// The pages' Content Security Policy: nothing inline, nothing from elsewhere, framed only by
/// `frame_origins` (each already checked by `keys::origin_ok`: an `https://` origin with no space
/// or quote).
pub fn csp(frame_origins: &[String]) -> String {
    let ancestors = if frame_origins.is_empty() {
        "'none'".to_owned()
    } else {
        frame_origins.join(" ")
    };
    format!(
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; \
         connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors {ancestors}"
    )
}

fn content_type(path: &str) -> &'static str {
    match path.rsplit_once('.').map_or("", |(_, ext)| ext) {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "json" => "application/json",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// What `ui/scripts/postbuild.mjs` writes: a 10-byte header with no optional fields, a deflate
/// stream, CRC-32 and the length. The length is checked; `None` for anything else.
fn gunzip(gz: &[u8]) -> Option<Vec<u8>> {
    let (head, rest) = gz.split_at_checked(10)?;
    if !head.starts_with(&[0x1f, 0x8b, 8, 0]) {
        return None;
    }
    let (stream, tail) = rest.split_at_checked(rest.len().checked_sub(8)?)?;
    let size = u32::from_le_bytes(tail.get(4..8)?.try_into().ok()?);
    let out = miniz_oxide::inflate::decompress_to_vec_with_limit(stream, MAX_INFLATED).ok()?;
    (out.len() == usize::try_from(size).ok()?).then_some(out)
}

/// Whether the request accepts gzip (RFC 9110 section 12.5.3: names ignore case; a zero `q`
/// refuses).
pub fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|e| {
            let mut parts = e.trim().split(';');
            let name = parts.next().map(str::trim).unwrap_or_default();
            name.eq_ignore_ascii_case("gzip")
                && !parts.any(|p| {
                    let p = p.trim();
                    p.get(..2).is_some_and(|k| k.eq_ignore_ascii_case("q="))
                        && p.get(2..)
                            .and_then(|q| q.trim().parse::<f32>().ok())
                            .is_some_and(|q| q <= 0.0)
                })
        })
}

/// The router's fallback: a page for a `GET` or `HEAD`, 404 for an unknown API path, 405 for
/// anything else.
pub async fn fallback(State(app): State<App>, method: Method, uri: Uri, h: HeaderMap) -> Response {
    let path = uri.path();
    if path.starts_with("/api/") || path.starts_with("/.well-known/") || path == "/api" {
        return StatusCode::NOT_FOUND.into_response();
    }
    if method != Method::GET && method != Method::HEAD {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let origins = app
        .signin
        .as_ref()
        .map(|s| s.frame_origins())
        .unwrap_or_default();
    serve(path, &h, &origins)
}

/// REQ: DSC-918 (T31.11c; contract section 7.14.7, scenario S1) - `GET
/// /.well-known/wrendns-companion/v1/embed`: the page the node's pane frames first. It is the same
/// `index.html`; the page knows it is the embed entry by its path, starts the handoff, and then
/// moves to the application document (`/#/<route>`).
pub async fn embed(State(app): State<App>, h: HeaderMap) -> Response {
    let origins = app
        .signin
        .as_ref()
        .map(|s| s.frame_origins())
        .unwrap_or_default();
    serve("/index.html", &h, &origins)
}

/// Serves one file (`/` is `index.html`); anything else is 404.
pub fn serve(uri_path: &str, headers: &HeaderMap, frame_origins: &[String]) -> Response {
    let path = match uri_path.trim_start_matches('/') {
        "" | "index.html" => "index.html",
        p => p,
    };
    if path
        .split('/')
        .any(|seg| seg.is_empty() || seg == ".." || seg == "." || seg.contains('\\'))
        || std::path::Path::new(path)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("gz"))
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    let (body, encoded): (Cow<'static, [u8]>, bool) = match Assets::get(&format!("{path}.gz")) {
        Some(f) if accepts_gzip(headers) => (f.data, true),
        Some(f) => match gunzip(&f.data) {
            Some(plain) => (Cow::Owned(plain), false),
            None => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        },
        None => match Assets::get(path) {
            Some(f) => (f.data, false),
            None if path == "index.html" => (Cow::Borrowed(MISSING.as_bytes()), false),
            None => return StatusCode::NOT_FOUND.into_response(),
        },
    };
    let mut resp = body.into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(content_type(path)),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if path.starts_with("assets/") {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        }),
    );
    h.insert(header::VARY, HeaderValue::from_static("accept-encoding"));
    if encoded {
        h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }
    if let Ok(v) = HeaderValue::from_str(&csp(frame_origins)) {
        h.insert(header::CONTENT_SECURITY_POLICY, v);
    }
    if frame_origins.is_empty() {
        h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    }
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}
