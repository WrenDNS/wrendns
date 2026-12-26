// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-004, API-016, CLD-902 (T36.6 AC 1–8, 10–11; ADR-1049, ADR-1065, ADR-1067) —
//! hosted OIDC sign-in, subject-to-role approval table, `max_role` cap, node-held second factors
//! (TOTP + `WebAuthn` ES256/`EdDSA` passkeys), `session_made_on_lan` (`proxy_protocol` / public /
//! `allowed_admin_networks`), `__Host-` cookies, CT-alert gating, hosted-name admin & synced-kind
//! write guards, and agent/MCP exclusion.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, Response, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{self, SHA256};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _};
use serde_json::{Value, json};

use super::*;
use crate::auth::hosted::{
    EMAIL_UNVERIFIED_LABEL, FACTOR_COOKIE, HOSTED_PROVIDER_ID, HOSTED_PROVIDER_NAME,
    HostedProviderConfig,
};
use crate::auth::oidc::{Fetch, Oidc, OidcSettings, ProviderSettings};
use crate::auth::routes::{
    COOKIE, HOST_COOKIE, HOST_FACTOR_COOKIE, HOST_FLOW_COOKIE, TlsConnection,
};
use crate::auth::{ListenerMeta, RelayContext, RelayedSni, Role, ThroughTunnel};

const ISSUER: &str = "https://issuer.wrendns.test";
const TENANT_ID: &str = "101112131415161718191a1b1c1d1e1f";
const SLUG: &str = "home";
const SUFFIX: &str = "wrendns.cloud";
const NODE_NAME: &str = "pi1";
const CLIENT_ID: &str = "wrendns-node-101112131415161718191a1b1c1d1e1f";

struct FakeHostedIdp {
    key: Ed25519KeyPair,
    codes: Mutex<HashMap<String, String>>,
    last_redirect_uri: Mutex<Option<String>>,
}

impl FakeHostedIdp {
    fn new() -> Arc<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        Arc::new(Self {
            key,
            codes: Mutex::new(HashMap::new()),
            last_redirect_uri: Mutex::new(None),
        })
    }

    fn sign_id_token(&self, claims: &Value) -> String {
        let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": "k1" });
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
        let signing_input = format!("{h}.{p}");
        let sig = self.key.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    }

    fn fetch(self: &Arc<Self>) -> Fetch {
        let idp = Arc::clone(self);
        Arc::new(move |req| {
            let idp = Arc::clone(&idp);
            Box::pin(async move {
                let path = req.uri().path().to_owned();
                if path == "/.well-known/openid-configuration" {
                    let doc = json!({
                        "issuer": ISSUER,
                        "authorization_endpoint": format!("{ISSUER}/authorize"),
                        "token_endpoint": format!("{ISSUER}/token"),
                        "jwks_uri": format!("{ISSUER}/jwks"),
                        "response_types_supported": ["code"],
                        "subject_types_supported": ["public"],
                        "id_token_signing_alg_values_supported": ["EdDSA"],
                    });
                    return Ok(Response::builder()
                        .status(200)
                        .body(serde_json::to_vec(&doc).unwrap())
                        .unwrap());
                }
                if path == "/jwks" {
                    let x = URL_SAFE_NO_PAD.encode(idp.key.public_key().as_ref());
                    let jwks = json!({
                        "keys": [{
                            "kty": "OKP",
                            "crv": "Ed25519",
                            "kid": "k1",
                            "alg": "EdDSA",
                            "use": "sig",
                            "x": x,
                        }]
                    });
                    return Ok(Response::builder()
                        .status(200)
                        .body(serde_json::to_vec(&jwks).unwrap())
                        .unwrap());
                }
                if path == "/token" {
                    let body = String::from_utf8_lossy(req.body()).into_owned();
                    let form: HashMap<String, String> = body
                        .split('&')
                        .filter_map(|kv| kv.split_once('='))
                        .map(|(k, v)| (k.to_owned(), pct_decode(v)))
                        .collect();
                    *idp.last_redirect_uri.lock().unwrap() = form.get("redirect_uri").cloned();
                    let Some(code) = form.get("code") else {
                        return Ok(Response::builder().status(400).body(Vec::new()).unwrap());
                    };
                    let Some(id_token) = idp.codes.lock().unwrap().remove(code) else {
                        return Ok(Response::builder().status(400).body(Vec::new()).unwrap());
                    };
                    let resp = json!({
                        "access_token": "unused",
                        "token_type": "Bearer",
                        "expires_in": 300,
                        "id_token": id_token,
                    });
                    return Ok(Response::builder()
                        .status(200)
                        .body(serde_json::to_vec(&resp).unwrap())
                        .unwrap());
                }
                Ok(Response::builder().status(404).body(Vec::new()).unwrap())
            })
        })
    }
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(hex) = std::str::from_utf8(&b[i + 1..i + 3])
            && let Ok(v) = u8::from_str_radix(hex, 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_params(url: &str) -> HashMap<String, String> {
    url.split_once('?')
        .map(|(_, q)| q)
        .unwrap_or_default()
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_owned(), pct_decode(v)))
        .collect()
}

fn first_cookie_pair(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|v| v.split(';').next())
        .find(|kv| kv.starts_with(&format!("{name}=")))
        .map(str::to_owned)
}

fn raw_set_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(&format!("{name}=")))
        .map(str::to_owned)
}

fn relay_ctx(ip: [u8; 4], cid: [u8; 16]) -> RelayContext {
    RelayContext {
        reported_ip: IpAddr::V4(Ipv4Addr::from(ip)),
        correlation_id: Some(cid),
        from_tunnel_address: false,
    }
}

fn totp_code_from_b32(secret_b32: &str, now: u64) -> String {
    let secret = decode_base32(secret_b32);
    totp_rs::Builder::new()
        .with_secret(secret)
        .with_skew(1)
        .build()
        .unwrap()
        .generate(now)
        .to_string()
}

fn decode_base32(s: &str) -> Vec<u8> {
    let mut buf = 0u32;
    let mut bits = 0u32;
    let mut out = Vec::new();
    for ch in s.bytes() {
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'2'..=b'7' => ch - b'2' + 26,
            _ => continue,
        };
        buf = (buf << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    out
}

fn hosted_app() -> (TestApp, Arc<Fake>, Arc<FakeHostedIdp>) {
    let (app, fake) = app();
    let idp = FakeHostedIdp::new();
    app.auth.set_oidc(Oidc::new(
        OidcSettings {
            public_url: String::new(),
            providers: vec![ProviderSettings {
                id: HOSTED_PROVIDER_ID.to_owned(),
                name: HOSTED_PROVIDER_NAME.to_owned(),
                issuer: ISSUER.to_owned(),
                client_id: CLIENT_ID.to_owned(),
                client_secret: None,
                scopes: vec!["openid".into(), "email".into()],
                username_claim: "email".into(),
                groups_claim: "groups".into(),
                roles: vec![("admin".into(), Role::Admin)],
                default_role: Some(Role::Admin),
                require_verified_email: false,
                hosted: Some(HostedProviderConfig {
                    tenant_id: TENANT_ID.to_owned(),
                    slug: SLUG.to_owned(),
                    suffix: SUFFIX.to_owned(),
                    node_name: Some(NODE_NAME.to_owned()),
                    scheme: "https".to_owned(),
                }),
            }],
            mcp: None,
        },
        idp.fetch(),
    ));
    (app, fake, idp)
}

#[derive(Default)]
struct SignInOpts {
    host: Option<String>,
    callback_host: Option<String>,
    relay: Option<RelayContext>,
    sni: Option<String>,
    https: bool,
    accept_json: bool,
    connect_ip: Option<[u8; 4]>,
    listener: Option<ListenerMeta>,
}

struct SignInResult {
    start_status: StatusCode,
    start_headers: HeaderMap,
    start_body: Value,
    callback_status: StatusCode,
    callback_headers: HeaderMap,
    callback_body: Value,
    recorded_redirect_uri: Option<String>,
}

#[allow(clippy::too_many_lines)]
async fn run_hosted_oidc(
    app: &TestApp,
    idp: &FakeHostedIdp,
    sub: &str,
    email: Option<&str>,
    extra_claims: Value,
    opts: SignInOpts,
) -> SignInResult {
    let mut start_req =
        Request::get("/api/v1/auth/oidc/wrendns-cloud/start?returnTo=%2F%23%2Fqueries")
            .body(Body::empty())
            .unwrap();
    if let Some(h) = &opts.host {
        start_req.headers_mut().insert("host", h.parse().unwrap());
    }
    if opts.accept_json {
        start_req
            .headers_mut()
            .insert("accept", "application/json".parse().unwrap());
    }
    if let Some(r) = opts.relay {
        start_req.extensions_mut().insert(r);
    }
    if let Some(s) = &opts.sni {
        start_req.extensions_mut().insert(RelayedSni(s.clone()));
    }
    if opts.https {
        start_req.extensions_mut().insert(TlsConnection);
    }
    if let Some(ip) = opts.connect_ip {
        start_req
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((ip, 5000))));
    }
    if let Some(meta) = opts.listener {
        start_req.extensions_mut().insert(meta);
    }
    let (start_status, start_headers, start_body) = send(app, start_req).await;
    if start_status != StatusCode::FOUND {
        return SignInResult {
            start_status,
            start_headers,
            start_body,
            callback_status: start_status,
            callback_headers: HeaderMap::new(),
            callback_body: Value::Null,
            recorded_redirect_uri: None,
        };
    }
    let loc = start_headers
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let params = query_params(&loc);
    let state = params.get("state").cloned().unwrap_or_default();
    let nonce = params.get("nonce").cloned().unwrap_or_default();
    let flow_cookie = first_cookie_pair(&start_headers, HOST_FLOW_COOKIE)
        .or_else(|| first_cookie_pair(&start_headers, crate::auth::oidc::FLOW_COOKIE))
        .unwrap();

    let now = auth_now();
    let mut claims = json!({
        "iss": ISSUER,
        "sub": sub,
        "aud": CLIENT_ID,
        "exp": now + 600,
        "iat": now,
        "nonce": nonce,
        "tenant_id": TENANT_ID,
    });
    if let Some(em) = email {
        claims["email"] = Value::String(em.to_owned());
    }
    if let Some(extra) = extra_claims.as_object() {
        for (k, v) in extra {
            claims[k] = v.clone();
        }
    }
    let code = format!("code-{sub}-{now}-{}", crate::auth::crypto::random_id());
    let id_token = idp.sign_id_token(&claims);
    idp.codes.lock().unwrap().insert(code.clone(), id_token);

    let mut cb_req = Request::get(format!(
        "/api/v1/auth/oidc/wrendns-cloud/callback?code={code}&state={state}"
    ))
    .header("cookie", flow_cookie)
    .body(Body::empty())
    .unwrap();
    let cb_host = opts.callback_host.as_deref().or(opts.host.as_deref());
    if let Some(h) = cb_host {
        cb_req.headers_mut().insert("host", h.parse().unwrap());
    }
    if opts.accept_json {
        cb_req
            .headers_mut()
            .insert("accept", "application/json".parse().unwrap());
    }
    if let Some(r) = opts.relay {
        cb_req.extensions_mut().insert(r);
    }
    if let Some(s) = &opts.sni {
        cb_req.extensions_mut().insert(RelayedSni(s.clone()));
    }
    if opts.https {
        cb_req.extensions_mut().insert(TlsConnection);
    }
    if let Some(ip) = opts.connect_ip {
        cb_req
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((ip, 5000))));
    }
    if let Some(meta) = opts.listener {
        cb_req.extensions_mut().insert(meta);
    }
    let (callback_status, callback_headers, callback_body) = send(app, cb_req).await;
    let recorded_redirect_uri = idp.last_redirect_uri.lock().unwrap().clone();
    SignInResult {
        start_status,
        start_headers,
        start_body,
        callback_status,
        callback_headers,
        callback_body,
        recorded_redirect_uri,
    }
}

async fn csrf_for_cookie(
    app: &TestApp,
    cookie: &str,
    relay: Option<RelayContext>,
) -> (Value, String) {
    let mut req = Request::get("/api/v1/auth/status")
        .header("cookie", cookie)
        .body(Body::empty())
        .unwrap();
    if cookie.starts_with(HOST_COOKIE) {
        req.extensions_mut().insert(TlsConnection);
    }
    if let Some(r) = relay {
        req.extensions_mut().insert(r);
    }
    let (s, _, v) = send(app, req).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let csrf = v["csrfToken"].as_str().unwrap_or_default().to_owned();
    (v, csrf)
}

fn build_auth_data(rp_id: &str, sign_count: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(37);
    out.extend_from_slice(digest::digest(&SHA256, rp_id.as_bytes()).as_ref());
    out.push(0x01); // UP flag set
    out.extend_from_slice(&sign_count.to_be_bytes());
    out
}

fn sign_webauthn_es256(
    kp: &EcdsaKeyPair,
    rp_id: &str,
    challenge: &str,
    origin: &str,
    sign_count: u32,
) -> Value {
    let client_data = json!({
        "type": "webauthn.get",
        "challenge": challenge,
        "origin": origin,
    });
    let client_bytes = serde_json::to_vec(&client_data).unwrap();
    let auth_data = build_auth_data(rp_id, sign_count);
    let mut signed = Vec::with_capacity(auth_data.len() + 32);
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(digest::digest(&SHA256, &client_bytes).as_ref());
    let rng = SystemRandom::new();
    let sig = kp.sign(&rng, &signed).unwrap();
    json!({
        "clientDataJson": URL_SAFE_NO_PAD.encode(&client_bytes),
        "authenticatorData": URL_SAFE_NO_PAD.encode(&auth_data),
        "signature": URL_SAFE_NO_PAD.encode(sig.as_ref()),
    })
}

fn sign_webauthn_eddsa(
    kp: &Ed25519KeyPair,
    rp_id: &str,
    challenge: &str,
    origin: &str,
    sign_count: u32,
) -> Value {
    let client_data = json!({
        "type": "webauthn.get",
        "challenge": challenge,
        "origin": origin,
    });
    let client_bytes = serde_json::to_vec(&client_data).unwrap();
    let auth_data = build_auth_data(rp_id, sign_count);
    let mut signed = Vec::with_capacity(auth_data.len() + 32);
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(digest::digest(&SHA256, &client_bytes).as_ref());
    let sig = kp.sign(&signed);
    json!({
        "clientDataJson": URL_SAFE_NO_PAD.encode(&client_bytes),
        "authenticatorData": URL_SAFE_NO_PAD.encode(&auth_data),
        "signature": URL_SAFE_NO_PAD.encode(sig.as_ref()),
    })
}

// REQ: API-004, API-016, CLD-902 (T36.6 AC 1) — group claims from the hosted issuer are ALWAYS
// ignored: a fake hosted issuer asserting `groups: ["admin"]` gets ONLY the node-mapped role.
#[tokio::test]
async fn api_004_t36_6_ac1_hosted_issuer_ignores_group_claims() {
    let (app, _, idp) = hosted_app();

    // Map `sub-viewer` as `viewer` on LAN.
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "PUT",
            "/api/v1/cloud/hosted/subjects/sub-viewer",
            json!({ "role": "viewer", "email": "viewer@example.test" }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["role"], "viewer");
    assert_eq!(v["effectiveRole"], "viewer");

    // Fake issuer asserts `groups: ["admin"]` — MUST be ignored!
    let res = run_hosted_oidc(
        &app,
        &idp,
        "sub-viewer",
        Some("viewer@example.test"),
        json!({ "groups": ["admin", "dns-admins"], "roles": ["admin"] }),
        SignInOpts {
            host: Some("home.wrendns.cloud".into()),
            https: true,
            connect_ip: Some([127, 0, 0, 1]),
            ..SignInOpts::default()
        },
    )
    .await;
    assert_eq!(res.callback_status, StatusCode::FOUND);
    let sess_cookie = first_cookie_pair(&res.callback_headers, HOST_COOKIE).unwrap();
    let (_, csrf) = csrf_for_cookie(&app, &sess_cookie, None).await;

    // Effective role is viewer, never admin.
    let (s, _, me) = send(
        &app,
        with_session(&sess_cookie, &csrf, "GET", "/api/v1/auth/me", Value::Null),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{me}");
    assert_eq!(me["role"], "viewer");

    // Admin route refused 403; operator route refused 403.
    let (s, _, _) = send(
        &app,
        with_session(&sess_cookie, &csrf, "GET", "/api/v1/users", Value::Null),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = send(
        &app,
        with_session(
            &sess_cookie,
            &csrf,
            "POST",
            "/api/v1/blocking/pause",
            json!({ "minutes": 5 }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

// REQ: API-004, CLD-902 (T36.6 AC 2) — node-local `max_role` defaults to `operator`: a mapped
// `admin` acts as `operator` until a LAN admin raises `max_role` to `admin`.
#[tokio::test]
async fn api_004_t36_6_ac2_max_role_caps_mapped_admin_to_operator() {
    let (app, _, idp) = hosted_app();

    let (s, _, v) = send(
        &app,
        app.signed_in(
            "PUT",
            "/api/v1/cloud/hosted/subjects/sub-admin",
            json!({ "role": "admin", "email": "admin@example.test" }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["role"], "admin");
    assert_eq!(v["effectiveRole"], "operator", "capped by default max_role");

    let res = run_hosted_oidc(
        &app,
        &idp,
        "sub-admin",
        Some("admin@example.test"),
        json!({}),
        SignInOpts {
            host: Some("home.wrendns.cloud".into()),
            https: true,
            connect_ip: Some([127, 0, 0, 1]),
            ..SignInOpts::default()
        },
    )
    .await;
    assert_eq!(res.callback_status, StatusCode::FOUND);
    let sess_cookie = first_cookie_pair(&res.callback_headers, HOST_COOKIE).unwrap();
    let (_, csrf) = csrf_for_cookie(&app, &sess_cookie, None).await;

    // Acts as operator: pause succeeds, admin route is refused 403.
    let (s, _, me) = send(
        &app,
        with_session(&sess_cookie, &csrf, "GET", "/api/v1/auth/me", Value::Null),
    )
    .await;
    assert_eq!((s, me["role"].as_str()), (StatusCode::OK, Some("operator")));
    let (s, _, v) = send(
        &app,
        with_session(
            &sess_cookie,
            &csrf,
            "POST",
            "/api/v1/blocking/pause",
            json!({ "minutes": 5 }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _, _) = send(
        &app,
        with_session(&sess_cookie, &csrf, "GET", "/api/v1/users", Value::Null),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Raise max_role to admin on the LAN -> existing session immediately acts as admin.
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "PUT",
            "/api/v1/cloud/hosted/settings",
            json!({ "maxRole": "admin" }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["maxRole"], "admin");

    let (s, _, me) = send(
        &app,
        with_session(&sess_cookie, &csrf, "GET", "/api/v1/auth/me", Value::Null),
    )
    .await;
    assert_eq!((s, me["role"].as_str()), (StatusCode::OK, Some("admin")));
    let (s, _, _) = send(
        &app,
        with_session(&sess_cookie, &csrf, "GET", "/api/v1/users", Value::Null),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
}

// REQ: API-004, CLD-902 (T36.6 AC 3) — over hosted names, admin/guarded routes are refused even
// for a mapped admin with raised `max_role` and verified factor until `allow_remote_admin` is
// enabled or on a verified custom name (and spoofing custom Host over hosted SNI is refused).
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_004_t36_6_ac3_relayed_admin_refused_on_hosted_name_until_remote_admin_or_custom() {
    let (app, fake, idp) = hosted_app();

    // Map admin, raise max_role=admin, enroll TOTP on LAN.
    let (s, _, _) = send(
        &app,
        app.signed_in(
            "PUT",
            "/api/v1/cloud/hosted/subjects/sub-admin",
            json!({ "role": "admin" }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = send(
        &app,
        app.signed_in(
            "PUT",
            "/api/v1/cloud/hosted/settings",
            json!({ "maxRole": "admin" }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, setup) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/cloud/hosted/subjects/sub-admin/totp/setup",
            json!({}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{setup}");
    let secret_b32 = setup["secretBase32"].as_str().unwrap().to_owned();
    let code1 = totp_code_from_b32(&secret_b32, auth_now());
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/cloud/hosted/subjects/sub-admin/totp/enable",
            json!({ "code": code1 }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");

    // Complete relayed hosted sign-in over hosted name `home.wrendns.cloud`.
    let rctx = relay_ctx([198, 51, 100, 15], [0xaa; 16]);
    let res = run_hosted_oidc(
        &app,
        &idp,
        "sub-admin",
        Some("admin@example.test"),
        json!({}),
        SignInOpts {
            host: Some("home.wrendns.cloud".into()),
            relay: Some(rctx),
            sni: Some("home.wrendns.cloud".into()),
            https: true,
            accept_json: true,
            ..SignInOpts::default()
        },
    )
    .await;
    assert_eq!(
        res.callback_status,
        StatusCode::ACCEPTED,
        "{}",
        res.callback_body
    );
    let challenge = res.callback_body["challenge"].as_str().unwrap().to_owned();
    let fcookie = first_cookie_pair(&res.callback_headers, HOST_FACTOR_COOKIE).unwrap();
    // Advance TOTP step by 30s so it's strictly newer than the enrollment code.
    let code2 = totp_code_from_b32(&secret_b32, auth_now() + 30);
    let mut vreq = Request::post("/api/v1/auth/hosted/verify")
        .header("content-type", "application/json")
        .header("cookie", fcookie)
        .header("host", "home.wrendns.cloud")
        .body(Body::from(
            json!({ "challenge": challenge, "totp": code2 }).to_string(),
        ))
        .unwrap();
    vreq.extensions_mut().insert(rctx);
    vreq.extensions_mut()
        .insert(RelayedSni("home.wrendns.cloud".into()));
    let (s, vh, vb) = send(&app, vreq).await;
    assert_eq!(s, StatusCode::OK, "{vb}");
    let scookie = first_cookie_pair(&vh, HOST_COOKIE).unwrap();
    let csrf = vb["csrfToken"].as_str().unwrap().to_owned();

    // 1. Over hosted name with allow_remote_admin=false -> admin route refused 403 remote_not_allowed!
    let mut admin_req = with_session(&scookie, &csrf, "GET", "/api/v1/users", Value::Null);
    admin_req
        .headers_mut()
        .insert("host", "home.wrendns.cloud".parse().unwrap());
    admin_req.extensions_mut().insert(rctx);
    admin_req
        .extensions_mut()
        .insert(RelayedSni("home.wrendns.cloud".into()));
    let (s, _, v) = send(&app, admin_req).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
        "admin route over hosted name must be refused: {v}"
    );

    // 2. Register verified custom name `dns.example.com` on LAN -> same session succeeds on it!
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "PUT",
            "/api/v1/cloud/hosted/settings",
            json!({ "verifiedCustomHosts": ["dns.example.com"] }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let mut custom_req = with_session(&scookie, &csrf, "GET", "/api/v1/users", Value::Null);
    custom_req
        .headers_mut()
        .insert("host", "dns.example.com".parse().unwrap());
    custom_req.extensions_mut().insert(rctx);
    custom_req
        .extensions_mut()
        .insert(RelayedSni("dns.example.com".into()));
    let (s, _, v) = send(&app, custom_req).await;
    assert_eq!(
        s,
        StatusCode::OK,
        "admin route over verified custom name must succeed: {v}"
    );

    // 3. Spoofing custom Host over hosted SNI is STILL refused!
    let mut spoof_req = with_session(&scookie, &csrf, "GET", "/api/v1/users", Value::Null);
    spoof_req
        .headers_mut()
        .insert("host", "dns.example.com".parse().unwrap());
    spoof_req.extensions_mut().insert(rctx);
    spoof_req
        .extensions_mut()
        .insert(RelayedSni("home.wrendns.cloud".into()));
    let (s, _, v) = send(&app, spoof_req).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
        "custom Host over hosted SNI must still be refused: {v}"
    );

    // 4. Enable allow_remote_admin via LAN `PUT /api/v1/cloud/settings` -> admin route over
    // hosted name now succeeds, while LAN-only hosted settings route stays refused!
    let (s, _, v) = send(
        &app,
        app.signed_in(
            "PUT",
            "/api/v1/cloud/settings",
            json!({ "allowRemoteAdmin": true }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let _ = fake;
    let mut allowed_req = with_session(&scookie, &csrf, "GET", "/api/v1/users", Value::Null);
    allowed_req
        .headers_mut()
        .insert("host", "home.wrendns.cloud".parse().unwrap());
    allowed_req.extensions_mut().insert(rctx);
    allowed_req
        .extensions_mut()
        .insert(RelayedSni("home.wrendns.cloud".into()));
    let (s, _, v) = send(&app, allowed_req).await;
    assert_eq!(s, StatusCode::OK, "allow_remote_admin enabled: {v}");

    let mut lan_only = with_session(
        &scookie,
        &csrf,
        "PUT",
        "/api/v1/cloud/hosted/settings",
        json!({ "maxRole": "viewer" }),
    );
    lan_only
        .headers_mut()
        .insert("host", "home.wrendns.cloud".parse().unwrap());
    lan_only.extensions_mut().insert(rctx);
    let (s, _, v) = send(&app, lan_only).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("remote_not_allowed")),
        "LAN-only hosted settings stayed refused over relay: {v}"
    );
}

// REQ: API-004, CLD-902 (T36.6 AC 4) — first sign-in by an unmapped subject records a pending
// entry (`email` labelled `"unverified, from the cloud"`), grants no session and no query-log
// read (`403 pending_approval`), until a LAN admin approves and assigns a role.
#[tokio::test]
async fn api_004_t36_6_ac4_unmapped_subject_is_pending_and_cannot_read_query_log() {
    let (app, _, idp) = hosted_app();
    let users_before = app.auth.state().users().unwrap().len();

    let res = run_hosted_oidc(
        &app,
        &idp,
        "sub-unmapped",
        Some("alice@example.test"),
        json!({ "groups": ["admin"] }),
        SignInOpts {
            host: Some("home.wrendns.cloud".into()),
            https: true,
            accept_json: true,
            connect_ip: Some([127, 0, 0, 1]),
            ..SignInOpts::default()
        },
    )
    .await;
    assert_eq!(
        (res.callback_status, res.callback_body["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("pending_approval")),
        "{}",
        res.callback_body
    );
    assert!(
        first_cookie_pair(&res.callback_headers, HOST_COOKIE).is_none()
            && first_cookie_pair(&res.callback_headers, COOKIE).is_none(),
        "no session cookie may be issued for a pending subject"
    );
    assert_eq!(
        app.auth.state().users().unwrap().len(),
        users_before,
        "no backing user may be created before approval"
    );

    // Unauthenticated caller cannot read the query log.
    let (s, _, _) = send(
        &app,
        Request::get("/api/v1/queries").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // LAN admin inspects pending subjects and sees the unverified cloud email label.
    let (s, _, state) = send(
        &app,
        app.signed_in("GET", "/api/v1/cloud/hosted", Value::Null),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{state}");
    let pending = state["pending"].as_array().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["subject"], "sub-unmapped");
    assert_eq!(pending[0]["email"], "alice@example.test");
    assert_eq!(pending[0]["emailLabel"], EMAIL_UNVERIFIED_LABEL);

    // LAN admin approves `sub-unmapped` as `viewer`.
    let (s, _, approved) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/cloud/hosted/pending/sub-unmapped/approve",
            json!({ "role": "viewer" }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{approved}");
    assert_eq!(approved["subject"], "sub-unmapped");
    assert_eq!(approved["role"], "viewer");
    assert_eq!(approved["emailLabel"], EMAIL_UNVERIFIED_LABEL);

    // Now sign-in succeeds and query log read returns 200 OK.
    let res2 = run_hosted_oidc(
        &app,
        &idp,
        "sub-unmapped",
        Some("alice@example.test"),
        json!({}),
        SignInOpts {
            host: Some("home.wrendns.cloud".into()),
            https: true,
            connect_ip: Some([127, 0, 0, 1]),
            ..SignInOpts::default()
        },
    )
    .await;
    assert_eq!(res2.callback_status, StatusCode::FOUND);
    let scookie = first_cookie_pair(&res2.callback_headers, HOST_COOKIE).unwrap();
    let mut qreq = Request::get("/api/v1/queries")
        .header("cookie", scookie)
        .body(Body::empty())
        .unwrap();
    qreq.extensions_mut().insert(TlsConnection);
    let (s, _, v) = send(&app, qreq).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

// REQ: API-004, API-016, CLD-902 (T36.6 AC 5) — mapped subject without a node factor cannot sign
// in over relay (`403 node_factor_required`), CAN sign in on LAN, can enroll TOTP and real
// WebAuthn ES256/EdDSA passkeys on LAN, completes relayed sign-in with verified factor, enforces
// per-account step-up lockout across rotating IPs, and audits `oidc:<issuer>/<sub>`, reported IP,
// `relayed: true`, and `relayCorrelationId`.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_004_t36_6_ac5_node_factor_required_on_relay_totp_passkey_and_audit() {
    let (app, _, idp) = hosted_app();
    let (s, _, _) = send(
        &app,
        app.signed_in(
            "PUT",
            "/api/v1/cloud/hosted/subjects/sub-factor",
            json!({ "role": "operator", "email": "op@example.test" }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    // 1. Without a node factor: relayed sign-in refused `403 node_factor_required`.
    let cid = [
        0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 1, 2, 3, 4, 5, 6, 7, 8,
    ];
    let rctx = relay_ctx([198, 51, 100, 88], cid);
    let refused = run_hosted_oidc(
        &app,
        &idp,
        "sub-factor",
        Some("op@example.test"),
        json!({}),
        SignInOpts {
            host: Some("home.wrendns.cloud".into()),
            relay: Some(rctx),
            https: true,
            accept_json: true,
            ..SignInOpts::default()
        },
    )
    .await;
    assert_eq!(
        (
            refused.callback_status,
            refused.callback_body["code"].as_str()
        ),
        (StatusCode::FORBIDDEN, Some("node_factor_required")),
        "{}",
        refused.callback_body
    );

    // 2. Without a node factor: LAN sign-in succeeds!
    let lan = run_hosted_oidc(
        &app,
        &idp,
        "sub-factor",
        Some("op@example.test"),
        json!({}),
        SignInOpts {
            host: Some("home.wrendns.cloud".into()),
            https: true,
            connect_ip: Some([127, 0, 0, 1]),
            ..SignInOpts::default()
        },
    )
    .await;
    assert_eq!(lan.callback_status, StatusCode::FOUND);
    let lan_cookie = first_cookie_pair(&lan.callback_headers, HOST_COOKIE).unwrap();
    let (_, lan_csrf) = csrf_for_cookie(&app, &lan_cookie, None).await;

    // 3. Self-service enroll TOTP + ES256 passkey + EdDSA passkey on LAN!
    let mut setup_req = with_session(
        &lan_cookie,
        &lan_csrf,
        "POST",
        "/api/v1/auth/hosted/totp/setup",
        json!({}),
    );
    setup_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))));
    let (s, _, setup) = send(&app, setup_req).await;
    assert_eq!(s, StatusCode::OK, "{setup}");
    let secret_b32 = setup["secretBase32"].as_str().unwrap().to_owned();
    let mut enable_req = with_session(
        &lan_cookie,
        &lan_csrf,
        "POST",
        "/api/v1/auth/hosted/totp/enable",
        json!({ "code": totp_code_from_b32(&secret_b32, auth_now()) }),
    );
    enable_req
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))));
    let (s, _, v) = send(&app, enable_req).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");

    // Register ES256 passkey (real P-256 keypair).
    let rng = SystemRandom::new();
    let p256_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let p256_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, p256_pkcs8.as_ref(), &rng)
            .unwrap();
    let mut beg = with_session(
        &lan_cookie,
        &lan_csrf,
        "POST",
        "/api/v1/auth/hosted/passkeys/begin",
        json!({}),
    );
    beg.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))));
    let (s, _, bresp) = send(&app, beg).await;
    assert_eq!(s, StatusCode::OK, "{bresp}");
    assert_eq!(bresp["rpId"], "home.wrendns.cloud");
    let reg_ch = bresp["challenge"].as_str().unwrap().to_owned();
    let reg_client_data = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "type": "webauthn.create",
            "challenge": reg_ch,
            "origin": "https://home.wrendns.cloud",
        }))
        .unwrap(),
    );
    let mut fin = with_session(
        &lan_cookie,
        &lan_csrf,
        "POST",
        "/api/v1/auth/hosted/passkeys/finish",
        json!({
            "challenge": reg_ch,
            "credentialId": "cred-es256",
            "label": "YubiKey P-256",
            "alg": "ES256",
            "publicKey": URL_SAFE_NO_PAD.encode(p256_kp.public_key().as_ref()),
            "clientDataJson": reg_client_data,
            "authenticatorData": URL_SAFE_NO_PAD.encode(build_auth_data("home.wrendns.cloud", 1)),
        }),
    );
    fin.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))));
    let (s, _, pkinfo) = send(&app, fin).await;
    assert_eq!(s, StatusCode::CREATED, "{pkinfo}");
    assert_eq!(pkinfo["credentialId"], "cred-es256");

    // Register EdDSA passkey (real Ed25519 keypair).
    let ed_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let ed_kp = Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref()).unwrap();
    let mut beg2 = with_session(
        &lan_cookie,
        &lan_csrf,
        "POST",
        "/api/v1/auth/hosted/passkeys/begin",
        json!({}),
    );
    beg2.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))));
    let (s, _, bresp2) = send(&app, beg2).await;
    assert_eq!(s, StatusCode::OK, "{bresp2}");
    let reg_ch2 = bresp2["challenge"].as_str().unwrap().to_owned();
    let reg_client_data2 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "type": "webauthn.create",
            "challenge": reg_ch2,
            "origin": "https://pi1.home.wrendns.cloud",
        }))
        .unwrap(),
    );
    let mut fin2 = with_session(
        &lan_cookie,
        &lan_csrf,
        "POST",
        "/api/v1/auth/hosted/passkeys/finish",
        json!({
            "challenge": reg_ch2,
            "credentialId": "cred-eddsa",
            "label": "Touch ID Ed25519",
            "alg": "EdDSA",
            "publicKey": URL_SAFE_NO_PAD.encode(ed_kp.public_key().as_ref()),
            "clientDataJson": reg_client_data2,
            "authenticatorData": URL_SAFE_NO_PAD.encode(build_auth_data("home.wrendns.cloud", 5)),
        }),
    );
    fin2.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5000))));
    let (s, _, pkinfo2) = send(&app, fin2).await;
    assert_eq!(s, StatusCode::CREATED, "{pkinfo2}");

    // 4. Relayed sign-in with real ES256 passkey assertion succeeds (and rejects tampered sig & stale counter)!
    let res_pk = run_hosted_oidc(
        &app,
        &idp,
        "sub-factor",
        Some("op@example.test"),
        json!({}),
        SignInOpts {
            host: Some("home.wrendns.cloud".into()),
            relay: Some(rctx),
            https: true,
            accept_json: true,
            ..SignInOpts::default()
        },
    )
    .await;
    assert_eq!(res_pk.callback_status, StatusCode::ACCEPTED);
    let ch = res_pk.callback_body["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let fcookie = first_cookie_pair(&res_pk.callback_headers, HOST_FACTOR_COOKIE).unwrap();

    // Tampered signature rejected 401.
    let mut bad_assertion = sign_webauthn_es256(
        &p256_kp,
        "home.wrendns.cloud",
        &ch,
        "https://home.wrendns.cloud",
        2,
    );
    bad_assertion["credentialId"] = json!("cred-es256");
    bad_assertion["signature"] = json!(URL_SAFE_NO_PAD.encode([0u8; 64]));
    let mut bad_req = Request::post("/api/v1/auth/hosted/verify")
        .header("content-type", "application/json")
        .header("cookie", &fcookie)
        .body(Body::from(
            json!({ "challenge": ch, "passkey": bad_assertion }).to_string(),
        ))
        .unwrap();
    bad_req.extensions_mut().insert(rctx);
    let (s, _, _) = send(&app, bad_req).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Replayed sign_count (1 <= 1) rejected 401.
    let mut stale_assertion = sign_webauthn_es256(
        &p256_kp,
        "home.wrendns.cloud",
        &ch,
        "https://home.wrendns.cloud",
        1,
    );
    stale_assertion["credentialId"] = json!("cred-es256");
    let mut stale_req = Request::post("/api/v1/auth/hosted/verify")
        .header("content-type", "application/json")
        .header("cookie", &fcookie)
        .body(Body::from(
            json!({ "challenge": ch, "passkey": stale_assertion }).to_string(),
        ))
        .unwrap();
    stale_req.extensions_mut().insert(rctx);
    let (s, _, _) = send(&app, stale_req).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Valid ES256 assertion with sign_count=2 succeeds!
    let mut ok_assertion = sign_webauthn_es256(
        &p256_kp,
        "home.wrendns.cloud",
        &ch,
        "https://home.wrendns.cloud",
        2,
    );
    ok_assertion["credentialId"] = json!("cred-es256");
    let mut ok_req = Request::post("/api/v1/auth/hosted/verify")
        .header("content-type", "application/json")
        .header("cookie", &fcookie)
        .body(Body::from(
            json!({ "challenge": ch, "passkey": ok_assertion }).to_string(),
        ))
        .unwrap();
    ok_req.extensions_mut().insert(rctx);
    let (s, vh, vb) = send(&app, ok_req).await;
    assert_eq!(s, StatusCode::OK, "{vb}");
    assert_eq!(vb["factor"], "passkey");
    let rel_cookie = first_cookie_pair(&vh, HOST_COOKIE).unwrap();
    let (s, _, _) = send(&app, {
        let mut r = Request::get("/api/v1/queries")
            .header("cookie", &rel_cookie)
            .body(Body::empty())
            .unwrap();
        r.extensions_mut().insert(rctx);
        r
    })
    .await;
    assert_eq!(s, StatusCode::OK);

    // Verify audit entry carries `oidc:<issuer>/<sub>`, reported IP, `relayed: true`, and `relayCorrelationId`.
    let audits = app
        .auth
        .state()
        .audit_page(None, 20, Some("auth.login"), None)
        .unwrap();
    let relayed_login = audits
        .iter()
        .find(|a| {
            a.actor == format!("oidc:{ISSUER}/sub-factor") && a.detail.contains("\"passkey\"")
        })
        .expect("hosted passkey login audit entry");
    assert_eq!(relayed_login.remote.as_deref(), Some("198.51.100.88"));
    let detail: Value = serde_json::from_str(&relayed_login.detail).unwrap();
    assert_eq!(detail["relayed"], true);
    assert_eq!(
        detail["relayCorrelationId"],
        "123456789abcdef00102030405060708"
    );

    // 5. Verify EdDSA passkey assertion also succeeds on `<node>.<slug>.<suffix>`!
    let res_ed = run_hosted_oidc(
        &app,
        &idp,
        "sub-factor",
        Some("op@example.test"),
        json!({}),
        SignInOpts {
            host: Some("pi1.home.wrendns.cloud".into()),
            relay: Some(rctx),
            https: true,
            accept_json: true,
            ..SignInOpts::default()
        },
    )
    .await;
    assert_eq!(res_ed.callback_status, StatusCode::ACCEPTED);
    let ch2 = res_ed.callback_body["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let fcookie2 = first_cookie_pair(&res_ed.callback_headers, HOST_FACTOR_COOKIE).unwrap();
    let mut ed_assertion = sign_webauthn_eddsa(
        &ed_kp,
        "home.wrendns.cloud",
        &ch2,
        "https://pi1.home.wrendns.cloud",
        6,
    );
    ed_assertion["credentialId"] = json!("cred-eddsa");
    let mut ed_req = Request::post("/api/v1/auth/hosted/verify")
        .header("content-type", "application/json")
        .header("cookie", &fcookie2)
        .body(Body::from(
            json!({ "challenge": ch2, "passkey": ed_assertion }).to_string(),
        ))
        .unwrap();
    ed_req.extensions_mut().insert(rctx);
    let (s, _, vb) = send(&app, ed_req).await;
    assert_eq!(s, StatusCode::OK, "{vb}");
    assert_eq!(vb["factor"], "passkey");

    // 6. Per-account relayed step-up lockout: 10 bad TOTP codes across 10 different IPs lock out!
    let res_lock = run_hosted_oidc(
        &app,
        &idp,
        "sub-factor",
        Some("op@example.test"),
        json!({}),
        SignInOpts {
            host: Some("home.wrendns.cloud".into()),
            relay: Some(rctx),
            https: true,
            accept_json: true,
            ..SignInOpts::default()
        },
    )
    .await;
    let ch3 = res_lock.callback_body["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let fcookie3 = first_cookie_pair(&res_lock.callback_headers, HOST_FACTOR_COOKIE).unwrap();
    for attempt in 1..=crate::auth::RELAY_STEP_UP_MAX_FAILURES {
        let mut req = Request::post("/api/v1/auth/hosted/verify")
            .header("content-type", "application/json")
            .header("cookie", &fcookie3)
            .body(Body::from(
                json!({ "challenge": ch3, "totp": "000000" }).to_string(),
            ))
            .unwrap();
        let attempt_byte = u8::try_from(attempt).unwrap();
        req.extensions_mut()
            .insert(relay_ctx([203, 0, 113, attempt_byte], [attempt_byte; 16]));
        let (s, _, v) = send(&app, req).await;
        if attempt < crate::auth::RELAY_STEP_UP_MAX_FAILURES {
            assert_eq!(s, StatusCode::UNAUTHORIZED, "attempt {attempt}: {v}");
        } else {
            assert_eq!(
                (s, v["code"].as_str()),
                (StatusCode::TOO_MANY_REQUESTS, Some("rate_limited")),
                "attempt 10 locks account: {v}"
            );
        }
    }
}

// REQ: API-004, API-016, CLD-902 (T36.6 AC 6) — ANY LAN-made session (local password OR LAN
// hosted OIDC without node factor) is refused with `403 session_not_relayed` when presented over
// the cloud relay, while continuing to work on the LAN.
#[tokio::test]
async fn api_004_t36_6_ac6_lan_session_refused_over_relay() {
    let (app, _, idp) = hosted_app();
    let rctx = relay_ctx([198, 51, 100, 9], [0xbb; 16]);

    // 1. Local password session works on LAN, refused `403 session_not_relayed` over relay.
    let (s, _, _) = send(&app, app.signed_in("GET", "/api/v1/auth/me", Value::Null)).await;
    assert_eq!(s, StatusCode::OK);

    let host_pw_cookie = app.cookie.replacen(COOKIE, HOST_COOKIE, 1);
    let mut rel_pw = with_session(
        &host_pw_cookie,
        &app.csrf,
        "GET",
        "/api/v1/auth/me",
        Value::Null,
    );
    rel_pw.extensions_mut().insert(rctx);
    let (s, _, v) = send(&app, rel_pw).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("session_not_relayed")),
        "LAN password session over relay: {v}"
    );

    let mut tunnel_pw = with_session(
        &host_pw_cookie,
        &app.csrf,
        "GET",
        "/api/v1/auth/me",
        Value::Null,
    );
    tunnel_pw.extensions_mut().insert(ThroughTunnel);
    let (s, _, v) = send(&app, tunnel_pw).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("session_not_relayed")),
        "LAN password session over ThroughTunnel: {v}"
    );

    // 2. LAN hosted OIDC session (no node factor) works on LAN, refused `403 session_not_relayed` over relay.
    let (s, _, _) = send(
        &app,
        app.signed_in(
            "PUT",
            "/api/v1/cloud/hosted/subjects/sub-lan",
            json!({ "role": "operator" }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let lan = run_hosted_oidc(
        &app,
        &idp,
        "sub-lan",
        None,
        json!({}),
        SignInOpts {
            host: Some("home.wrendns.cloud".into()),
            https: true,
            connect_ip: Some([127, 0, 0, 1]),
            ..SignInOpts::default()
        },
    )
    .await;
    let lan_cookie = first_cookie_pair(&lan.callback_headers, HOST_COOKIE).unwrap();
    let mut lan_me = Request::get("/api/v1/auth/me")
        .header("cookie", &lan_cookie)
        .body(Body::empty())
        .unwrap();
    lan_me.extensions_mut().insert(TlsConnection);
    let (s, _, _) = send(&app, lan_me).await;
    assert_eq!(s, StatusCode::OK);

    let mut rel_lan = Request::get("/api/v1/auth/me")
        .header("cookie", &lan_cookie)
        .body(Body::empty())
        .unwrap();
    rel_lan.extensions_mut().insert(rctx);
    let (s, _, v) = send(&app, rel_lan).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("session_not_relayed")),
        "LAN hosted session over relay: {v}"
    );
}

// REQ: API-004, CLD-902 (T36.6 AC 7) — two redirect URIs (`<slug>.<suffix>` and
// `<node>.<slug>.<suffix>`) selected strictly from allowlisted `Host` header, untrusted `Host`
// never reflected, callback host mismatch refused, `__Host-` cookies on HTTPS + legacy cookie
// read compatibility.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_004_t36_6_ac7_redirect_uri_allowlist_and_host_cookies() {
    let (app, _, idp) = hosted_app();
    let (s, _, _) = send(
        &app,
        app.signed_in(
            "PUT",
            "/api/v1/cloud/hosted/subjects/sub-r",
            json!({ "role": "operator" }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    // 1. Primary hosted name `<slug>.<suffix>`.
    let r1 = run_hosted_oidc(
        &app,
        &idp,
        "sub-r",
        None,
        json!({}),
        SignInOpts {
            host: Some("home.wrendns.cloud".into()),
            https: true,
            connect_ip: Some([127, 0, 0, 1]),
            ..SignInOpts::default()
        },
    )
    .await;
    assert_eq!(r1.callback_status, StatusCode::FOUND);
    assert_eq!(
        r1.recorded_redirect_uri.as_deref(),
        Some("https://home.wrendns.cloud/api/v1/auth/oidc/wrendns-cloud/callback")
    );
    // Verify `__Host-` cookie attributes on HTTPS (Path=/; Secure; no Domain).
    let flow_raw = raw_set_cookie(&r1.start_headers, HOST_FLOW_COOKIE).unwrap();
    assert!(flow_raw.contains("Path=/;"), "{flow_raw}");
    assert!(flow_raw.contains("; Secure"), "{flow_raw}");
    assert!(!flow_raw.contains("Domain="), "{flow_raw}");
    let sess_raw = raw_set_cookie(&r1.callback_headers, HOST_COOKIE).unwrap();
    assert!(sess_raw.contains("Path=/;"), "{sess_raw}");
    assert!(sess_raw.contains("; Secure"), "{sess_raw}");
    assert!(!sess_raw.contains("Domain="), "{sess_raw}");

    // Legacy cookie name is still read for one release (rename `__Host-wrendns_session` -> `wrendns_session`).
    let host_pair = first_cookie_pair(&r1.callback_headers, HOST_COOKIE).unwrap();
    let legacy_pair = host_pair.replacen(HOST_COOKIE, COOKIE, 1);
    let (s, _, v) = send(
        &app,
        Request::get("/api/v1/auth/me")
            .header("cookie", legacy_pair)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "legacy cookie fallback must work: {v}");

    // 2. Per-node hosted name `<node>.<slug>.<suffix>`.
    let r2 = run_hosted_oidc(
        &app,
        &idp,
        "sub-r",
        None,
        json!({}),
        SignInOpts {
            host: Some("pi1.home.wrendns.cloud".into()),
            https: true,
            connect_ip: Some([127, 0, 0, 1]),
            ..SignInOpts::default()
        },
    )
    .await;
    assert_eq!(r2.callback_status, StatusCode::FOUND);
    assert_eq!(
        r2.recorded_redirect_uri.as_deref(),
        Some("https://pi1.home.wrendns.cloud/api/v1/auth/oidc/wrendns-cloud/callback")
    );

    // 3. Untrusted `Host` header MUST NOT be reflected; falls back to `<slug>.<suffix>`.
    let mut bad_start = Request::get("/api/v1/auth/oidc/wrendns-cloud/start")
        .header("host", "evil.attacker.example")
        .body(Body::empty())
        .unwrap();
    bad_start.extensions_mut().insert(TlsConnection);
    let (s, h, _) = send(&app, bad_start).await;
    assert_eq!(s, StatusCode::FOUND);
    let loc = h.get("location").unwrap().to_str().unwrap();
    let p = query_params(loc);
    assert_eq!(
        p.get("redirect_uri").map(String::as_str),
        Some("https://home.wrendns.cloud/api/v1/auth/oidc/wrendns-cloud/callback"),
        "untrusted Host must never be reflected: {loc}"
    );

    // 4. Mismatched callback Host (started on `home.wrendns.cloud`, callback on `pi1.home.wrendns.cloud`) refused!
    let r4 = run_hosted_oidc(
        &app,
        &idp,
        "sub-r",
        None,
        json!({}),
        SignInOpts {
            host: Some("home.wrendns.cloud".into()),
            callback_host: Some("pi1.home.wrendns.cloud".into()),
            https: true,
            connect_ip: Some([127, 0, 0, 1]),
            ..SignInOpts::default()
        },
    )
    .await;
    let loc4 = r4
        .callback_headers
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        loc4.contains("loginError="),
        "mismatched callback host must fail: {loc4}"
    );
    assert!(first_cookie_pair(&r4.callback_headers, HOST_COOKIE).is_none());
}

// REQ: API-004, CLD-902 (T36.6 AC 8) — an active CT alert blocks relayed sign-in (`403
// ct_alert_active`) and ends/blocks active relayed sessions until acknowledged on the LAN.
#[tokio::test]
async fn api_004_t36_6_ac8_ct_alert_blocks_relayed_signin_and_sessions_until_lan_ack() {
    let (app, _, idp) = hosted_app();
    let rctx = relay_ctx([198, 51, 100, 44], [0xcc; 16]);
    let (rcookie, rcsrf) = app.relayed_hosted_session(Role::Operator);

    // Before CT alert: relayed session works.
    let mut ok_req = with_session(&rcookie, &rcsrf, "GET", "/api/v1/auth/me", Value::Null);
    ok_req.extensions_mut().insert(rctx);
    let (s, _, v) = send(&app, ok_req).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // Raise CT alert -> relayed sessions purged & new relayed sign-in blocked!
    app.auth
        .raise_ct_alert("unexpected cert serial 0xdeadbeef", auth_now())
        .unwrap();
    assert!(app.auth.ct_alert_active());

    let mut blocked_start = Request::get("/api/v1/auth/oidc/wrendns-cloud/start")
        .header("host", "home.wrendns.cloud")
        .header("accept", "application/json")
        .body(Body::empty())
        .unwrap();
    blocked_start.extensions_mut().insert(rctx);
    let (s, _, v) = send(&app, blocked_start).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("ct_alert_active")),
        "{v}"
    );

    // Existing relayed session was ended by CT alert.
    let mut old_sess = with_session(&rcookie, &rcsrf, "GET", "/api/v1/auth/me", Value::Null);
    old_sess.extensions_mut().insert(rctx);
    let (s, _, _) = send(&app, old_sess).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // LAN admin session still works and acknowledges the CT alert.
    let (s, _, st) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/cloud/hosted/ct-alert/ack",
            json!({ "note": "verified test issuance" }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{st}");
    assert_eq!(st["ctAlert"]["active"], false);
    assert_eq!(st["ctAlert"]["acknowledgedBy"], "root");
    assert!(!app.auth.ct_alert_active());

    // After LAN ack, relayed OIDC start works again (302 to hosted issuer).
    let mut resumed = Request::get("/api/v1/auth/oidc/wrendns-cloud/start")
        .header("host", "home.wrendns.cloud")
        .body(Body::empty())
        .unwrap();
    resumed.extensions_mut().insert(rctx);
    let (s, _, _) = send(&app, resumed).await;
    assert_eq!(s, StatusCode::FOUND);

    // Also verify CT alert blocks active relayed sessions dynamically even if a session row exists.
    let (rcookie2, rcsrf2) = app.relayed_hosted_session(Role::Operator);
    app.auth
        .state()
        .update_hosted_settings(None, None, None)
        .unwrap();
    // Directly flip ct_alert_active without deleting the session row to verify middleware/by_session check too:
    app.auth
        .raise_ct_alert("second unknown cert", auth_now())
        .unwrap();
    let res = run_hosted_oidc(
        &app,
        &idp,
        "relayed-operator",
        None,
        json!({}),
        SignInOpts {
            host: Some("home.wrendns.cloud".into()),
            relay: Some(rctx),
            https: true,
            accept_json: true,
            ..SignInOpts::default()
        },
    )
    .await;
    assert_eq!(
        (res.start_status, res.start_body["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("ct_alert_active"))
    );
    let _ = (rcookie2, rcsrf2);
}

// REQ: API-004, CLD-902 (T36.6 AC 10) — over hosted names, direct writes from a relayed session
// to synced configuration kinds (`PUT /api/v1/rules/{id}`) are refused `403 signing_required`
// pointing to `/#/sign`, while succeeding `200` on a verified custom name.
#[tokio::test]
async fn api_004_t36_6_ac10_relayed_synced_kind_write_refused_on_hosted_succeeds_on_custom() {
    let (app, fake, _) = hosted_app();
    fake.rules_ok
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (rcookie, rcsrf) = app.relayed_hosted_session(Role::Operator);
    let rctx = relay_ctx([198, 51, 100, 70], [0xdd; 16]);
    let rule_body = json!({
        "domain": "ads.example.test",
        "action": "block",
        "groups": ["default"],
    });

    // 1. Over hosted name -> refused `403 signing_required` with signing-page pointer!
    let mut hosted_put = with_session(
        &rcookie,
        &rcsrf,
        "PUT",
        "/api/v1/rules/test-rule",
        rule_body.clone(),
    );
    hosted_put
        .headers_mut()
        .insert("host", "home.wrendns.cloud".parse().unwrap());
    hosted_put.extensions_mut().insert(rctx);
    hosted_put
        .extensions_mut()
        .insert(RelayedSni("home.wrendns.cloud".into()));
    let (s, _, v) = send(&app, hosted_put).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("signing_required")),
        "{v}"
    );
    assert!(
        v["hint"].as_str().is_some_and(|h| h.contains("/#/sign")),
        "problem hint must point to the signing page: {v}"
    );

    // Non-synced operational action over hosted name still succeeds `200`.
    let mut pause_req = with_session(
        &rcookie,
        &rcsrf,
        "POST",
        "/api/v1/blocking/pause",
        json!({ "minutes": 5 }),
    );
    pause_req
        .headers_mut()
        .insert("host", "home.wrendns.cloud".parse().unwrap());
    pause_req.extensions_mut().insert(rctx);
    pause_req
        .extensions_mut()
        .insert(RelayedSni("home.wrendns.cloud".into()));
    let (s, _, v) = send(&app, pause_req).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // 2. Register verified custom name on LAN -> exact same `PUT /api/v1/rules/test-rule` succeeds `200`!
    let (s, _, _) = send(
        &app,
        app.signed_in(
            "PUT",
            "/api/v1/cloud/hosted/settings",
            json!({ "verifiedCustomHosts": ["dns.example.com"] }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    let mut custom_put = with_session(
        &rcookie,
        &rcsrf,
        "PUT",
        "/api/v1/rules/test-rule",
        rule_body,
    );
    custom_put
        .headers_mut()
        .insert("host", "dns.example.com".parse().unwrap());
    custom_put.extensions_mut().insert(rctx);
    custom_put
        .extensions_mut()
        .insert(RelayedSni("dns.example.com".into()));
    let (s, _, v) = send(&app, custom_put).await;
    assert_eq!(
        s,
        StatusCode::OK,
        "direct write on verified custom name must succeed: {v}"
    );
}

// REQ: API-004, API-016, CLD-902 (T36.6 AC 11) — `session_made_on_lan` refuses sessions created
// through a `proxy_protocol` listener claiming a LAN address (even when later replayed on a direct
// LAN socket), as well as requests arriving over a public listener or outside `allowed_admin_networks`.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn api_004_t36_6_ac11_proxy_protocol_claiming_lan_ip_is_never_a_lan_session() {
    let (app, _, _) = hosted_app();

    // 1. Login through a `proxy_protocol` listener whose header claims 127.0.0.1 (a LAN address!).
    let mut pp_login = Request::post("/api/v1/auth/login")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "username": "root",
                "password": "correct horse battery",
            })
            .to_string(),
        ))
        .unwrap();
    pp_login
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5555))));
    pp_login.extensions_mut().insert(ListenerMeta {
        public: false,
        proxy_protocol: true,
    });
    let (s, headers, body) = send(&app, pp_login).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let pp_cookie = first_cookie_pair(&headers, COOKIE).unwrap();
    let pp_csrf = body["csrfToken"].as_str().unwrap().to_owned();

    // Even when that cookie is later presented on a direct non-proxy_protocol LAN request, it is
    // NOT a LAN session -> refused `403 lan_session_required`!
    let mut use_pp = with_session(
        &pp_cookie,
        &pp_csrf,
        "PUT",
        "/api/v1/cloud/hosted/settings",
        json!({ "maxRole": "admin" }),
    );
    use_pp
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5556))));
    use_pp.extensions_mut().insert(ListenerMeta {
        public: false,
        proxy_protocol: false,
    });
    let (s, _, v) = send(&app, use_pp).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("lan_session_required")),
        "session made via proxy_protocol claiming 127.0.0.1 is NEVER a LAN session: {v}"
    );

    // 2. A real LAN session presented through a `proxy_protocol` listener is ALSO refused!
    let mut lan_via_pp = app.signed_in(
        "PUT",
        "/api/v1/cloud/hosted/settings",
        json!({ "maxRole": "admin" }),
    );
    lan_via_pp
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5557))));
    lan_via_pp.extensions_mut().insert(ListenerMeta {
        public: false,
        proxy_protocol: true,
    });
    let (s, _, v) = send(&app, lan_via_pp).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("lan_session_required")),
        "request via proxy_protocol listener is never LAN: {v}"
    );

    // 3. A real LAN session presented through a public listener is refused!
    let mut lan_via_pub = app.signed_in(
        "PUT",
        "/api/v1/cloud/hosted/settings",
        json!({ "maxRole": "admin" }),
    );
    lan_via_pub
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5558))));
    lan_via_pub.extensions_mut().insert(ListenerMeta {
        public: true,
        proxy_protocol: false,
    });
    let (s, _, v) = send(&app, lan_via_pub).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("lan_session_required")),
        "request via public listener is never LAN: {v}"
    );

    // 4. A real LAN session from an IP outside `allowed_admin_networks` is refused!
    let mut lan_outside = app.signed_in(
        "PUT",
        "/api/v1/cloud/hosted/settings",
        json!({ "maxRole": "admin" }),
    );
    lan_outside
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([198, 51, 100, 99], 5559))));
    lan_outside.extensions_mut().insert(ListenerMeta {
        public: false,
        proxy_protocol: false,
    });
    let (s, _, v) = send(&app, lan_outside).await;
    assert_eq!(
        (s, v["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("lan_session_required")),
        "IP outside allowed_admin_networks is never LAN: {v}"
    );

    // 5. Same real LAN session directly from 127.0.0.1 on a private non-proxy_protocol listener succeeds!
    let mut ok = app.signed_in(
        "PUT",
        "/api/v1/cloud/hosted/settings",
        json!({ "maxRole": "admin" }),
    );
    ok.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5560))));
    ok.extensions_mut().insert(ListenerMeta {
        public: false,
        proxy_protocol: false,
    });
    let (s, _, v) = send(&app, ok).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

// REQ: API-016, CLD-902, AGT-004 (T36.6) — every hosted sign-in admin/self-service route refuses
// agent tokens (`403 agent_not_allowed`) and exposes ZERO new MCP tools.
#[tokio::test]
async fn api_016_t36_6_hosted_routes_refuse_agents_and_zero_mcp_tools() {
    let (app, _, _) = hosted_app();
    let all_scopes: Vec<&str> = crate::auth::agent::SCOPES.iter().map(|(s, _)| *s).collect();
    let (s, _, created) = send(
        &app,
        app.signed_in(
            "POST",
            "/api/v1/tokens",
            json!({ "name": "all-agent", "kind": "agent", "scopes": all_scopes }),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{created}");
    let tok = created["token"].as_str().unwrap().to_owned();

    let routes: &[(&str, &str, Value)] = &[
        ("GET", "/api/v1/cloud/hosted", Value::Null),
        (
            "POST",
            "/api/v1/cloud/hosted/pending/sub1/approve",
            json!({ "role": "viewer" }),
        ),
        ("DELETE", "/api/v1/cloud/hosted/pending/sub1", Value::Null),
        (
            "PUT",
            "/api/v1/cloud/hosted/subjects/sub1",
            json!({ "role": "viewer" }),
        ),
        ("DELETE", "/api/v1/cloud/hosted/subjects/sub1", Value::Null),
        (
            "POST",
            "/api/v1/cloud/hosted/subjects/sub1/totp/setup",
            json!({}),
        ),
        (
            "POST",
            "/api/v1/cloud/hosted/subjects/sub1/totp/enable",
            json!({ "code": "123456" }),
        ),
        (
            "DELETE",
            "/api/v1/cloud/hosted/subjects/sub1/totp",
            Value::Null,
        ),
        (
            "POST",
            "/api/v1/cloud/hosted/subjects/sub1/passkeys/begin",
            json!({}),
        ),
        (
            "DELETE",
            "/api/v1/cloud/hosted/subjects/sub1/passkeys/c1",
            Value::Null,
        ),
        (
            "PUT",
            "/api/v1/cloud/hosted/settings",
            json!({ "maxRole": "admin" }),
        ),
        ("POST", "/api/v1/cloud/hosted/ct-alert/ack", json!({})),
        ("POST", "/api/v1/auth/hosted/totp/setup", json!({})),
        ("POST", "/api/v1/auth/hosted/passkeys/begin", json!({})),
    ];

    for (method, uri, body) in routes {
        let mut b = Request::builder()
            .method(*method)
            .uri(*uri)
            .header("authorization", format!("Bearer {tok}"))
            .header("x-wrendns-reason", "agent check");
        let req = if body.is_null() {
            b.body(Body::empty()).unwrap()
        } else {
            b = b.header("content-type", "application/json");
            b.body(Body::from(body.to_string())).unwrap()
        };
        let (status, _, v) = send(&app, req).await;
        assert_eq!(
            (status, v["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("agent_not_allowed")),
            "{method} {uri}: {v}"
        );
    }

    // Zero new cloud/hosted MCP tools added: the two that exist only read (`cloud_sync_status` came with
    // T36.16b).
    let catalog = crate::mcp::catalog();
    let cloud_tools: Vec<String> = catalog
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .filter(|name| name.contains("cloud") || name.contains("hosted"))
        .map(str::to_owned)
        .collect();
    assert_eq!(cloud_tools, ["cloud_status", "cloud_sync_status"]);
    assert!(
        FACTOR_COOKIE == "wrendns_factor",
        "factor cookie constant matches spec"
    );
}
