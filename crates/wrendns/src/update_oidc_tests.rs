// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-910, CLU-902 (T43.6 AC 4; ADR-1124 point 18, design 8.1) — an OIDC administrator's
//! proof on the primary, against a fake identity provider in process (its discovery, key set and
//! token endpoint, ID tokens signed with an Ed25519 key): the begin, the provider's return
//! forwarded by another node, the operation the primary performs, every refusal with its
//! `reauth_failed` reason and nothing done, the code wait with the 24-hour rule, the per-user and
//! per-entry-node limits, a primary change and an unreachable provider.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde_json::{Value, json};
use wrendns_api::auth::oidc::{Oidc, OidcSettings, ProviderSettings};
use wrendns_api::auth::{Auth, Role, Settings};
use wrendns_cluster::wire::UpdateHelperMsg;

use super::*;
use crate::update_rollout::Secret;
use crate::update_rollout::world::{Node, Target, World};

const ISSUER: &str = "https://idp.test";
const OLD: &str = "1.4.0";
const NEW: &str = "1.5.0";
const X86: &str = "x86_64-unknown-linux-gnu";

// ---- the world and the clock this module's tests fix, per data directory

type Fixed = (PathBuf, World, Option<Target>, i64);

static FIXED: Mutex<Vec<Fixed>> = Mutex::new(Vec::new());

fn data_dir(src: &crate::http::Sources) -> PathBuf {
    PathBuf::from(src.config.load().node.data_dir.as_str())
}

/// The fixed world (its clock now, moved by the offset) and target of `src`'s data directory.
pub(super) fn fixed(src: &crate::http::Sources) -> Option<(World, Option<Target>)> {
    let dir = data_dir(src);
    let all = FIXED.lock().unwrap_or_else(PoisonError::into_inner);
    let (_, w, t, off) = all.iter().find(|f| f.0 == dir)?;
    let mut w = w.clone();
    w.now_ms = now_s().saturating_add_signed(*off) * 1000;
    Some((w, t.clone()))
}

/// How far `src`'s clock is moved (seconds).
pub(super) fn offset(src: &crate::http::Sources) -> i64 {
    let dir = data_dir(src);
    FIXED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .find(|f| f.0 == dir)
        .map_or(0, |f| f.3)
}

fn set_world(src: &crate::http::Sources, f: impl FnOnce(&mut World, &mut i64)) {
    let dir = data_dir(src);
    let mut all = FIXED.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(e) = all.iter_mut().find(|e| e.0 == dir) {
        f(&mut e.1, &mut e.3);
    }
}

fn node(id: &str, me: bool) -> Node {
    Node {
        id: id.into(),
        site: "home".into(),
        me,
        connected: true,
        last_seen_ms: now_s() * 1000,
        ready: true,
        version: OLD.into(),
        protocol: 1,
        started_ms: now_s().saturating_sub(3600) * 1000,
        ui_updates: true,
        helper: Some(UpdateHelperMsg {
            state: "present".into(),
            install: "native".into(),
            channel: "stable".into(),
            target: X86.into(),
            units: 1,
            ..UpdateHelperMsg::default()
        }),
        registered: true,
        eligible: true,
        ..Node::default()
    }
}

/// Three voters: pi-a the primary (this node) at epoch 5, pi-b and pi-c replicas.
fn three() -> World {
    World {
        now_ms: now_s() * 1000,
        me: "pi-a".into(),
        clustered: true,
        failover_auto: true,
        epoch: 5,
        leading: true,
        nodes: vec![node("pi-a", true), node("pi-b", false), node("pi-c", false)],
        servfail_pct: 5.0,
        ..World::default()
    }
}

fn target() -> Target {
    Target {
        version: NEW.into(),
        commit: "c0ffee1".into(),
        channel: "stable".into(),
        date: "2026-11-30".into(),
        protocol: Some(1),
        upgrade_from: Some("1.3.0".into()),
        assets: [X86.to_owned()].into_iter().collect(),
    }
}

// ---- the fake identity provider

/// One provider: its signing key, the codes it issued (code → the ID token's claims and the PKCE
/// challenge of the authorization request), the token requests it saw, and whether it is down.
struct Idp {
    key: Ed25519KeyPair,
    codes: Mutex<HashMap<String, (Value, String)>>,
    seen: Mutex<Vec<HashMap<String, String>>>,
    down: AtomicBool,
}

fn form(body: &[u8]) -> HashMap<String, String> {
    String::from_utf8_lossy(body)
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_owned(), unpercent(v)))
        .collect()
}

fn unpercent(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(v) = s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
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

impl Idp {
    fn new() -> Arc<Self> {
        let rng = ring::rand::SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        Arc::new(Self {
            key: Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap(),
            codes: Mutex::default(),
            seen: Mutex::default(),
            down: AtomicBool::new(false),
        })
    }

    fn token(&self, claims: &Value) -> String {
        let b64 = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap());
        let input = format!(
            "{}.{}",
            b64(&json!({"alg": "EdDSA", "kid": "k1", "typ": "JWT"})),
            b64(claims)
        );
        let sig = self.key.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    }

    fn answer(&self, req: &axum::http::Request<Vec<u8>>) -> (u16, Value) {
        match req.uri().path() {
            "/.well-known/openid-configuration" => (
                200,
                json!({
                    "issuer": ISSUER,
                    "authorization_endpoint": format!("{ISSUER}/authorize"),
                    "token_endpoint": format!("{ISSUER}/token"),
                    "jwks_uri": format!("{ISSUER}/jwks"),
                    "response_types_supported": ["code"],
                    "subject_types_supported": ["public"],
                    "token_endpoint_auth_methods_supported": ["client_secret_basic"],
                }),
            ),
            "/jwks" => (
                200,
                json!({"keys": [{
                    "kty": "OKP", "crv": "Ed25519", "kid": "k1", "alg": "EdDSA", "use": "sig",
                    "x": URL_SAFE_NO_PAD.encode(self.key.public_key().as_ref()),
                }]}),
            ),
            "/token" => {
                let f = form(req.body());
                let basic = format!("Basic {}", STANDARD.encode("wrendns:s3cret"));
                let authed = req
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    == Some(basic.as_str());
                self.seen.lock().unwrap().push(f.clone());
                let issued = f
                    .get("code")
                    .and_then(|c| self.codes.lock().unwrap().remove(c));
                match issued {
                    Some((claims, challenge)) if authed => {
                        // PKCE: the verifier sent must be the one the challenge was made from.
                        let verifier = f.get("code_verifier").cloned().unwrap_or_default();
                        let made = URL_SAFE_NO_PAD.encode(ring::digest::digest(
                            &ring::digest::SHA256,
                            verifier.as_bytes(),
                        ));
                        if made == challenge {
                            (
                                200,
                                json!({"id_token": self.token(&claims), "token_type": "Bearer"}),
                            )
                        } else {
                            (400, json!({"error": "invalid_grant"}))
                        }
                    }
                    _ => (400, json!({"error": "invalid_grant"})),
                }
            }
            _ => (404, json!({})),
        }
    }
}

fn fetch(idp: &Arc<Idp>) -> wrendns_api::auth::oidc::Fetch {
    let idp = Arc::clone(idp);
    Arc::new(move |req: axum::http::Request<Vec<u8>>| {
        let idp = Arc::clone(&idp);
        Box::pin(async move {
            if idp.down.load(Ordering::SeqCst) {
                return Err("connection refused".to_owned());
            }
            let (status, body) = idp.answer(&req);
            axum::http::Response::builder()
                .status(status)
                .body(serde_json::to_vec(&body).unwrap())
                .map_err(|e| e.to_string())
        })
    })
}

fn provider(id: &str) -> ProviderSettings {
    ProviderSettings {
        id: id.into(),
        name: "Corp".into(),
        issuer: ISSUER.into(),
        client_id: "wrendns".into(),
        client_secret: Some("s3cret".into()),
        scopes: vec!["openid".into()],
        username_claim: "preferred_username".into(),
        groups_claim: "groups".into(),
        roles: vec![
            ("dns-admins".into(), Role::Admin),
            ("family".into(), Role::Viewer),
        ],
        default_role: None,
        require_verified_email: false,
        hosted: None,
    }
}

// ---- the primary

struct Fx {
    _dir: tempfile::TempDir,
    src: Arc<crate::http::Sources>,
    idp: Arc<Idp>,
    totp: Vec<u8>,
}

impl Fx {
    fn auth(&self) -> &Arc<Auth> {
        self.src.auth.get().unwrap()
    }

    fn oidc(&self) -> Arc<Oidc> {
        self.auth().oidc().unwrap()
    }

    fn rows(&self, action: &str) -> Vec<wrendns_store::state::AuditEntry> {
        self.auth()
            .state()
            .audit_page(None, 500, Some(action), None)
            .unwrap()
    }

    fn reasons(&self) -> Vec<String> {
        self.rows("update.proof_failed")
            .iter()
            .map(|r| {
                serde_json::from_str::<Value>(&r.detail).unwrap()["reason"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned()
            })
            .collect()
    }

    fn performed(&self) -> bool {
        crate::update_rollout::hub(&self.src).record().is_some()
    }
}

/// A primary (pi-a) with the provider `corp` and its accounts: ana (an admin there, no
/// authenticator), bob (an admin with an authenticator stored 25 hours ago), carl (one stored an
/// hour ago), dora (one from before the upgrade: no time), olive (an admin here whom the provider
/// puts in no admin group), and zed (an admin with a password, not an OIDC account).
fn fixture() -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let src = crate::http::tests::sources_in(dir.path());
    let db = Arc::new(wrendns_store::state::State::open(&dir.path().join("state.db")).unwrap());
    let auth = Arc::new(Auth::new(Arc::clone(&db), Settings::default()));
    let idp = Idp::new();
    auth.set_oidc(Oidc::new(
        OidcSettings {
            public_url: "https://pi-a.test".into(),
            providers: vec![provider("corp")],
            mcp: None,
        },
        fetch(&idp),
    ));
    let now = now_s();
    let totp = wrendns_api::auth::crypto::new_totp_secret();
    for (name, sub, enrolled) in [
        ("ana", "sub-ana", None),
        ("bob", "sub-bob", Some(Some(now - 25 * 3600))),
        ("carl", "sub-carl", Some(Some(now - 3600))),
        ("dora", "sub-dora", Some(None)),
        ("olive", "sub-olive", None),
    ] {
        let u = db
            .create_oidc_user(name, "admin", "corp", sub, now - 40 * 86_400)
            .unwrap();
        if let Some(at) = enrolled {
            db.set_totp(u.id, Some(&totp), true, at.unwrap_or(0))
                .unwrap();
        }
    }
    // dora's authenticator is from before this build: no time on the row.
    clear_enrolled(&dir.path().join("state.db"), "dora");
    auth.create_user(
        "zed",
        "correct horse battery staple",
        Role::Admin,
        false,
        now,
    )
    .unwrap();
    let _ = src.auth.set(auth);
    FIXED.lock().unwrap_or_else(PoisonError::into_inner).push((
        dir.path().to_path_buf(),
        three(),
        Some(target()),
        0,
    ));
    Fx {
        _dir: dir,
        src: Arc::new(src),
        idp,
        totp,
    }
}

/// A row from before the build that records `totp_enrolled_at` (NULL), as an upgrade leaves it.
fn clear_enrolled(db: &std::path::Path, user: &str) {
    let c = rusqlite::Connection::open(db).unwrap();
    c.execute(
        "UPDATE users SET totp_enrolled_at = NULL WHERE username = ?1",
        [user],
    )
    .unwrap();
}

/// RFC 6238 with the authenticator's defaults (SHA-1, 30 s, 6 digits).
fn totp_code(secret: &[u8], now: u64) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = ring::hmac::sign(&key, &(now / 30).to_be_bytes());
    let h = tag.as_ref();
    let off = usize::from(h[19] & 0x0f);
    let bin = (u32::from(h[off] & 0x7f) << 24)
        | (u32::from(h[off + 1]) << 16)
        | (u32::from(h[off + 2]) << 8)
        | u32::from(h[off + 3]);
    format!("{:06}", bin % 1_000_000)
}

fn start_op(fx: &Fx) -> Op {
    let (w, t) = fixed(&fx.src).unwrap();
    let p = crate::update_rollout::plan::plan(&w, &t.unwrap());
    Op::Start {
        plan_id: p.id,
        bake_secs: 300,
        why: "monthly".into(),
        acknowledge_dns_gap: false,
    }
}

/// A begun flow: what the authorization URL carried, and the browser's binding value.
#[derive(Debug, Clone)]
struct Begun {
    url: String,
    q: HashMap<String, String>,
    binding: String,
    started: u64,
}

impl Begun {
    fn state(&self) -> &str {
        &self.q["state"]
    }
}

async fn begin_as(
    fx: &Fx,
    by: &str,
    entry: &Entry,
    op: Op,
    issuer: &str,
) -> Result<Begun, Refused> {
    let binding = wrendns_api::auth::crypto::random_secret();
    let hash = wrendns_api::auth::crypto::hex(&wrendns_api::auth::crypto::secret_hash(&binding));
    let started = clock(&fx.src);
    let v = answer(
        Arc::clone(&fx.src),
        entry.clone(),
        Request {
            op: Op::OidcBegin {
                operation: Box::new(op),
                provider: "corp".into(),
                issuer: issuer.into(),
                redirect_uri: format!("https://{}.test/api/v1/auth/oidc/corp/callback", entry.node),
                binding_hash: hash,
            },
            by: by.into(),
            proof: None,
        },
    )
    .await?;
    let url = v["authorizeUrl"].as_str().unwrap().to_owned();
    let q = form(url.split_once('?').unwrap().1.as_bytes());
    Ok(Begun {
        url,
        q,
        binding,
        started,
    })
}

async fn begin(fx: &Fx, by: &str, op: Op) -> Begun {
    begin_as(fx, by, &Entry::forwarded("pi-b"), op, ISSUER)
        .await
        .unwrap()
}

/// The provider's sign-in for a begun flow: a code whose ID token says `sub` signed in at
/// `auth_time` (none: no claim), in `groups`.
fn sign_in(fx: &Fx, b: &Begun, sub: &str, auth_time: Option<u64>, groups: &[&str]) -> String {
    let now = now_s();
    let mut claims = json!({
        "iss": ISSUER, "aud": "wrendns", "sub": sub, "nonce": b.q["nonce"],
        "iat": now, "exp": now + 3600, "preferred_username": sub, "groups": groups,
    });
    if let Some(t) = auth_time {
        claims["auth_time"] = json!(t);
    }
    let code = format!("code-{}", wrendns_api::auth::crypto::random_id());
    fx.idp
        .codes
        .lock()
        .unwrap()
        .insert(code.clone(), (claims, b.q["code_challenge"].clone()));
    code
}

async fn back(
    fx: &Fx,
    via: &Entry,
    provider: &str,
    state: &str,
    code: &str,
    binding: &str,
) -> Result<Value, Refused> {
    answer(
        Arc::clone(&fx.src),
        via.clone(),
        Request {
            op: Op::OidcReturn {
                provider: provider.into(),
                state: Secret::new(state),
                code: Secret::new(code),
                binding: Secret::new(binding),
            },
            by: "oidc".into(),
            proof: None,
        },
    )
    .await
}

async fn code_for(
    fx: &Fx,
    via: &Entry,
    by: &str,
    handle: &str,
    totp: &str,
    binding: &str,
) -> Result<Value, Refused> {
    answer(
        Arc::clone(&fx.src),
        via.clone(),
        Request {
            op: Op::OidcCode {
                handle: Secret::new(handle),
                totp: Secret::new(totp),
                binding: Secret::new(binding),
            },
            by: by.into(),
            proof: None,
        },
    )
    .await
}

fn reason(r: &Result<Value, Refused>) -> (u16, String, Option<String>) {
    match r {
        Ok(v) => (200, v.to_string(), None),
        Err(e) => (e.status, e.code.clone(), e.reason.clone()),
    }
}

const ADMINS: &[&str] = &["dns-admins"];

// REQ: API-910 (T43.6 AC 4) — `proof/oidc` begins a flow on the primary whose authorization URL
// asks for a fresh sign-in (`prompt=login`, `max_age=0`), with the state (`upd_` and 128 random
// bits), the nonce and an S256 challenge, and the entry node's own callback as the redirect URI;
// the callback forwarded by the entry node (pi-b) makes the primary exchange the code with its own
// verifier and that redirect URI, verify the ID token and perform the bound start, audited with
// `proof: "oidc"` and the token's `sub`; a replica that exchanges the code itself gets nothing (it
// has no flow and no verifier), and no node's sign-in callback takes an update flow.
#[tokio::test]
async fn api_910_the_oidc_proof_performs_the_bound_operation() {
    let fx = fixture();
    let b = begin(&fx, "ana", start_op(&fx)).await;
    assert!(
        b.url.starts_with("https://idp.test/authorize?"),
        "{}",
        b.url
    );
    assert_eq!(b.q["prompt"], "login");
    assert_eq!(b.q["max_age"], "0");
    assert_eq!(b.q["code_challenge_method"], "S256");
    assert_eq!(b.q["code_challenge"].len(), 43);
    assert_ne!(b.q["nonce"], "");
    let state = b.state();
    assert!(
        state.starts_with("upd_") && state.len() == 4 + 32,
        "{state}"
    );
    assert!(state[4..].chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(
        b.q["redirect_uri"],
        "https://pi-b.test/api/v1/auth/oidc/corp/callback"
    );
    let code = sign_in(&fx, &b, "sub-ana", Some(now_s()), ADMINS);
    // A replica's own OIDC service (the same provider) has no flow: its sign-in callback refuses
    // the state, and it has no update flow to complete.
    let replica = Oidc::new(
        OidcSettings {
            public_url: "https://pi-c.test".into(),
            providers: vec![provider("corp")],
            mcp: None,
        },
        fetch(&fx.idp),
    );
    assert!(
        replica
            .finish("corp", &code, state, Some(&b.binding))
            .await
            .is_err()
    );
    assert!(replica.take_update(state, now_s()).is_none());
    // The primary's own sign-in callback never takes an update flow either: it is still there.
    assert!(
        fx.oidc()
            .finish("corp", &code, state, Some(&b.binding))
            .await
            .is_err()
    );
    assert!(
        fx.idp.seen.lock().unwrap().is_empty(),
        "no code was exchanged"
    );
    let v = back(
        &fx,
        &Entry::forwarded("pi-b"),
        "corp",
        state,
        &code,
        &b.binding,
    )
    .await
    .unwrap();
    assert_eq!(v["proof"], "oidc");
    assert_eq!(v["op"], "start");
    assert_eq!(v["by"], "ana");
    assert_eq!(v["view"]["state"], "running");
    assert!(fx.performed());
    // The token request: the flow's redirect URI and the verifier of its challenge (checked by
    // the provider), sent by the primary.
    let seen = fx.idp.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0]["redirect_uri"],
        "https://pi-b.test/api/v1/auth/oidc/corp/callback"
    );
    let rows = fx.rows("update.start");
    assert_eq!(rows.len(), 1);
    let d: Value = serde_json::from_str(&rows[0].detail).unwrap();
    assert_eq!(d["proof"], "oidc");
    assert_eq!(d["subject"], "sub-ana");
    assert_eq!(d["entryNode"], "pi-b");
    assert_eq!(d["role"], "primary");
    assert_eq!(d["user"], "ana");
    // Nothing of the flow is in a row: not the state, the code or the binding.
    let all = format!("{:?}", fx.rows("update."));
    for secret in [
        state,
        code.as_str(),
        b.binding.as_str(),
        b.q["nonce"].as_str(),
    ] {
        assert!(!all.contains(secret), "{secret}");
    }
    // The state is single use: a replay is `flow_expired`.
    let again = back(
        &fx,
        &Entry::forwarded("pi-b"),
        "corp",
        state,
        &code,
        &b.binding,
    )
    .await;
    assert_eq!(
        reason(&again),
        (403, "reauth_failed".into(), Some("flow_expired".into()))
    );
}

// REQ: API-910 (T43.6 AC 4) — each refusal has its `reauth_failed` reason and nothing is done: a
// replayed state, a callback after 5 minutes, without the binding cookie or with another one, a
// token for another user, a non-admin, an `auth_time` 3 minutes old, one earlier than the flow's
// start, one 2 minutes ahead, and a provider the primary does not know.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one case after the other, each with its reason
async fn api_910_oidc_proof_refusals_do_nothing() {
    let fx = fixture();
    // Each case through its own entry node: their failures would lock one node's key after 5.
    let mut n = 0u32;
    let mut fresh = || {
        n += 1;
        Entry::forwarded(&format!("pi-r{n}"))
    };
    let mut want = Vec::new();
    // Without the binding cookie, and with another browser's.
    for binding in ["", "another-browsers-binding"] {
        let via = fresh();
        let b = begin_as(&fx, "ana", &via, start_op(&fx), ISSUER)
            .await
            .unwrap();
        let code = sign_in(&fx, &b, "sub-ana", Some(now_s()), ADMINS);
        let r = back(&fx, &via, "corp", b.state(), &code, binding).await;
        assert_eq!(
            reason(&r).2.as_deref(),
            Some("binding_mismatch"),
            "{binding}"
        );
        // The flow is spent: the right binding afterwards is `flow_expired`.
        let r = back(&fx, &via, "corp", b.state(), &code, &b.binding).await;
        assert_eq!(reason(&r).2.as_deref(), Some("flow_expired"));
        // A state no flow has is not audited (anyone can send one, ADR-1125 point 27e).
        want.push("binding_mismatch");
    }
    // A token for another user, and a non-admin by the provider's groups.
    for (sub, groups, why) in [
        ("sub-bob", ADMINS, "wrong_user"),
        ("sub-ana", &["family"][..], "not_admin"),
        ("sub-unknown", ADMINS, "wrong_user"),
    ] {
        let via = fresh();
        let b = begin_as(&fx, "ana", &via, start_op(&fx), ISSUER)
            .await
            .unwrap();
        let code = sign_in(&fx, &b, sub, Some(now_s()), groups);
        let r = back(&fx, &via, "corp", b.state(), &code, &b.binding).await;
        assert_eq!(
            reason(&r),
            (403, "reauth_failed".into(), Some(why.into())),
            "{sub}"
        );
        want.push(why);
    }
    // `auth_time` 3 minutes old, 60 s before the flow began, 2 minutes ahead.
    let ats: [fn(&Begun) -> u64; 3] = [
        |b| b.started.saturating_sub(180),
        |b| b.started.saturating_sub(60),
        |b| b.started + 120,
    ];
    for at in ats {
        let via = fresh();
        let b = begin_as(&fx, "ana", &via, start_op(&fx), ISSUER)
            .await
            .unwrap();
        let code = sign_in(&fx, &b, "sub-ana", Some(at(&b)), ADMINS);
        let r = back(&fx, &via, "corp", b.state(), &code, &b.binding).await;
        assert_eq!(
            reason(&r),
            (403, "reauth_failed".into(), Some("stale_sign_in".into()))
        );
        want.push("stale_sign_in");
    }
    // A callback after 5 minutes.
    let via = fresh();
    let b = begin_as(&fx, "ana", &via, start_op(&fx), ISSUER)
        .await
        .unwrap();
    let code = sign_in(&fx, &b, "sub-ana", Some(now_s()), ADMINS);
    set_world(&fx.src, |_, off| *off = 301);
    let r = back(&fx, &via, "corp", b.state(), &code, &b.binding).await;
    assert_eq!(reason(&r).2.as_deref(), Some("flow_expired"));
    set_world(&fx.src, |_, off| *off = 0);
    // A provider the primary does not know: another issuer under the same ID at the begin, and a
    // callback for another provider's path.
    let r = begin_as(
        &fx,
        "ana",
        &Entry::forwarded("pi-b"),
        start_op(&fx),
        "https://other.test",
    )
    .await;
    assert_eq!(
        r.map(|_| ()).unwrap_err().reason.as_deref(),
        Some("provider_unknown")
    );
    want.push("provider_unknown");
    let via = fresh();
    let b = begin_as(&fx, "ana", &via, start_op(&fx), ISSUER)
        .await
        .unwrap();
    let code = sign_in(&fx, &b, "sub-ana", Some(now_s()), ADMINS);
    let r = back(&fx, &via, "other", b.state(), &code, &b.binding).await;
    assert_eq!(reason(&r).2.as_deref(), Some("provider_unknown"));
    want.push("provider_unknown");
    // A begin for an account that signs in with a password, or with another provider.
    let r = begin_as(&fx, "zed", &Entry::forwarded("pi-b"), start_op(&fx), ISSUER).await;
    assert_eq!(
        r.map(|_| ()).unwrap_err().reason.as_deref(),
        Some("wrong_user")
    );
    want.push("wrong_user");
    // Nothing was performed, and each refusal is audited with its reason.
    assert!(!fx.performed(), "nothing done");
    assert_eq!(fx.rows("update.start").len(), 0);
    let mut got = fx.reasons();
    got.sort();
    want.sort_unstable();
    assert_eq!(got, want);
}

// REQ: API-910 (T43.6 AC 4, design 8.1 step 5) — a token without `auth_time` gives the code prompt:
// a right code from an authenticator stored 25 hours earlier performs the operation once; one
// stored an hour earlier is refused (`local_factor_required`), as is a re-enrolment an hour ago
// on an account first enrolled last month; a row from before the upgrade (no time) counts as
// enrolled when this build first ran (24 hours after it, not before); a recovery code is refused;
// an account without an authenticator gets `local_factor_required`.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one account after the other
async fn api_910_no_auth_time_gives_the_code_prompt() {
    let fx = fixture();
    let via = Entry::forwarded("pi-b");
    let wait = |who: &'static str, sub: &'static str| {
        let fx = &fx;
        let via = via.clone();
        async move {
            let b = begin(
                fx,
                who,
                Op::Skip {
                    node: "pi-b".into(),
                },
            )
            .await;
            let code = sign_in(fx, &b, sub, None, ADMINS);
            (
                back(fx, &via, "corp", b.state(), &code, &b.binding).await,
                b,
            )
        }
    };
    // bob: 25 hours. The return gives a code wait (no operation yet).
    let (r, b) = wait("bob", "sub-bob").await;
    let v = r.unwrap();
    let handle = v["codeWait"].as_str().unwrap().to_owned();
    assert_eq!(
        (v["op"].as_str(), v["node"].as_str()),
        (Some("skip"), Some("pi-b"))
    );
    assert!(!fx.performed());
    // The code through another node, or with another binding, is refused (and spends the wait).
    let code = totp_code(&fx.totp, now_s());
    let r = code_for(
        &fx,
        &Entry::forwarded("pi-d"),
        "bob",
        &handle,
        &code,
        &b.binding,
    )
    .await;
    assert_eq!(reason(&r).2.as_deref(), Some("binding_mismatch"));
    let r = code_for(&fx, &via, "bob", &handle, &code, &b.binding).await;
    assert_eq!(
        reason(&r).2.as_deref(),
        Some("flow_expired"),
        "a wait is used once"
    );
    // Again: another user's session with the handle is refused.
    let (r, b) = wait("bob", "sub-bob").await;
    let handle = r.unwrap()["codeWait"].as_str().unwrap().to_owned();
    let r = code_for(&fx, &via, "ana", &handle, &code, &b.binding).await;
    assert_eq!(reason(&r).2.as_deref(), Some("wrong_user"));
    // A recovery code is not an authenticator code.
    let (r, b) = wait("bob", "sub-bob").await;
    let handle = r.unwrap()["codeWait"].as_str().unwrap().to_owned();
    let (codes, hashes) = wrendns_api::auth::crypto::recovery_codes();
    let bob = fx.auth().state().user_by_name("bob").unwrap().unwrap();
    fx.auth()
        .state()
        .set_recovery_codes(bob.id, &hashes)
        .unwrap();
    let r = code_for(&fx, &via, "bob", &handle, &codes[0], &b.binding).await;
    assert_eq!(reason(&r).2.as_deref(), Some("wrong_code"));
    assert!(!fx.performed());
    // The right code, the right user, browser and node: performed once, `oidc_totp`.
    let (r, b) = wait("bob", "sub-bob").await;
    let handle = r.unwrap()["codeWait"].as_str().unwrap().to_owned();
    // The Skip needs a stopped rollout with a failed step: the primary's refusal for the
    // operation itself, after the proof, shows the proof was taken; a rollout is set up first.
    seed_stopped(&fx);
    let v = code_for(&fx, &via, "bob", &handle, &code, &b.binding)
        .await
        .unwrap();
    assert_eq!(v["proof"], "oidc_totp");
    let rows = fx.rows("update.skip");
    assert_eq!(rows.len(), 1);
    assert!(rows[0].detail.contains("\"proof\":\"oidc_totp\""));
    assert!(rows[0].detail.contains("\"subject\":\"sub-bob\""));
    let r = code_for(&fx, &via, "bob", &handle, &code, &b.binding).await;
    assert_eq!(reason(&r).2.as_deref(), Some("flow_expired"));
    // carl: stored an hour ago.
    let (r, _) = wait("carl", "sub-carl").await;
    assert_eq!(reason(&r), (403, "local_factor_required".into(), None));
    // bob re-enrols an hour ago (an admin's reset and a new enrolment, or his own): refused again.
    fx.auth()
        .state()
        .set_totp(bob.id, Some(&fx.totp), true, now_s() - 3600)
        .unwrap();
    let (r, _) = wait("bob", "sub-bob").await;
    assert_eq!(reason(&r).1, "local_factor_required");
    // dora's row has no time: it counts from when this build first ran.
    let state = fx.auth().state();
    state
        .meta_set(
            wrendns_store::state::TOTP_BASELINE,
            Some(&(now_s() - 23 * 3600).to_string()),
        )
        .unwrap();
    let (r, _) = wait("dora", "sub-dora").await;
    assert_eq!(
        reason(&r).1,
        "local_factor_required",
        "23 hours after the upgrade"
    );
    state
        .meta_set(
            wrendns_store::state::TOTP_BASELINE,
            Some(&(now_s() - 25 * 3600).to_string()),
        )
        .unwrap();
    let (r, _) = wait("dora", "sub-dora").await;
    assert!(
        r.unwrap()["codeWait"].is_string(),
        "25 hours after the upgrade"
    );
    // ana has no authenticator.
    let (r, _) = wait("ana", "sub-ana").await;
    assert_eq!(reason(&r), (403, "local_factor_required".into(), None));
}

/// A stopped rollout whose step on pi-b failed, so Continue without pi-b can be performed.
fn seed_stopped(fx: &Fx) {
    use wrendns_cluster::wire::{UpdateRolloutMsg, UpdateStepMsg};
    let hub = crate::update_rollout::hub(&fx.src);
    let now = now_s();
    let step = |number: u32, node: &str, state: &str| UpdateStepMsg {
        number,
        node_id: node.into(),
        state: state.into(),
        ..UpdateStepMsg::default()
    };
    hub.driver
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .rec = Some(UpdateRolloutMsg {
        id: "r0".into(),
        state: "stopped".into(),
        reason: "step_failed".into(),
        target_version: NEW.into(),
        target_commit: "c0ffee1".into(),
        channel: "stable".into(),
        by: "zed".into(),
        entry: "pi-a".into(),
        bake_secs: 300,
        current: 1,
        started_s: now - 600,
        advanced_s: now - 60,
        epoch: 5,
        steps: vec![
            step(1, "pi-b", "failed"),
            step(2, "pi-c", "waiting"),
            step(3, "pi-a", "waiting"),
        ],
        ..UpdateRolloutMsg::default()
    });
}

// REQ: API-910 (T43.6 AC 4, design 8.1 step 2) — a third begin for a user with 2 open flows
// succeeds and the first flow's callback gives `flow_expired`; begins count in their entry node's
// forwarded bucket: the 21st from one entry node is refused (429 `entry_node_limited`), and the
// lock is audited once as `update.proof_locked`.
#[tokio::test]
async fn api_910_flows_per_user_and_begins_per_entry_node() {
    let fx = fixture();
    let first = begin(&fx, "ana", start_op(&fx)).await;
    let second = begin(&fx, "ana", start_op(&fx)).await;
    let third = begin(&fx, "ana", start_op(&fx)).await;
    let via = Entry::forwarded("pi-b");
    let code = sign_in(&fx, &first, "sub-ana", Some(now_s()), ADMINS);
    let r = back(&fx, &via, "corp", first.state(), &code, &first.binding).await;
    assert_eq!(reason(&r).2.as_deref(), Some("flow_expired"));
    let code = sign_in(&fx, &third, "sub-ana", Some(now_s()), ADMINS);
    assert!(
        back(&fx, &via, "corp", third.state(), &code, &third.binding)
            .await
            .is_ok()
    );
    let _ = second;
    // From pi-d: 20 begins whatever the user, then pi-d is locked.
    let d = Entry::forwarded("pi-d");
    for _ in 0..crate::update_proof::ENTRY_FAILURES {
        let _ = begin_as(
            &fx,
            "ana",
            &d,
            Op::Retry {
                node: "pi-b".into(),
            },
            ISSUER,
        )
        .await;
    }
    let r = begin_as(
        &fx,
        "ana",
        &d,
        Op::Retry {
            node: "pi-b".into(),
        },
        ISSUER,
    )
    .await;
    let e = r.map(|_| ()).unwrap_err();
    assert_eq!(
        (e.status, e.code.as_str(), e.reason.as_deref()),
        (429, "too_many_attempts", Some("entry_node_limited"))
    );
    let locked = fx.rows("update.proof_locked");
    assert_eq!(locked.len(), 1);
    assert_eq!(locked[0].target, "pi-d");
    // Another entry node still begins.
    assert!(
        begin_as(
            &fx,
            "ana",
            &Entry::forwarded("pi-e"),
            Op::Retry {
                node: "pi-b".into()
            },
            ISSUER
        )
        .await
        .is_ok()
    );
}

// REQ: API-910 (T43.6 AC 4) — a primary change during the flow gives `flow_expired` (a new epoch, or
// this node no longer the primary), and nothing is done; a provider the primary cannot reach gives
// 503 `provider_unreachable` at the begin and at the return.
#[tokio::test]
async fn api_910_a_primary_change_and_an_unreachable_provider() {
    let fx = fixture();
    let via = Entry::forwarded("pi-b");
    let b = begin(&fx, "ana", start_op(&fx)).await;
    let code = sign_in(&fx, &b, "sub-ana", Some(now_s()), ADMINS);
    set_world(&fx.src, |w, _| w.epoch = 6);
    let r = back(&fx, &via, "corp", b.state(), &code, &b.binding).await;
    assert_eq!(reason(&r).2.as_deref(), Some("flow_expired"));
    set_world(&fx.src, |w, _| w.epoch = 5);
    let b = begin(&fx, "ana", start_op(&fx)).await;
    let code = sign_in(&fx, &b, "sub-ana", Some(now_s()), ADMINS);
    set_world(&fx.src, |w, _| w.leading = false);
    let r = back(&fx, &via, "corp", b.state(), &code, &b.binding).await;
    assert_eq!(reason(&r).2.as_deref(), Some("flow_expired"));
    let r = begin_as(&fx, "ana", &Entry::forwarded("pi-b"), start_op(&fx), ISSUER).await;
    assert_eq!(r.map(|_| ()).unwrap_err().code, "primary_unreachable");
    set_world(&fx.src, |w, _| w.leading = true);
    assert!(!fx.performed());
    // The provider goes down between the begin and the return (discovery is cached, the token
    // request fails): 503, not a refusal of the admin.
    let b = begin(&fx, "ana", start_op(&fx)).await;
    let code = sign_in(&fx, &b, "sub-ana", Some(now_s()), ADMINS);
    fx.idp.down.store(true, Ordering::SeqCst);
    let r = back(&fx, &via, "corp", b.state(), &code, &b.binding).await;
    assert_eq!(reason(&r), (503, "provider_unreachable".into(), None));
    // A primary that never read the provider can't begin.
    let cold = fixture();
    cold.idp.down.store(true, Ordering::SeqCst);
    let r = begin_as(
        &cold,
        "ana",
        &Entry::forwarded("pi-b"),
        start_op(&cold),
        ISSUER,
    )
    .await;
    assert_eq!(r.map(|_| ()).unwrap_err().code, "provider_unreachable");
    assert!(!fx.performed() && !cold.performed());
}

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// REQ: API-910 (T43.6 AC 2 and 4) — with trace logging on, a flow's state, nonce, code, binding,
// handle and authenticator code are in no log line, audit row or event: a refused return, a code
// wait and its code, each written on the async task and on its blocking threads (captured: the
// refusal's own line is among them).
#[tokio::test(flavor = "current_thread")]
async fn api_910_no_flow_secret_reaches_a_log_or_an_audit_row() {
    let fx = fixture();
    let out = Captured::default();
    let w = out.clone();
    let sub = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || w.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(sub);
    tracing::callsite::rebuild_interest_cache();
    let via = Entry::forwarded("pi-b");
    let mut secrets = Vec::new();
    let b = begin(&fx, "ana", start_op(&fx)).await;
    let code = sign_in(&fx, &b, "sub-ana", Some(now_s()), ADMINS);
    let r = back(&fx, &via, "corp", b.state(), &code, "a-wrong-binding-value").await;
    assert!(r.is_err());
    secrets.extend([
        b.state().to_owned(),
        code,
        b.binding.clone(),
        b.q["nonce"].clone(),
    ]);
    let b = begin(
        &fx,
        "bob",
        Op::Retry {
            node: "pi-b".into(),
        },
    )
    .await;
    let code = sign_in(&fx, &b, "sub-bob", None, ADMINS);
    let v = back(&fx, &via, "corp", b.state(), &code, &b.binding)
        .await
        .unwrap();
    let handle = v["codeWait"].as_str().unwrap().to_owned();
    let totp = "000000".to_owned();
    let r = code_for(&fx, &via, "bob", &handle, &totp, &b.binding).await;
    assert_eq!(reason(&r).2.as_deref(), Some("wrong_code"));
    secrets.extend([b.state().to_owned(), code, b.binding.clone(), handle]);
    let logs = String::from_utf8_lossy(&out.0.lock().unwrap()).into_owned();
    assert!(
        logs.contains("update proof refused"),
        "the capture is on: {logs}"
    );
    let rows = format!("{:?}", fx.rows("update."));
    for s in &secrets {
        assert!(!logs.contains(s.as_str()), "log: {s}");
        assert!(!rows.contains(s.as_str()), "audit: {s}");
    }
    assert!(!rows.contains("\"000000\""));
}

// REQ: API-910 (T43.6 AC 4) — no route accepts an ID token from a browser or a node: a forwarded
// return or begin that carries one (or any field the channel doesn't know) does not parse, and the
// request is answered with a fixed text.
#[tokio::test]
async fn api_910_no_node_accepts_an_id_token() {
    let fx = fixture();
    for body in [
        json!({"op": {"name": "oidc_return", "provider": "corp", "state": "upd_00", "code": "c",
            "binding": "b", "id_token": "eyJ..."}, "by": "ana"}),
        json!({"op": {"name": "oidc_code", "handle": "h", "totp": "123456", "binding": "b"},
            "by": "ana", "id_token": "eyJ..."}),
    ] {
        let out = crate::update_rollout::handle(
            Arc::clone(&fx.src),
            "pi-b".into(),
            serde_json::to_vec(&body).unwrap(),
        )
        .await
        .unwrap();
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["refused"]["detail"], "the request does not parse", "{v}");
    }
    // A begin's operation is a start, a Retry or a Continue only, and carries no proof.
    let r = begin_as(&fx, "ana", &Entry::forwarded("pi-b"), Op::Cancel, ISSUER).await;
    assert_eq!(r.map(|_| ()).unwrap_err().code, "bad_request");
}

// REQ: API-910 (design 8.1, ADR-1125 points 28a, 29b and 29c) — an authenticator code given on the
// primary itself counts in today's sign-in lockout by user name: after 6 wrong codes the next code
// the user gives there is 429 `too_many_attempts` (the return before it is not refused: it has
// nothing to guess), the spent code wait is audited `locked`, and nothing was performed.
#[tokio::test]
async fn api_910_a_direct_code_counts_in_the_sign_in_lockout() {
    let fx = fixture();
    let here = Entry::direct("pi-a");
    let retry = || Op::Retry {
        node: "pi-b".into(),
    };
    for attempt in 0..7 {
        let b = begin_as(&fx, "bob", &here, retry(), ISSUER).await.unwrap();
        let code = sign_in(&fx, &b, "sub-bob", None, ADMINS);
        // The return gives the code prompt every time, the seventh included.
        let v = back(&fx, &here, "corp", b.state(), &code, &b.binding)
            .await
            .unwrap_or_else(|e| panic!("attempt {attempt}: {e:?}"));
        let handle = v["codeWait"].as_str().unwrap().to_owned();
        let r = code_for(&fx, &here, "bob", &handle, "000000", &b.binding).await;
        if attempt < 6 {
            assert_eq!(
                reason(&r),
                (403, "reauth_failed".into(), Some("wrong_code".into())),
                "attempt {attempt}"
            );
        } else {
            // The seventh is refused at the code, by the lockout.
            assert_eq!(reason(&r).0, 429, "{r:?}");
            assert_eq!(reason(&r).1, "too_many_attempts");
        }
    }
    assert!(!fx.performed());
    // The lockout is today's sign-in lockout, and its first lock is audited.
    assert!(fx.auth().update_proof_locked("bob", now_s()).is_some());
    assert_eq!(fx.rows("auth.lockout").len(), 1);
    let reasons = fx.reasons();
    assert_eq!(
        reasons.iter().filter(|r| *r == "wrong_code").count(),
        6,
        "{reasons:?}"
    );
    assert_eq!(
        reasons.iter().filter(|r| *r == "locked").count(),
        1,
        "{reasons:?}"
    );
}

// REQ: API-910 (design 8.1, ADR-1125 point 28a) — a return of a flow begun on the primary itself
// that the primary refuses (here `binding_mismatch`, another browser's binding) counts in today's
// sign-in lockout by the flow's user: after 6 such returns the name is locked, and nothing was
// performed.
#[tokio::test]
async fn api_910_a_refused_direct_return_counts_in_the_sign_in_lockout() {
    let fx = fixture();
    let here = Entry::direct("pi-a");
    for attempt in 0..6 {
        let b = begin_as(&fx, "ana", &here, start_op(&fx), ISSUER)
            .await
            .unwrap();
        let code = sign_in(&fx, &b, "sub-ana", Some(now_s()), ADMINS);
        let r = back(&fx, &here, "corp", b.state(), &code, "another-browser").await;
        assert_eq!(
            reason(&r),
            (403, "reauth_failed".into(), Some("binding_mismatch".into())),
            "attempt {attempt}"
        );
    }
    assert!(!fx.performed());
    assert!(fx.auth().update_proof_locked("ana", now_s()).is_some());
    let rows = fx.rows("update.proof_failed");
    assert_eq!(rows.len(), 6);
    for row in rows {
        let d: Value = serde_json::from_str(&row.detail).unwrap();
        assert_eq!(
            (d["entryNode"].as_str(), d["forwarded"].as_bool()),
            (Some("pi-a"), Some(false))
        );
    }
}

// REQ: API-910 (design 8.1 "a compromised replica cannot lock admins out of the primary", ADR-1125
// point 29b) — a flow begun through pi-b (which gets its state back) and returned on the primary's
// own callback is `binding_mismatch` counted against pi-b, never in the user's sign-in lockout:
// after 6 tries the name is not locked on the primary, pi-b's key for the user is (its sixth begin
// for that user is 429), the rows name pi-b, and the admin's own proof on the primary still works.
#[tokio::test]
async fn api_910_a_direct_return_of_another_nodes_flow_counts_against_that_node() {
    let fx = fixture();
    let pi_b = Entry::forwarded("pi-b");
    let here = Entry::direct("pi-a");
    let mut refused_begins = 0;
    for _ in 0..6 {
        let b = match begin_as(&fx, "ana", &pi_b, start_op(&fx), ISSUER).await {
            Ok(b) => b,
            Err(e) => {
                assert_eq!((e.status, e.code.as_str()), (429, "too_many_attempts"));
                refused_begins += 1;
                continue;
            }
        };
        let code = sign_in(&fx, &b, "sub-ana", Some(now_s()), ADMINS);
        let r = back(&fx, &here, "corp", b.state(), &code, "made-up").await;
        assert_eq!(
            reason(&r),
            (403, "reauth_failed".into(), Some("binding_mismatch".into()))
        );
    }
    assert_eq!(refused_begins, 1, "pi-b's key for ana locks after 5");
    assert!(!fx.performed());
    assert!(fx.auth().update_proof_locked("ana", now_s()).is_none());
    assert_eq!(fx.rows("auth.lockout").len(), 0);
    let rows = fx.rows("update.proof_failed");
    assert_eq!(rows.len(), 5);
    for row in rows {
        let d: Value = serde_json::from_str(&row.detail).unwrap();
        assert_eq!(d["entryNode"], "pi-b", "{d}");
    }
    let b = begin_as(&fx, "ana", &here, start_op(&fx), ISSUER)
        .await
        .unwrap();
    let code = sign_in(&fx, &b, "sub-ana", Some(now_s()), ADMINS);
    let v = back(&fx, &here, "corp", b.state(), &code, &b.binding)
        .await
        .unwrap();
    assert_eq!(v["proof"], "oidc");
}

// REQ: API-910 (design 8.1 step 2, ADR-1125 point 28b) — a store full of sign-ins in progress
// (which anyone can start without signing in) does not refuse an admin's begin: the oldest sign-in
// goes instead.
#[tokio::test]
async fn api_910_a_begin_succeeds_with_the_sign_in_store_full() {
    let fx = fixture();
    let oidc = fx.oidc();
    for _ in 0..1000 {
        oidc.start(
            "corp",
            "/",
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        )
        .await
        .unwrap();
    }
    assert!(
        oidc.start(
            "corp",
            "/",
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        )
        .await
        .is_err(),
        "the store is full"
    );
    let b = begin(&fx, "ana", start_op(&fx)).await;
    let code = sign_in(&fx, &b, "sub-ana", Some(now_s()), ADMINS);
    let v = back(
        &fx,
        &Entry::forwarded("pi-b"),
        "corp",
        b.state(),
        &code,
        &b.binding,
    )
    .await
    .unwrap();
    assert_eq!(v["proof"], "oidc");
}

// REQ: API-910 (design 8.1, ADR-1125 point 28c) — a forwarded return is a forwarded proof: a flow
// begun through pi-b before pi-b was locked (`entry_node_limited`) is refused at its return (429)
// and nothing is performed.
#[tokio::test]
async fn api_910_a_locked_entry_node_completes_no_flow() {
    let fx = fixture();
    let pi_b = Entry::forwarded("pi-b");
    let b = begin(&fx, "ana", start_op(&fx)).await;
    // 19 more begins through pi-b (bob's: ana's flow stays) lock it.
    for _ in 1..crate::update_proof::ENTRY_FAILURES {
        let _ = begin_as(&fx, "bob", &pi_b, start_op(&fx), ISSUER).await;
    }
    assert_eq!(fx.rows("update.proof_locked").len(), 1);
    let code = sign_in(&fx, &b, "sub-ana", Some(now_s()), ADMINS);
    let r = back(&fx, &pi_b, "corp", b.state(), &code, &b.binding).await;
    let e = r.map(|_| ()).unwrap_err();
    assert_eq!(
        (e.status, e.code.as_str(), e.reason.as_deref()),
        (429, "too_many_attempts", Some("entry_node_limited"))
    );
    assert!(!fx.performed());
    // REQ: API-910 (ADR-1125 point 29c) — the flow is spent: its refusal is audited, naming pi-b
    // and the user, with the reason `locked`.
    let rows = fx.rows("update.proof_failed");
    let locked: Vec<Value> = rows
        .iter()
        .map(|r| serde_json::from_str::<Value>(&r.detail).unwrap())
        .filter(|d| d["reason"] == "locked")
        .collect();
    assert_eq!(locked.len(), 1, "{rows:?}");
    assert_eq!(
        (locked[0]["entryNode"].as_str(), locked[0]["user"].as_str()),
        (Some("pi-b"), Some("ana"))
    );
}

// REQ: API-910 (design 8.1 step 3, ADR-1125 point 28d) — the provider returns to the entry node's
// own callback: a return of pi-b's flow through pi-c is `binding_mismatch`, audited against pi-c,
// no code is exchanged, nothing is performed, and the flow is spent.
#[tokio::test]
async fn api_910_a_return_through_another_node_is_refused() {
    let fx = fixture();
    let b = begin(&fx, "ana", start_op(&fx)).await;
    let code = sign_in(&fx, &b, "sub-ana", Some(now_s()), ADMINS);
    let r = back(
        &fx,
        &Entry::forwarded("pi-c"),
        "corp",
        b.state(),
        &code,
        &b.binding,
    )
    .await;
    assert_eq!(
        reason(&r),
        (403, "reauth_failed".into(), Some("binding_mismatch".into()))
    );
    assert!(!fx.performed());
    let rows = fx.rows("update.proof_failed");
    assert_eq!(rows.len(), 1);
    let d: Value = serde_json::from_str(&rows[0].detail).unwrap();
    assert_eq!(d["entryNode"], "pi-c");
    assert!(fx.idp.seen.lock().unwrap().is_empty(), "no code exchanged");
    let r = back(
        &fx,
        &Entry::forwarded("pi-b"),
        "corp",
        b.state(),
        &code,
        &b.binding,
    )
    .await;
    assert_eq!(reason(&r).2.as_deref(), Some("flow_expired"));
}

// REQ: API-910 (design 8.1 step 4, ADR-1125 point 28e) — a provider subject is never taken from a
// forwarded request: a forwarded start that names one does not parse, and a password proof that
// carries one in process leaves no `subject` in the primary's row.
#[tokio::test]
async fn api_910_no_forwarded_proof_names_a_subject() {
    let fx = fixture();
    let mut body = serde_json::to_value(Request {
        op: start_op(&fx),
        by: "zed".into(),
        proof: Some(Proof {
            kind: "password".into(),
            password: Secret::new("correct horse battery staple"),
            ..Proof::default()
        }),
    })
    .unwrap();
    body["proof"]["subject"] = json!("an-invented-subject");
    let out = crate::update_rollout::handle(
        Arc::clone(&fx.src),
        "pi-b".into(),
        serde_json::to_vec(&body).unwrap(),
    )
    .await
    .unwrap();
    let v: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["refused"]["detail"], "the request does not parse", "{v}");
    assert!(!fx.performed());
    let (w, t) = fixed(&fx.src).unwrap();
    let req = Request {
        op: start_op(&fx),
        by: "zed".into(),
        proof: Some(Proof {
            kind: "password".into(),
            password: Secret::new("correct horse battery staple"),
            subject: "an-invented-subject".into(),
            ..Proof::default()
        }),
    };
    let src = Arc::clone(&fx.src);
    let done = tokio::task::spawn_blocking(move || {
        perform_kind(
            &crate::update_rollout::hub(&src),
            &src,
            &w,
            t.as_ref(),
            &Entry::forwarded("pi-b"),
            &req,
            crate::update_proof::verify,
        )
        .map(|(_, kind)| kind)
    })
    .await
    .unwrap();
    assert_eq!(done.unwrap(), "password");
    let rows = fx.rows("update.start");
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].detail.contains("subject"), "{}", rows[0].detail);
}
