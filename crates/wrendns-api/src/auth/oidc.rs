//! `OpenID Connect` sign-in (REQ: API-004, `spec/08` §6, ADR-034, ADR-951): Authorization Code +
//! PKCE with discovery, ID-token and access-token verification (`oidc/jose.rs`, `oidc/claims.rs`,
//! `oidc/metadata.rs`), group/role claims mapped to roles, users created on first sign-in, and
//! RP-initiated sign-out. Sessions are local after sign-in: the provider is only contacted while
//! signing in.
//!
//! The flow state (PKCE verifier, nonce, where to return) lives in memory for 10 minutes,
//! keyed by the `state` parameter and bound to the browser that started it by a short-lived
//! `SameSite=Lax` cookie (Strict cookies aren't sent on the provider's redirect back).

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::digest::{self, SHA256};
use serde_json::Value;
use wrendns_store::state::User;

use super::{Actor, Auth, Role, crypto};
use crate::problem::{Code, Problem};

mod claims;
mod jose;
mod metadata;
mod reload;
mod update;

pub use reload::{ProviderStatus, Reloaded};
pub use update::{
    CodeWait, PendingUpdate, UPDATE_CODE_TTL, UPDATE_FLOW_TTL, UPDATE_FLOWS_PER_USER,
    UPDATE_STATE_PREFIX, UpdateBinding, UpdateFlowError, UpdateSignIn, UpdateUserRefusal,
    fresh_sign_in, valid_callback,
};

/// What the binary supplies to reach providers (its HTTPS client; no redirects followed).
pub type Fetch = Arc<
    dyn Fn(
            axum::http::Request<Vec<u8>>,
        )
            -> Pin<Box<dyn Future<Output = Result<axum::http::Response<Vec<u8>>, String>> + Send>>
        + Send
        + Sync,
>;

/// How long a started sign-in may take, and how many may be in flight.
const FLOW_TTL: Duration = Duration::from_secs(600);
const MAX_FLOWS: usize = 1000;
/// REQ: API-004 (T56.3, ADR-1142; upstream ADR-258) — how many sign-ins one client may have in
/// flight. A person has one or two (a second tab, a retry); 20 leaves room for several people
/// behind one address (an office NAT, a proxy that isn't listed in `[api] trusted_proxies`); it
/// takes 50 clients to fill the table. A loopback or unspecified address is not counted (see
/// [`Oidc::start_for_host`]).
const MAX_FLOWS_PER_CLIENT: usize = 20;
/// Discovery (the endpoints and the key set) is refreshed this often.
const DISCOVERY_TTL: Duration = Duration::from_secs(3600);
/// A key set is refetched when a token's key isn't in it or its signature fails, at most once
/// per provider in this interval (ADR-951, "JWKS").
const JWKS_MIN_INTERVAL: Duration = Duration::from_secs(60);
/// After a failed discovery reload, the cached copy is served this long before trying again.
const RELOAD_BACKOFF: Duration = Duration::from_secs(60);
/// REQ: API-004 (T56.3, ADR-1142) — the wait after a discovery that failed when nothing is held (a
/// cold start with the provider down, or one that came up after this node): shorter than
/// [`RELOAD_BACKOFF`], since no sign-in works until it answers.
const RELOAD_BACKOFF_EMPTY: Duration = Duration::from_secs(10);
/// REQ: API-004 (T56.3, ADR-1142) — the longest one discovery (the document and the key set
/// together) may take. It runs in a task that holds the provider's gate; this is what lets it go.
const FETCH_LIMIT: Duration = Duration::from_secs(60);
/// REQ: API-004 (T56.3, ADR-1142) — how long past [`DISCOVERY_TTL`] a held document is still
/// served when the provider can't be asked. After that the caller gets the error, as with nothing
/// held.
const STALE_GRACE: Duration = Duration::from_hours(24);
/// A refused sign-in start is logged at most this often.
const REFUSAL_NOTE_EVERY: Duration = Duration::from_secs(60);
/// The largest discovery document or key set read from a provider.
const MAX_RESPONSE: usize = 1 << 20;
pub const FLOW_COOKIE: &str = "wrendns_oidc";

/// One configured provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderSettings {
    pub id: String,
    pub name: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub scopes: Vec<String>,
    pub username_claim: String,
    pub groups_claim: String,
    /// (group, role), in config order.
    pub roles: Vec<(String, Role)>,
    pub default_role: Option<Role>,
    pub require_verified_email: bool,
    /// REQ: API-004, CLD-902 (T36.6, ADR-1049, ADR-1065) — set only for the node-managed hosted
    /// OIDC provider (`wrendns-cloud`). Group claims are always ignored for hosted providers;
    /// roles come solely from `hosted_subjects` capped by `hosted_settings.max_role`.
    pub hosted: Option<super::hosted::HostedProviderConfig>,
}

/// `[auth.oidc]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OidcSettings {
    /// `https://dns.example.com` (no trailing slash).
    pub public_url: String,
    pub providers: Vec<ProviderSettings>,
    /// REQ: AGT-008 (T7.4) — MCP clients sign in through this provider.
    pub mcp: Option<McpOAuth>,
}

/// OAuth for MCP (REQ: AGT-008, T7.4): which provider issues access tokens, and for whom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpOAuth {
    /// A provider's `id`.
    pub provider: String,
    /// The `aud` tokens must carry (the MCP endpoint's URL).
    pub audience: String,
}

/// A provider's discovery document and key set, as last read.
#[derive(Debug)]
struct Discovered {
    meta: metadata::Metadata,
    keys: Vec<jose::Key>,
    /// When the discovery document was read (its TTL runs from here).
    at: Instant,
}

#[derive(Debug)]
struct Flow {
    provider: String,
    /// The issuer the provider had when this sign-in started.
    issuer: String,
    verifier: String,
    nonce: String,
    return_to: String,
    /// Exact redirect URI sent to the authorization endpoint (reused verbatim on token exchange).
    redirect_uri: String,
    /// Canonical allowlisted host selected at `start` for hosted providers (checked at callback).
    canonical_host: Option<String>,
    /// Host classification recorded at `start` (for hosted providers).
    host_class: super::hosted::HostClass,
    browser: Vec<u8>,
    started: Instant,
    /// Who started it ([`client_key`]); the unspecified address for an update proof flow, which
    /// the per-client limit never counts.
    client: IpAddr,
    /// REQ: API-910 (T43.6, ADR-1124 point 18) — an update proof flow: the redirect URI its
    /// authorization request named (the entry node's callback) and what it is bound to. `None`
    /// for a sign-in, which never completes an update flow and is never completed by one.
    update: Option<(String, UpdateBinding)>,
}

impl Flow {
    /// A sign-in lasts [`FLOW_TTL`], an update proof flow [`UPDATE_FLOW_TTL`].
    fn alive(&self) -> bool {
        self.alive_at(Instant::now())
    }

    /// The same at `now` (the service's own clock, which a test moves by hand).
    fn alive_at(&self, now: Instant) -> bool {
        let ttl = if self.update.is_some() {
            UPDATE_FLOW_TTL
        } else {
            FLOW_TTL
        };
        now.saturating_duration_since(self.started) < ttl
    }
}

/// The time source (a test moves it by hand).
pub(crate) type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// What counts as one client in the flow table: an address, and for IPv6 its /64 (one host has
/// many addresses in it).
fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let mut prefix = [0_u8; 16];
            prefix[..8].copy_from_slice(&v6.octets()[..8]);
            IpAddr::V6(Ipv6Addr::from(prefix))
        }
    }
}

/// Why a discovery failed. `class` is what a person is told: short, fixed, no address, no URL,
/// none of the provider's own text (the sign-in page shows it to whoever opens the page). `cause`
/// is the whole text, for the log and the settings page only.
#[derive(Debug, Clone)]
struct FetchFailure {
    class: std::borrow::Cow<'static, str>,
    cause: String,
}

const CLASS_NO_ANSWER: &str = "the provider did not answer";
const CLASS_TOO_SLOW: &str = "the provider did not answer in time";
const CLASS_NOT_UNDERSTOOD: &str = "the provider's answer was not understood";
const CLASS_UNFINISHED: &str = "the fetch did not finish";

impl FetchFailure {
    fn new(class: impl Into<std::borrow::Cow<'static, str>>, cause: impl Into<String>) -> Self {
        Self {
            class: class.into(),
            cause: cause.into(),
        }
    }
}

impl std::fmt::Display for FetchFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.cause)
    }
}

/// How the last discovery of a provider went, when it failed (held under the provider's own async
/// lock, which is what lets one discovery run at a time). A success clears it.
#[derive(Debug, Default)]
struct Reload {
    failed: Option<(Instant, FetchFailure)>,
}

/// What outlives a rebuild of [`Oidc`] (REQ: API-016, T23.10, ADR-903 §7): the sign-ins in
/// progress (PKCE verifier, nonce) and what discovery read, so that a provider added, changed
/// or removed in the UI doesn't cut off a person who is halfway through signing in, and an
/// unchanged provider isn't read again. Discovery is keyed by provider ID and issuer, so a
/// changed issuer reads again and an unchanged one doesn't.
#[derive(Debug, Default)]
pub struct Shared {
    discovered: Mutex<HashMap<String, Arc<Discovered>>>,
    flows: Mutex<HashMap<String, Flow>>,
    /// REQ: API-910 (T43.6, design 8.1 step 5) — update proofs waiting for an authenticator code,
    /// by the hash of their one-use handle (the handle itself is not kept).
    waits: Mutex<HashMap<Vec<u8>, CodeWait>>,
}

impl Shared {
    /// Forgets what isn't needed for `keep` (provider ID, issuer): their discovery, and the
    /// flows of providers that are gone.
    pub(super) fn retain(&self, keep: &[(String, String)]) {
        self.discovered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|k, _| {
                keep.iter()
                    .any(|(id, issuer)| *k == discovery_key(id, issuer))
            });
        self.flows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, f| {
                keep.iter()
                    .any(|(id, issuer)| *id == f.provider && *issuer == f.issuer)
            });
    }

    fn cached(&self, id: &str, issuer: &str) -> Option<Arc<Discovered>> {
        self.discovered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&discovery_key(id, issuer))
            .cloned()
    }

    fn store(&self, id: &str, issuer: &str, d: Arc<Discovered>) {
        self.discovered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(discovery_key(id, issuer), d);
    }
}

fn discovery_key(id: &str, issuer: &str) -> String {
    format!(
        "{id}
{issuer}"
    )
}

/// The OIDC service: one set of providers. A change of providers builds a new one that shares
/// the [`Shared`] state of the old (`Auth::reload_oidc`).
pub struct Oidc {
    settings: OidcSettings,
    fetch: Fetch,
    shared: Arc<Shared>,
    /// Per provider: when its key set was last fetched. Held across a fetch, so concurrent
    /// refetches for one provider collapse into one.
    jwks_gate: HashMap<String, tokio::sync::Mutex<Option<Instant>>>,
    /// One discovery reload at a time per provider; holds the last failed reload. The reload runs
    /// in a task that owns the guard (`discover`).
    reload_gate: HashMap<String, Arc<tokio::sync::Mutex<Reload>>>,
    /// When a refused start was last logged ([`REFUSAL_NOTE_EVERY`]).
    refusal_noted: Mutex<Option<Instant>>,
    /// The longest one discovery of a provider may take ([`FETCH_LIMIT`]; a test shortens it).
    fetch_limit: Duration,
    now: Clock,
}

impl std::fmt::Debug for Oidc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Oidc")
            .field("providers", &self.settings.providers.len())
            .finish_non_exhaustive()
    }
}

/// A started sign-in: send the browser to `redirect`, and set `browser` as the flow cookie.
#[derive(Debug)]
pub struct Started {
    pub redirect: String,
    pub browser: String,
}

/// Who the provider says signed in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub subject: String,
    pub username: String,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub tenant_id: Option<String>,
    pub groups: Vec<String>,
}

/// Completed OIDC callback output, including host classification for hosted sign-in.
#[derive(Debug, Clone)]
pub struct FinishedOidc {
    pub identity: Identity,
    pub return_to: String,
    pub host_class: super::hosted::HostClass,
    pub hosted: Option<(String, super::hosted::HostedProviderConfig)>,
}

fn provider_down(id: &str, e: impl std::fmt::Display) -> Problem {
    Problem::unavailable(format!("can't reach the `{id}` sign-in provider: {e}"))
        .hint("Check the issuer URL and that this server can reach it; sign in locally meanwhile if allowed.")
}

/// One request to a provider: its status and body, or the transport error. A body over
/// `MAX_RESPONSE` is an error.
async fn send(
    fetch: &Fetch,
    req: axum::http::Request<Vec<u8>>,
) -> Result<(axum::http::StatusCode, Vec<u8>), String> {
    let resp = fetch(req).await?;
    if resp.body().len() > MAX_RESPONSE {
        return Err("the response is too large".into());
    }
    let status = resp.status();
    Ok((status, resp.into_body()))
}

/// The key set at `uri`, the keys this server can use (`Key::from_jwk`).
async fn fetch_keys(fetch: &Fetch, uri: &str) -> Result<Vec<jose::Key>, FetchFailure> {
    let unread = |e: String| FetchFailure::new(CLASS_NO_ANSWER, e);
    let not_understood = |e: String| FetchFailure::new(CLASS_NOT_UNDERSTOOD, e);
    let req = axum::http::Request::get(uri)
        .body(Vec::new())
        .map_err(|e| not_understood(e.to_string()))?;
    let (status, body) = send(fetch, req).await.map_err(unread)?;
    if !status.is_success() {
        return Err(not_understood(format!(
            "the key set returned HTTP {}",
            status.as_u16()
        )));
    }
    let set: Value = serde_json::from_slice(&body).map_err(|e| not_understood(e.to_string()))?;
    let keys = set
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| not_understood("the key set has no keys list".to_owned()))?;
    Ok(keys.iter().filter_map(jose::Key::from_jwk).collect())
}

/// A `returnTo` that stays inside the UI (no open redirects).
pub fn safe_return(r: Option<&str>) -> String {
    match r {
        Some(r) if r.starts_with("/#/") && !r.contains("//") && !r.contains('\\') => r.to_owned(),
        _ => "/#/".to_owned(),
    }
}

/// How the token request authenticates the client (ADR-951 decision 6).
enum TokenAuth {
    /// HTTP Basic with the form-encoded client ID and secret (RFC 6749 §2.3.1).
    Basic,
    /// The client ID and secret in the form body, when the provider lists only that.
    Post,
}

/// Basic, unless the provider lists its methods without `client_secret_basic`.
fn token_auth(meta: &metadata::Metadata) -> Result<TokenAuth, Problem> {
    match &meta.token_auth_methods {
        Some(methods) if !methods.iter().any(|m| m == "client_secret_basic") => {
            if methods.iter().any(|m| m == "client_secret_post") {
                Ok(TokenAuth::Post)
            } else {
                Err(Problem::unavailable(
                    "the sign-in provider accepts no client authentication this server supports",
                ))
            }
        }
        _ => Ok(TokenAuth::Basic),
    }
}

/// The ID-token algorithms: the nine this server verifies, intersected with the provider's
/// `id_token_signing_alg_values_supported` when it lists them (ADR-951 decision 2). An empty
/// intersection refuses every ID token.
fn id_token_algs(meta: &metadata::Metadata) -> Result<Vec<jose::Alg>, Problem> {
    let algs: Vec<jose::Alg> = jose::ALL
        .into_iter()
        .filter(|alg| {
            meta.id_token_algs
                .as_ref()
                .is_none_or(|listed| listed.iter().any(|name| name == alg.name()))
        })
        .collect();
    if algs.is_empty() {
        return Err(Problem::unavailable(
            "the sign-in provider's ID tokens use no algorithm this server accepts",
        ));
    }
    Ok(algs)
}

/// Whole Unix seconds now.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        // A clock before 1970 fails closed: every token then reads as expired.
        .map_or(u64::MAX, |d| d.as_secs())
}

/// Reads the discovery document and the key set of the provider at `issuer`.
async fn load_discovery(fetch: &Fetch, issuer: &str) -> Result<Discovered, FetchFailure> {
    let unread = |e: String| FetchFailure::new(CLASS_NO_ANSWER, e);
    let not_understood = |e: String| FetchFailure::new(CLASS_NOT_UNDERSTOOD, e);
    let req = axum::http::Request::get(metadata::url_of(issuer))
        .body(Vec::new())
        .map_err(|e| not_understood(e.to_string()))?;
    let (status, body) = send(fetch, req).await.map_err(unread)?;
    if !status.is_success() {
        return Err(not_understood(format!(
            "the discovery document returned HTTP {}",
            status.as_u16()
        )));
    }
    let doc: Value = serde_json::from_slice(&body).map_err(|e| not_understood(e.to_string()))?;
    // The refusals of `metadata::parse` are fixed texts that name a field and no provider text, so
    // they are what the person is told (an HTTP endpoint for an HTTPS issuer is theirs to fix).
    let meta = metadata::parse(&doc, issuer).map_err(|e| FetchFailure::new(e.clone(), e))?;
    let keys = fetch_keys(fetch, &meta.jwks_uri).await?;
    Ok(Discovered {
        meta,
        keys,
        at: Instant::now(),
    })
}

/// REQ: API-004 (T56.3, ADR-1142) — one discovery of a provider, in a task of its own (see
/// [`Oidc::discover`]): records the start in the gate it holds, asks the provider for at most
/// `limit`, and records the outcome. The gate goes when this returns, on any path (a panic
/// included), and a start that was recorded stays recorded, so a caller that went away during the
/// fetch still leaves the provider its window.
async fn run_discovery(
    mut gate: tokio::sync::OwnedMutexGuard<Reload>,
    fetch: Fetch,
    now: Clock,
    shared: Arc<Shared>,
    (id, issuer): (String, String),
    limit: Duration,
    wait_after_failure: Duration,
) -> Result<Arc<Discovered>, FetchFailure> {
    // The window starts now; the outcome replaces it when the fetch ends.
    gate.failed = Some((
        now(),
        FetchFailure::new(CLASS_UNFINISHED, "the fetch did not finish"),
    ));
    let outcome = match tokio::time::timeout(limit, load_discovery(&fetch, &issuer)).await {
        Ok(done) => done,
        Err(_) => Err(FetchFailure::new(
            CLASS_TOO_SLOW,
            format!("timed out after {limit:?}"),
        )),
    };
    match outcome {
        Ok(mut d) => {
            d.at = now();
            let d = Arc::new(d);
            shared.store(&id, &issuer, Arc::clone(&d));
            gate.failed = None;
            Ok(d)
        }
        Err(f) => {
            tracing::warn!(
                provider = %id,
                "couldn't fetch the discovery document and keys of the sign-in provider ({}): {}; \
                 it is asked again in {} s at the earliest",
                f.class,
                f.cause,
                wait_after_failure.as_secs()
            );
            gate.failed = Some((now(), f.clone()));
            Err(f)
        }
    }
}

/// What a person is told when the provider can't be asked: the class of the failure, when the last
/// try was and when the next is (the cause is in the log).
fn provider_unreachable(id: &str, class: &str, age: Duration, window: Duration) -> Problem {
    provider_down(
        id,
        format!(
            "{class} (last tried {} s ago); trying again in {} s",
            age.as_secs(),
            window.saturating_sub(age).as_secs().max(1)
        ),
    )
}

impl Oidc {
    pub fn new(settings: OidcSettings, fetch: Fetch) -> Self {
        Self::with_shared(settings, fetch, Arc::default())
    }

    /// A service that continues the sign-ins and discovery in `shared`.
    pub fn with_shared(settings: OidcSettings, fetch: Fetch, shared: Arc<Shared>) -> Self {
        Self::with_clock(settings, fetch, shared, Arc::new(Instant::now))
    }

    /// The same with another time source for the discovery windows and the sign-in limits (a test).
    pub(crate) fn with_clock(
        settings: OidcSettings,
        fetch: Fetch,
        shared: Arc<Shared>,
        now: Clock,
    ) -> Self {
        let jwks_gate = settings
            .providers
            .iter()
            .map(|p| (p.id.clone(), tokio::sync::Mutex::new(None)))
            .collect();
        let reload_gate = settings
            .providers
            .iter()
            .map(|p| (p.id.clone(), Arc::default()))
            .collect();
        Self {
            settings,
            fetch,
            shared,
            jwks_gate,
            reload_gate,
            refusal_noted: Mutex::new(None),
            fetch_limit: FETCH_LIMIT,
            now,
        }
    }

    /// The same service with another limit for one discovery of a provider (a test).
    #[cfg(test)]
    pub(crate) fn with_fetch_limit(mut self, limit: Duration) -> Self {
        self.fetch_limit = limit;
        self
    }

    /// `(id, name)` of each provider, for sign-in buttons.
    pub fn providers(&self) -> Vec<(String, String)> {
        self.settings
            .providers
            .iter()
            .map(|p| (p.id.clone(), p.name.clone()))
            .collect()
    }

    /// REQ: API-016 — the issuer provider `id` is configured with.
    pub fn issuer(&self, id: &str) -> Option<&str> {
        self.provider(id).ok().map(|p| p.issuer.as_str())
    }

    /// REQ: API-004, CLD-902 (T36.6) — returns `(issuer, HostedProviderConfig)` if a hosted
    /// provider (`wrendns-cloud`) is configured.
    pub fn hosted_config(&self) -> Option<(String, super::hosted::HostedProviderConfig)> {
        self.settings
            .providers
            .iter()
            .find_map(|p| p.hosted.as_ref().map(|cfg| (p.issuer.clone(), cfg.clone())))
    }

    /// True when provider `id` is the node-managed hosted OIDC provider.
    pub fn is_hosted(&self, id: &str) -> bool {
        self.provider(id).is_ok_and(|p| p.hosted.is_some())
    }

    fn provider(&self, id: &str) -> Result<&ProviderSettings, Problem> {
        self.settings
            .providers
            .iter()
            .find(|p| p.id == id)
            .ok_or_else(|| Problem::not_found(format!("no sign-in provider `{id}`")))
    }

    fn redirect_uri(&self, id: &str) -> String {
        format!(
            "{}/api/v1/auth/oidc/{id}/callback",
            self.settings.public_url.trim_end_matches('/')
        )
    }

    /// The cached discovery for provider `p` at its issuer, if any (fresh or not).
    fn cached(&self, p: &ProviderSettings) -> Option<Arc<Discovered>> {
        self.shared.cached(&p.id, &p.issuer)
    }

    fn store(&self, p: &ProviderSettings, d: Arc<Discovered>) {
        self.shared.store(&p.id, &p.issuer, d);
    }

    /// REQ: API-004 (T56.3, ADR-1142) — the discovery of `p`, from the cache while it's fresh.
    ///
    /// A reload goes through one gate per provider: one at a time, in a task of its own that
    /// records its start and its outcome in the gate, so a caller that goes away (its connection
    /// closed) doesn't leave the provider without a window, and that ends at [`FETCH_LIMIT`]. After a
    /// failed reload the provider is not asked again for [`RELOAD_BACKOFF`] with a document held,
    /// or [`RELOAD_BACKOFF_EMPTY`] with none. Inside the window the caller gets what is held, up to
    /// [`STALE_GRACE`] past its hour, or, with nothing usable held, the class of the last failure.
    async fn discover(&self, p: &ProviderSettings) -> Result<Arc<Discovered>, Problem> {
        let age_of = |d: &Discovered| (self.now)().saturating_duration_since(d.at);
        if let Some(d) = self.cached(p).filter(|d| age_of(d) < DISCOVERY_TTL) {
            return Ok(d);
        }
        let Some(gate) = self.reload_gate.get(&p.id) else {
            let d = self
                .load(p)
                .await
                .map_err(|e| provider_down(&p.id, e.class))?;
            let d = Arc::new(d);
            self.store(p, Arc::clone(&d));
            return Ok(d);
        };
        // One reload at a time per provider; a request that waited uses what the first stored.
        let gate = Arc::clone(gate).lock_owned().await;
        if let Some(d) = self.cached(p).filter(|d| age_of(d) < DISCOVERY_TTL) {
            return Ok(d);
        }
        // What is held and may still be served: past its hour and `STALE_GRACE` it is not.
        let stale = self
            .cached(p)
            .filter(|d| age_of(d) < DISCOVERY_TTL + STALE_GRACE);
        let window = if stale.is_some() {
            RELOAD_BACKOFF
        } else {
            RELOAD_BACKOFF_EMPTY
        };
        if let Some((at, failure)) = &gate.failed {
            let age = (self.now)().saturating_duration_since(*at);
            if age < window {
                return match stale {
                    Some(d) => Ok(d),
                    None => Err(provider_unreachable(&p.id, &failure.class, age, window)),
                };
            }
        }
        let task = tokio::spawn(run_discovery(
            gate,
            Arc::clone(&self.fetch),
            Arc::clone(&self.now),
            Arc::clone(&self.shared),
            (p.id.clone(), p.issuer.clone()),
            self.fetch_limit,
            window,
        ));
        let failed = match task.await {
            Ok(Ok(d)) => return Ok(d),
            Ok(Err(f)) => f.class,
            Err(_) => CLASS_UNFINISHED.into(),
        };
        match stale {
            Some(d) => Ok(d),
            None => Err(provider_unreachable(&p.id, &failed, Duration::ZERO, window)),
        }
    }

    /// Reads the discovery document and the key set of `p`, without the gate (the gate-less
    /// fallback of [`Self::discover`]).
    async fn load(&self, p: &ProviderSettings) -> Result<Discovered, FetchFailure> {
        load_discovery(&self.fetch, &p.issuer).await
    }

    /// The keys to try after `seen` failed to verify a token: the key set is refetched once
    /// per provider per `JWKS_MIN_INTERVAL`, and only one fetch runs at a time. A request that
    /// waited while another refreshed the keys uses those. A failed fetch keeps the cached keys.
    async fn refreshed(&self, p: &ProviderSettings, seen: &Arc<Discovered>) -> Arc<Discovered> {
        let Some(gate) = self.jwks_gate.get(&p.id) else {
            return Arc::clone(seen);
        };
        let mut last = gate.lock().await;
        let current = self.cached(p).unwrap_or_else(|| Arc::clone(seen));
        if !Arc::ptr_eq(&current, seen) || last.is_some_and(|at| at.elapsed() < JWKS_MIN_INTERVAL) {
            return current;
        }
        *last = Some(Instant::now());
        match fetch_keys(&self.fetch, &seen.meta.jwks_uri).await {
            Ok(keys) => {
                let fresh = Arc::new(Discovered {
                    meta: seen.meta.clone(),
                    keys,
                    at: seen.at,
                });
                self.store(p, Arc::clone(&fresh));
                fresh
            }
            Err(e) => {
                tracing::warn!(provider = %p.id, error = %e, "OIDC key set refetch failed; keeping the cached keys");
                Arc::clone(seen)
            }
        }
    }

    /// Verifies `token` against the keys of `d`; when its key is unknown or its signature
    /// fails, the key set is refreshed (`refreshed`) and it is tried once more.
    async fn verified(
        &self,
        p: &ProviderSettings,
        d: &Arc<Discovered>,
        token: &str,
        kind: jose::Kind,
        allowed: &[jose::Alg],
    ) -> Result<jose::Verified, jose::Failure> {
        match jose::verify(token, &d.keys, allowed, kind) {
            Err(failure) if failure.may_be_rotation() => {
                let fresh = self.refreshed(p, d).await;
                jose::verify(token, &fresh.keys, allowed, kind)
            }
            other => other,
        }
    }

    /// Begins a sign-in with provider `id`; afterwards the browser returns to `return_to`.
    ///
    /// REQ: API-004 (T56.3, ADR-1142) — `who` (the address the API uses for sign-in limits) may have
    /// [`MAX_FLOWS_PER_CLIENT`] sign-ins in progress; beyond that it waits (`Retry-After`) for the
    /// oldest of its own to finish or expire. Other clients' sign-ins are never given up for it.
    pub async fn start(&self, id: &str, return_to: &str, who: IpAddr) -> Result<Started, Problem> {
        self.start_for_host(id, return_to, None, &[], who).await
    }

    /// REQ: API-004, CLD-902 (T36.6 AC 7) — begins a sign-in with provider `id`, choosing among
    /// the hosted provider's allowlisted redirect URIs (`<slug>.<suffix>`, `<node>.<slug>.<suffix>`,
    /// or a verified custom hostname) from `raw_host`.
    pub async fn start_for_host(
        &self,
        id: &str,
        return_to: &str,
        raw_host: Option<&str>,
        verified_custom: &[String],
        who: IpAddr,
    ) -> Result<Started, Problem> {
        let p = self.provider(id)?;
        let d = self.discover(p).await?;
        let verifier = crypto::random_secret();
        let challenge = URL_SAFE_NO_PAD.encode(digest::digest(&SHA256, verifier.as_bytes()));
        let state = crypto::random_secret();
        let nonce = crypto::random_secret();
        let (redirect, canonical_host, host_class) = match &p.hosted {
            Some(cfg) => {
                let (uri, host, class) = cfg.resolve_redirect(raw_host, verified_custom, id);
                (uri, Some(host), class)
            }
            None => (
                self.redirect_uri(id),
                None,
                super::hosted::HostClass::Direct,
            ),
        };
        let mut scope = String::from("openid");
        for s in p.scopes.iter().filter(|s| s.as_str() != "openid") {
            scope.push(' ');
            scope.push_str(s);
        }
        let query = [
            ("response_type", "code"),
            ("client_id", p.client_id.as_str()),
            ("redirect_uri", redirect.as_str()),
            ("scope", scope.as_str()),
            ("state", state.as_str()),
            ("nonce", nonce.as_str()),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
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
        let browser = crypto::random_secret();
        let mut flows = self
            .shared
            .flows
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = (self.now)();
        flows.retain(|_, f| f.alive_at(now));
        let issuer = self.provider(id)?.issuer.clone();
        self.admit_client(&flows, who, now)?;
        let who = client_key(who);
        if flows.len() >= MAX_FLOWS {
            return Err(Problem::new(
                Code::RateLimited,
                "too many sign-ins in progress; try again shortly",
            ));
        }
        flows.insert(
            state,
            Flow {
                provider: id.to_owned(),
                issuer,
                verifier,
                nonce,
                return_to: return_to.to_owned(),
                redirect_uri: redirect,
                canonical_host,
                host_class,
                browser: crypto::secret_hash(&browser),
                started: now,
                client: who,
                update: None,
            },
        );
        Ok(Started {
            redirect: url,
            browser,
        })
    }

    /// REQ: API-004 (T56.3, ADR-1142) — refuses a start from `who` that already has
    /// [`MAX_FLOWS_PER_CLIENT`] sign-ins in progress (429 with the wait for its oldest to expire).
    fn admit_client(
        &self,
        flows: &HashMap<String, Flow>,
        who: IpAddr,
        now: Instant,
    ) -> Result<(), Problem> {
        // A loopback or unspecified address is a proxy on this host that isn't listed in
        // `[api] trusted_proxies` (or no address at all), and the node's own break-glass sign-in:
        // everyone would share it, so the limit for one client would be the limit for the site.
        // The table's own bound still applies.
        let canonical = who.to_canonical();
        if canonical.is_loopback() || canonical.is_unspecified() {
            return Ok(());
        }
        let who = client_key(who);
        let (mine, oldest) = flows
            .values()
            .filter(|f| f.update.is_none() && f.client == who)
            .fold((0_usize, now), |(n, oldest), f| {
                (n + 1, oldest.min(f.started))
            });
        if mine < MAX_FLOWS_PER_CLIENT {
            return Ok(());
        }
        if self.refusal_due(now) {
            tracing::info!(
                "{who} has {MAX_FLOWS_PER_CLIENT} sign-ins in progress, so a further start from it is \
                 refused for now; if this server is behind a reverse proxy, list the proxy in \
                 `[api] trusted_proxies` so each person counts on their own address (see the Users \
                 and sign-in guide, docs/running/users-and-sign-in.md; logged at most once a minute)"
            );
        }
        let wait = FLOW_TTL
            .saturating_sub(now.saturating_duration_since(oldest))
            .as_secs()
            .max(1);
        Err(Problem::new(
            Code::RateLimited,
            "you have too many sign-ins in progress; finish one or try again shortly",
        )
        .retry_after(wait))
    }

    /// Whether a refused start should be logged now (once in [`REFUSAL_NOTE_EVERY`]); says yes and
    /// starts the wait when it does.
    fn refusal_due(&self, now: Instant) -> bool {
        let mut last = self
            .refusal_noted
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if last.is_some_and(|t| now.saturating_duration_since(t) < REFUSAL_NOTE_EVERY) {
            return false;
        }
        *last = Some(now);
        true
    }

    /// The token request (RFC 6749 §4.1.3) with the PKCE verifier and the client
    /// authentication of `token_auth`. Returns the ID token.
    async fn exchange(
        &self,
        p: &ProviderSettings,
        meta: &metadata::Metadata,
        code: &str,
        verifier: &str,
        redirect: &str,
    ) -> Result<String, Problem> {
        let mut form = vec![
            "grant_type=authorization_code".to_owned(),
            format!("code={}", enc(code)),
            format!("redirect_uri={}", enc(redirect)),
            format!("code_verifier={}", enc(verifier)),
        ];
        let mut req = axum::http::Request::post(&meta.token_endpoint)
            .header("content-type", "application/x-www-form-urlencoded");
        match &p.client_secret {
            // A public client: no secret, so the client ID goes in the body.
            None => form.push(format!("client_id={}", enc(&p.client_id))),
            Some(secret) => match token_auth(meta)? {
                TokenAuth::Basic => {
                    let credentials = format!("{}:{}", enc(&p.client_id), enc(secret));
                    req = req.header(
                        "authorization",
                        format!("Basic {}", STANDARD.encode(credentials)),
                    );
                }
                TokenAuth::Post => {
                    form.push(format!("client_id={}", enc(&p.client_id)));
                    form.push(format!("client_secret={}", enc(secret)));
                }
            },
        }
        let req = req
            .body(form.join("&").into_bytes())
            .map_err(|e| Problem::internal(e.to_string()))?;
        let (status, bytes) = send(&self.fetch, req)
            .await
            .map_err(|e| provider_down(&p.id, e))?;
        if !status.is_success() {
            return Err(Problem::new(
                Code::Unauthorized,
                format!(
                    "the `{}` provider refused the sign-in: HTTP {}",
                    p.id,
                    status.as_u16()
                ),
            ));
        }
        let reply: Value = serde_json::from_slice(&bytes).map_err(|_| {
            Problem::new(
                Code::Unauthorized,
                "the provider's token response isn't JSON",
            )
        })?;
        reply
            .get("id_token")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| Problem::new(Code::Unauthorized, "the provider sent no ID token"))
    }

    /// Completes a sign-in: checks the state and browser binding, exchanges the code, and
    /// verifies the ID token. Returns the identity and where to send the browser.
    pub async fn finish(
        &self,
        id: &str,
        code: &str,
        state: &str,
        browser: Option<&str>,
    ) -> Result<(Identity, String), Problem> {
        let f = self.finish_for_host(id, code, state, browser, None).await?;
        Ok((f.identity, f.return_to))
    }

    /// REQ: API-004, CLD-902 (T36.6 AC 7) — completes a sign-in while checking host binding and
    /// reusing the exact allowlisted redirect URI that started the flow.
    pub async fn finish_for_host(
        &self,
        id: &str,
        code: &str,
        state: &str,
        browser: Option<&str>,
        raw_host: Option<&str>,
    ) -> Result<FinishedOidc, Problem> {
        // REQ: API-910 (T43.6, ADR-1124 point 18) — an update proof flow is never a sign-in: its
        // state is left for the primary's own check (a sign-in callback never exchanges its code),
        // and a flow taken here that turns out to be one is refused.
        let flow = (!state.starts_with(UPDATE_STATE_PREFIX))
            .then(|| {
                self.shared
                    .flows
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(state)
            })
            .flatten()
            .filter(|f| f.update.is_none() && f.alive())
            .ok_or_else(|| {
                Problem::new(
                    Code::Unauthorized,
                    "this sign-in expired or was already used",
                )
                .hint("Start again from the sign-in page.")
            })?;
        let same_browser =
            browser.is_some_and(|b| crypto::ct_eq(&crypto::secret_hash(b), &flow.browser));
        if flow.provider != id || !same_browser {
            return Err(Problem::new(
                Code::Unauthorized,
                "this sign-in was started in another browser or for another provider",
            )
            .hint("Start again from the sign-in page in this browser."));
        }
        if let Some(expected_host) = flow.canonical_host.as_deref()
            && let Some(actual_raw) = raw_host
            && super::hosted::normalize_host(actual_raw).as_deref() != Some(expected_host)
        {
            return Err(Problem::new(
                Code::Unauthorized,
                "this sign-in callback arrived on a different hostname than the one that started it",
            )
            .hint("Start again from the sign-in page."));
        }
        let p = self.provider(id)?;
        if p.issuer != flow.issuer {
            return Err(Problem::new(
                Code::Unauthorized,
                "this sign-in provider changed while you were signing in",
            )
            .hint("Start again from the sign-in page."));
        }
        let d = self.discover(p).await?;
        let id_token = self
            .exchange(p, &d.meta, code, &flow.verifier, &flow.redirect_uri)
            .await?;
        let allowed = id_token_algs(&d.meta)?;
        let verified = self
            .verified(p, &d, &id_token, jose::Kind::IdToken, &allowed)
            .await
            .map_err(|e| {
                Problem::new(
                    Code::Unauthorized,
                    format!("the ID token isn't valid: {}", e.reason()),
                )
            })?;
        claims::id_token(
            &verified.payload,
            &claims::IdCheck {
                issuer: &p.issuer,
                client_id: &p.client_id,
                nonce: &flow.nonce,
                now: unix_now(),
            },
        )
        .map_err(|why| {
            Problem::new(
                Code::Unauthorized,
                format!("the ID token isn't valid: {why}"),
            )
        })?;
        let mut who = identity(&verified.payload, &p.username_claim, &p.groups_claim);
        // REQ: API-004 (T36.6 AC 1) — group claims from the hosted issuer are ALWAYS ignored.
        if p.hosted.is_some() {
            who.groups.clear();
        }
        Ok(FinishedOidc {
            identity: who,
            return_to: flow.return_to,
            host_class: flow.host_class,
            hosted: p.hosted.clone().map(|cfg| (p.issuer.clone(), cfg)),
        })
    }

    /// REQ: AGT-008 (T7.4) — OAuth for MCP, when configured.
    pub fn mcp(&self) -> Option<&McpOAuth> {
        self.settings.mcp.as_ref()
    }

    /// The RFC 9728 protected-resource metadata for `/mcp`: this resource, its authorization
    /// server (the provider), and the scopes agents can ask for. `None` when not configured.
    pub fn resource_metadata(&self) -> Option<Value> {
        let m = self.mcp()?;
        let p = self.provider(&m.provider).ok()?;
        // REQ: DSC-918 - a scope only a node-issued token holds is not offered here.
        let scopes: Vec<&str> = super::agent::SCOPES
            .iter()
            .map(|(s, _)| *s)
            .filter(|s| !super::agent::NODE_TOKEN_ONLY.contains(s))
            .collect();
        Some(serde_json::json!({
            "resource": m.audience,
            "authorization_servers": [p.issuer],
            "scopes_supported": scopes,
            "bearer_methods_supported": ["header"],
            "resource_name": "WrenDNS",
            "resource_documentation": "https://wrendns.com/",
        }))
    }

    /// Where the protected-resource metadata is.
    pub fn resource_metadata_url(&self) -> String {
        format!(
            "{}/.well-known/oauth-protected-resource",
            self.settings.public_url.trim_end_matches('/')
        )
    }

    /// REQ: AGT-008 (T7.4) — an MCP access token from the configured provider, verified: a JWT
    /// signed with one of the provider's keys (asymmetric algorithms only), from its issuer,
    /// for this resource's audience, and current. Its claims. Opaque (non-JWT) tokens aren't
    /// accepted: there's no introspection.
    pub async fn verify_access_token(&self, token: &str, now: u64) -> Result<Value, Problem> {
        let bad = |why: &str| {
            Problem::new(
                Code::Unauthorized,
                format!("the access token isn't valid: {why}"),
            )
            .hint("Sign in again from your MCP client to get a new token.")
        };
        let mcp = self
            .mcp()
            .ok_or_else(|| bad("OAuth for MCP isn't configured"))?;
        let provider = self.provider(&mcp.provider)?;
        let d = self.discover(provider).await?;
        let verified = self
            .verified(provider, &d, token, jose::Kind::AccessToken, &jose::ALL)
            .await
            .map_err(|e| bad(e.reason()))?;
        claims::access_token(&verified.payload, &provider.issuer, &mcp.audience, now)
            .map_err(|why| bad(&why))?;
        Ok(verified.payload)
    }

    /// Where to send the browser to also sign out at the provider, if it supports that.
    pub fn logout_url(&self, id: &str) -> Option<String> {
        let p = self.provider(id).ok()?;
        let end = self.cached(p)?.meta.end_session_endpoint.clone()?;
        let back = format!("{}/", self.settings.public_url.trim_end_matches('/'));
        let sep = if end.contains('?') { '&' } else { '?' };
        Some(format!(
            "{end}{sep}client_id={}&post_logout_redirect_uri={}",
            enc(&p.client_id),
            enc(&back)
        ))
    }

    /// The role for `groups`, or why there's none.
    pub fn role(&self, id: &str, who: &Identity) -> Result<Role, Problem> {
        let p = self.provider(id)?;
        // REQ: API-004 (T36.6 AC 1) — group claims are never trusted for the hosted provider.
        if p.hosted.is_some() {
            return Err(Problem::new(
                Code::Forbidden,
                "hosted sign-in roles come from local subject approvals, never from OIDC groups",
            ));
        }
        if p.require_verified_email && who.email_verified != Some(true) {
            return Err(Problem::new(
                Code::Forbidden,
                "your email address isn't verified at the sign-in provider",
            ));
        }
        role_for(&who.groups, &p.roles, p.default_role).ok_or_else(|| {
            Problem::new(
                Code::Forbidden,
                "your account at the sign-in provider isn't in a group that may use WrenDNS",
            )
            .hint("Ask an admin to add you to a group mapped in [[auth.oidc.provider.role]].")
        })
    }
}

fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// A claim by dotted path (`realm_access.roles`).
fn claim<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(v, |v, k| v.get(k))
}

/// Identity from verified ID-token claims.
pub fn identity(claims: &Value, username_claim: &str, groups_claim: &str) -> Identity {
    let text = |path: &str| {
        claim(claims, path)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    // The subject is kept exact (not trimmed), as MCP looks users up by the exact `sub`.
    let subject = claims
        .get("sub")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let username = text(username_claim)
        .or_else(|| text("email"))
        .unwrap_or_else(|| subject.clone());
    let groups = match claim(claims, groups_claim) {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .map(|g| g.trim_start_matches('/').to_owned())
            .collect(),
        Some(Value::String(s)) => s
            .split([',', ' '])
            .filter(|g| !g.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    };
    let email = text("email");
    let tenant_id = text("tenant_id");
    let email_verified = match claim(claims, "email_verified") {
        Some(Value::Bool(b)) => Some(*b),
        Some(Value::String(s)) => Some(s == "true"),
        _ => None,
    };
    Identity {
        subject,
        username,
        email,
        email_verified,
        tenant_id,
        groups,
    }
}

/// The highest role any group maps to, else the default.
pub fn role_for(
    groups: &[String],
    rules: &[(String, Role)],
    default: Option<Role>,
) -> Option<Role> {
    rules
        .iter()
        .filter(|(g, _)| groups.iter().any(|x| x == g))
        .map(|(_, r)| *r)
        .max()
        .or(default)
}

/// A username for a new OIDC user: the claim made safe; `name@provider` if a different
/// account already has it (never merged into an existing local account).
fn username_for(auth: &Auth, provider: &str, wanted: &str) -> Result<String, Problem> {
    let clean: String = wanted
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || "._-@".contains(c) {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    let clean = if clean.is_empty() {
        "user".to_owned()
    } else {
        clean
    };
    for candidate in [clean.clone(), format!("{clean}@{provider}")] {
        if auth
            .state()
            .user_by_name(&candidate)
            .map_err(super::db)?
            .is_none()
        {
            return Ok(candidate);
        }
    }
    Err(Problem::new(
        Code::Conflict,
        format!("the username `{clean}` is taken by another account"),
    )
    .hint("Ask an admin to rename or remove the other account."))
}

impl Auth {
    /// REQ: AGT-008 (T7.4, ADR-071) — the agent an MCP access token stands for: the user who
    /// signed in (they must have signed in to the web UI with the provider before), with the
    /// WrenDNS scopes they consented to (read-only when it names none), never above their
    /// role. Blocking.
    pub fn oauth_principal(
        &self,
        oidc: &Oidc,
        claims: &Value,
    ) -> Result<super::Principal, Problem> {
        let provider = oidc
            .mcp()
            .map(|m| m.provider.clone())
            .ok_or_else(|| Problem::new(Code::Unauthorized, "OAuth for MCP isn't configured"))?;
        let sub = claims
            .get("sub")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let user = self
            .state()
            .user_by_oidc(&provider, sub)
            .map_err(super::db)?
            .filter(|_| !sub.is_empty())
            .map(|u| self.check_link(oidc, &provider, u))
            .transpose()?
            .ok_or_else(|| {
                Problem::new(
                    Code::Unauthorized,
                    "this account hasn't used WrenDNS yet",
                )
                .hint("Sign in to the web UI with the same provider once, then connect the MCP client again.")
            })?;
        if user.disabled {
            return Err(Problem::new(
                Code::Forbidden,
                "this account is disabled in WrenDNS",
            ));
        }
        // `scope` (space-separated) or `scp` (a list): the WrenDNS scopes among them.
        let asked: Vec<String> = match (claims.get("scope"), claims.get("scp")) {
            (Some(Value::String(s)), _) => s.split_whitespace().map(str::to_owned).collect(),
            (_, Some(Value::Array(v))) => v
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            _ => Vec::new(),
        };
        // REQ: DSC-918 - a scope only a node-issued token holds is never taken from a claim.
        let known: Vec<String> = asked
            .into_iter()
            .filter(|s| !super::agent::NODE_TOKEN_ONLY.contains(&s.as_str()))
            .filter(|s| s == "config:write:*" || super::agent::SCOPES.iter().any(|(k, _)| k == s))
            .collect();
        let mut scopes = super::agent::parse_scopes(&known).unwrap_or_default();
        if scopes.is_empty() {
            scopes = super::agent::DEFAULT_SCOPES
                .iter()
                .map(|s| (*s).to_owned())
                .collect();
        }
        let resolved = self.resolve_role(&user.role)?;
        let (role, role_name, permissions, is_custom_role) =
            if let Some(user_role) = resolved.preset {
                let eff = user_role.min(super::agent::implied_role(&scopes));
                let perms = resolved
                    .permissions
                    .intersect(&super::agent::scopes_permissions(&scopes));
                (eff, eff.as_str().to_owned(), perms, false)
            } else {
                let non_admin: std::collections::BTreeSet<String> = scopes
                    .iter()
                    .filter(|s| !super::agent::is_admin_only_scope(s))
                    .cloned()
                    .collect();
                let perms = resolved
                    .permissions
                    .intersect(&super::agent::scopes_permissions(&non_admin));
                (Role::Viewer, resolved.name, perms, true)
            };
        // The MCP client the token was issued to names the agent in the audit log.
        let client = claims
            .get("azp")
            .or_else(|| claims.get("client_id"))
            .and_then(Value::as_str)
            .unwrap_or("mcp")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || "-_.:".contains(*c))
            .take(64)
            .collect::<String>();
        Ok(super::Principal {
            user_id: user.id,
            username: user.username,
            role,
            role_name,
            permissions,
            is_custom_role,
            via: super::Via::Token {
                id: format!("oauth:{client}:{sub}"),
            },
            agent: Some(super::AgentGrant {
                token_name: format!("oauth:{client}"),
                scopes,
                group: None,
                rate_per_minute: None,
                client: None,
            }),
            display: None,
            relay: None,
            session: None,
            companion: None,
        })
    }

    /// REQ: API-016 — a `sub` is unique only within one issuer, so a user linked at another
    /// issuer than the provider has now isn't mapped (an admin deletes the user to let the
    /// person sign in again as a new one). A user from before issuers were recorded adopts the
    /// current one.
    fn check_link(&self, oidc: &Oidc, id: &str, u: User) -> Result<User, Problem> {
        let Some(now) = oidc.issuer(id) else {
            return Ok(u);
        };
        match u.oidc_issuer.as_deref() {
            Some(was) if was != now => Err(Problem::new(
                Code::Forbidden,
                "this account was linked to another issuer of this provider",
            )
            .hint("The provider's issuer changed. An admin can delete the user so the person signs in as a new one.")),
            Some(_) => Ok(u),
            None => {
                self.state()
                    .set_user_issuer(u.id, now)
                    .map_err(super::db)?;
                Ok(User {
                    oidc_issuer: Some(now.to_owned()),
                    ..u
                })
            }
        }
    }

    /// Signs in (and on first sign-in creates) the user `who` from provider `id`, updating
    /// their role from their groups. Blocking.
    pub fn oidc_user(
        &self,
        oidc: &Oidc,
        id: &str,
        who: &Identity,
        remote: IpAddr,
        now: u64,
    ) -> Result<User, Problem> {
        self.oidc_user_relayed(oidc, id, who, remote, None, now)
    }

    /// REQ: CLD-901 (`spec/14` §12.2) — [`Self::oidc_user`] with optional [`super::RelayContext`]
    /// so relayed OIDC sign-ins carry `"relayed": true` and `"relayCorrelationId"` in audit logs.
    pub fn oidc_user_relayed(
        &self,
        oidc: &Oidc,
        id: &str,
        who: &Identity,
        remote: IpAddr,
        relay: Option<super::RelayContext>,
        now: u64,
    ) -> Result<User, Problem> {
        if who.subject.is_empty() {
            return Err(Problem::new(
                Code::Unauthorized,
                "the ID token has no subject",
            ));
        }
        let role = oidc.role(id, who)?;
        let actor = |u: &User| Actor {
            name: u.username.clone(),
            kind: "oidc",
            remote: Some(remote.to_string()),
            reason: None,
            relay,
        };
        let existing = self
            .state()
            .user_by_oidc(id, &who.subject)
            .map_err(super::db)?;
        let user = if let Some(u) = existing {
            {
                let u = self.check_link(oidc, id, u)?;
                if u.disabled {
                    return Err(Problem::new(
                        Code::Forbidden,
                        "this account is disabled in WrenDNS",
                    ));
                }
                let was = Role::parse(&u.role).unwrap_or(Role::Viewer);
                if was != role {
                    self.state()
                        .update_user(u.id, Some(role.as_str()), None, None)
                        .map_err(super::db)?;
                    self.forget_basic(u.id);
                    self.record(
                        &actor(&u),
                        "user.update",
                        &u.username,
                        &serde_json::json!({ "role": { "from": was.as_str(), "to": role.as_str() }, "via": "oidc", "provider": id }),
                    );
                }
                self.state().user(u.id).map_err(super::db)?.unwrap_or(u)
            }
        } else {
            {
                let name = username_for(self, id, &who.username)?;
                let u = self
                    .state()
                    .create_oidc_user(&name, role.as_str(), id, &who.subject, now)
                    .map_err(super::db)?;
                if let Some(issuer) = oidc.issuer(id) {
                    self.state()
                        .set_user_issuer(u.id, issuer)
                        .map_err(super::db)?;
                }
                self.record(
                    &actor(&u),
                    "user.create",
                    &u.username,
                    &serde_json::json!({ "role": role.as_str(), "via": "oidc", "provider": id }),
                );
                u
            }
        };
        self.record(
            &actor(&user),
            "auth.login",
            &user.username,
            &serde_json::json!({ "via": "oidc", "provider": id }),
        );
        Ok(user)
    }
}

#[cfg(test)]
mod flow_tests;
#[cfg(test)]
mod testkit;
#[cfg(test)]
mod verify_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_004_claims_to_identity_and_role() {
        let c = serde_json::json!({
            "sub": "1234",
            "preferred_username": "Ana Maria",
            "email": "ana@example.com",
            "email_verified": true,
            "groups": ["/dns-admins", "family"],
            "realm_access": { "roles": ["dns-operator"] },
        });
        let i = identity(&c, "preferred_username", "groups");
        assert_eq!(i.subject, "1234");
        assert_eq!(i.username, "Ana Maria");
        assert_eq!(i.email_verified, Some(true));
        assert_eq!(
            i.groups,
            ["dns-admins", "family"],
            "Keycloak's leading / is dropped"
        );
        let nested = identity(&c, "missing", "realm_access.roles");
        assert_eq!(nested.username, "ana@example.com", "falls back to email");
        assert_eq!(nested.groups, ["dns-operator"]);
        let rules = vec![
            ("family".to_owned(), Role::Viewer),
            ("dns-admins".to_owned(), Role::Admin),
        ];
        assert_eq!(
            role_for(&i.groups, &rules, None),
            Some(Role::Admin),
            "highest wins"
        );
        assert_eq!(role_for(&["other".into()], &rules, None), None);
        assert_eq!(
            role_for(&["other".into()], &rules, Some(Role::Viewer)),
            Some(Role::Viewer)
        );
    }

    #[test]
    fn api_004_return_paths_stay_inside_the_ui() {
        assert_eq!(
            safe_return(Some("/#/queries?client=1.2.3.4")),
            "/#/queries?client=1.2.3.4"
        );
        for bad in [
            "https://evil.example",
            "//evil.example",
            "/#//evil",
            "/\\evil",
            "javascript:x",
        ] {
            assert_eq!(safe_return(Some(bad)), "/#/", "{bad}");
        }
        assert_eq!(safe_return(None), "/#/");
    }
}
