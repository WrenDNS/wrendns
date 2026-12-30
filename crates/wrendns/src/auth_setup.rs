//! Sign-in plumbing for the server and CLI (REQ: API-003, `spec/08` §6): opens
//! `<data_dir>/state.db`, creates the bootstrap admin from deployment secrets, keeps the
//! first-run setup token in `<data_dir>/setup-token`, and ends stale sessions.

use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tracing::{error, info, warn};
use wrendns_api::auth::{Auth, Role, Settings, crypto};
use wrendns_config::{Config, UserRole};
use wrendns_store::state::State;

const SETUP_TOKEN_FILE: &str = "setup-token";

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn data_dir(cfg: &Config) -> PathBuf {
    PathBuf::from(cfg.node.data_dir.as_str())
}

fn settings(cfg: &Config) -> Settings {
    let a = &cfg.auth;
    Settings {
        session_ttl_secs: u64::from(a.session_ttl_hours) * 3600,
        session_idle_secs: u64::from(a.session_idle_hours) * 3600,
        allow_insecure_basic: a.allow_insecure_basic,
        totp_required_roles: a.totp_required_roles.iter().map(|r| role(*r)).collect(),
        setup_token_file: Some(data_dir(cfg).join(SETUP_TOKEN_FILE)),
        disable_local_login: a.oidc.disable_local_login,
        admin_networks: a
            .oidc
            .break_glass_networks()
            .iter()
            .map(|c| (c.addr, c.prefix))
            .collect(),
        break_glass_default: a.oidc.allowed_admin_networks.is_none(),
        trusted_proxies: cfg
            .api
            .trusted_proxies
            .iter()
            .map(|c| (c.addr, c.prefix))
            .collect(),
    }
}

fn role(r: UserRole) -> Role {
    match r {
        UserRole::Viewer => Role::Viewer,
        UserRole::Operator => Role::Operator,
        UserRole::Admin => Role::Admin,
    }
}

/// Where a test puts the fake issuer it wants OIDC providers reached through; unset, the real
/// HTTPS client is used.
#[derive(Default)]
pub(crate) struct FetchSlot(std::sync::OnceLock<wrendns_api::auth::oidc::Fetch>);

impl std::fmt::Debug for FetchSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FetchSlot")
            .field("set", &self.0.get().is_some())
            .finish()
    }
}

impl FetchSlot {
    #[cfg(test)]
    pub(crate) fn set(
        &self,
        f: wrendns_api::auth::oidc::Fetch,
    ) -> Result<(), wrendns_api::auth::oidc::Fetch> {
        self.0.set(f)
    }

    fn get(&self) -> Option<wrendns_api::auth::oidc::Fetch> {
        self.0.get().cloned()
    }
}

/// REQ: API-004 — the HTTPS client OIDC providers are reached with: the same as list downloads
/// (system resolver, Mozilla roots, no redirects, 1 MiB, 15 s). Built once.
fn oidc_fetch() -> io::Result<wrendns_api::auth::oidc::Fetch> {
    use wrendns_api::auth::oidc::Fetch;
    static FETCH: std::sync::OnceLock<Fetch> = std::sync::OnceLock::new();
    if let Some(f) = FETCH.get() {
        return Ok(Arc::clone(f));
    }
    let client = wrendns_filter::fetch::Client::new(crate::node_resolver::shared(), &[])
        .map_err(io::Error::other)?;
    let fetch: Fetch = Arc::new(move |req| {
        let client = client.clone();
        Box::pin(async move {
            match tokio::time::timeout(Duration::from_secs(15), client.request(req, 1 << 20)).await
            {
                Ok(Ok(r)) => Ok(r),
                Ok(Err(e)) => Err(e.message),
                Err(_) => Err("timed out".to_owned()),
            }
        })
    });
    Ok(Arc::clone(FETCH.get_or_init(|| fetch)))
}

/// REQ: API-004, API-016 (T23.10) — the OIDC providers `cfg` names, as the service takes them:
/// the ones this node can serve (their secrets resolved: inline, its file, or the store), and
/// for each other one why not. A provider whose secret can't be read, or any provider on a node
/// without `public_url`, is left out alone and says why; the others keep working (CLU-004).
pub(crate) fn oidc_inputs(
    cfg: &Config,
    store: &crate::secrets::SecretStore,
) -> (
    wrendns_api::auth::oidc::OidcSettings,
    Vec<wrendns_api::auth::oidc::ProviderStatus>,
) {
    use wrendns_api::auth::oidc::{McpOAuth, OidcSettings, ProviderSettings, ProviderStatus};
    let o = &cfg.auth.oidc;
    let mut providers = Vec::new();
    let mut skipped = Vec::new();
    for p in o.provider.iter().chain(&o.managed_provider) {
        if o.public_url.is_empty() {
            skipped.push(
                ProviderStatus::inactive(
                    p.id.to_string(),
                    "this node has no [auth.oidc] public_url (set it in this node's file; it is node-local)",
                )
                .at(p.issuer.to_string()),
            );
            continue;
        }
        // REQ: OPS-014 (ADR-903 §2) — inline, its file, or the store.
        let client_secret = match crate::secrets::Credential::of(
            p.client_secret_file.as_ref(),
            p.client_secret_ref.as_ref(),
        )
        .with_inline(p.client_secret.as_ref())
        .resolve(Some(store))
        {
            Ok(r) => r.map(|r| r.value.expose().to_owned()),
            Err(e) => {
                // REQ: CLU-009 (ADR-120) — a resolver pod has the chart's configuration but not its
                // secrets, by design: nobody signs in there.
                if cfg.cluster.ephemeral {
                    info!(
                        "OIDC provider `{}` isn't set up on this resolver pod (people sign in elsewhere): {e}",
                        p.id
                    );
                } else {
                    warn!("OIDC provider `{}` is not set up: {e}", p.id);
                }
                skipped.push(
                    ProviderStatus::inactive(p.id.to_string(), e.clone()).at(p.issuer.to_string()),
                );
                continue;
            }
        };
        providers.push(ProviderSettings {
            id: p.id.to_string(),
            name: if p.name.is_empty() {
                p.id.to_string()
            } else {
                p.name.to_string()
            },
            issuer: p.issuer.to_string(),
            client_id: p.client_id.to_string(),
            client_secret,
            scopes: p.scopes.iter().map(ToString::to_string).collect(),
            username_claim: p.username_claim.to_string(),
            groups_claim: p.groups_claim.to_string(),
            roles: p
                .role
                .iter()
                .map(|r| (r.group.to_string(), role(r.role)))
                .collect(),
            default_role: p.default_role.map(role),
            require_verified_email: p.require_verified_email,
            hosted: None,
        });
    }
    // REQ: API-004, API-016, CLD-902 (T36.6, ADR-1049, ADR-1065, ADR-1067) — when linked to
    // WrenDNS Cloud (and not unlinking), register the hosted portal issuer as a node-managed OIDC
    // provider with allowlisted redirect URIs (`<slug>.<suffix>` and `<node>.<slug>.<suffix>`).
    // Group claims are always ignored for this provider; roles come solely from `hosted_subjects`.
    if !providers
        .iter()
        .any(|p| p.id == wrendns_api::auth::HOSTED_PROVIDER_ID)
        && let Some(hosted) = hosted_oidc_provider(cfg)
    {
        providers.push(hosted);
    }
    // REQ: AGT-008 (T7.4) — MCP clients sign in through one provider.
    let mcp = (!o.mcp_provider.is_empty()).then(|| McpOAuth {
        provider: o.mcp_provider.to_string(),
        audience: if o.mcp_audience.is_empty() {
            format!("{}/mcp", o.public_url.as_str().trim_end_matches('/'))
        } else {
            o.mcp_audience.to_string()
        },
    });
    (
        OidcSettings {
            public_url: o.public_url.to_string(),
            providers,
            mcp,
        },
        skipped,
    )
}

fn hosted_oidc_provider(cfg: &Config) -> Option<wrendns_api::auth::oidc::ProviderSettings> {
    let cloud_kind = crate::cloud::identity::NodeKind {
        witness: false,
        ephemeral: cfg.cluster.ephemeral,
    };
    let id =
        crate::cloud::identity::Identity::open(Path::new(cfg.node.data_dir.as_str()), cloud_kind)
            .ok()?;
    let bf = id.load_binding().ok()??;
    if bf.state.unlink.is_some() {
        return None;
    }
    let node_name = (!cfg.node.name.is_empty())
        .then(|| cfg.node.name.as_str().trim().to_ascii_lowercase())
        .filter(|n| !n.is_empty());
    Some(wrendns_api::auth::oidc::ProviderSettings {
        id: wrendns_api::auth::HOSTED_PROVIDER_ID.to_owned(),
        name: wrendns_api::auth::hosted::HOSTED_PROVIDER_NAME.to_owned(),
        issuer: bf.state.binding.issuer_url.clone(),
        client_id: format!("wrendns-node-{}", bf.state.binding.tenant_id),
        client_secret: None,
        scopes: vec!["openid".into(), "email".into()],
        username_claim: "email".into(),
        groups_claim: String::new(),
        roles: Vec::new(),
        default_role: None,
        require_verified_email: false,
        hosted: Some(wrendns_api::auth::HostedProviderConfig {
            tenant_id: bf.state.binding.tenant_id,
            slug: bf.state.binding.slug,
            suffix: bf.state.binding.suffix,
            node_name,
            scheme: "https".to_owned(),
        }),
    })
}

/// How long after a change the applier waits for more (a reload and the secret it needs arrive
/// together), and how long before it tries a provider that couldn't be read again (doubling).
const SETTLE: Duration = Duration::from_millis(250);
const RETRY_MIN: Duration = Duration::from_secs(60);
const RETRY_MAX: Duration = Duration::from_secs(600);

/// REQ: API-016 (T23.10, ADR-903 §7) — one pass: applies the providers of the configuration in
/// effect to the running service, without a restart. New or changed ones are read, the ones that
/// can't be keep their previous settings (or are left out with the reason), and a removed
/// provider's sessions end. Whether any provider couldn't be read (the pass tries again later).
pub(crate) async fn reapply(src: &crate::http::Sources) -> bool {
    use wrendns_api::auth::oidc::Reloaded;
    let Some(auth) = src.auth.get().cloned() else {
        return false;
    };
    let cfg = src.config.load_full();
    let store = Arc::clone(&src.secrets);
    // Resolving secrets reads the store (SQLite, a key file): not on this worker.
    let inputs = tokio::task::spawn_blocking(move || oidc_inputs(&cfg, &store)).await;
    let Ok((settings, skipped)) = inputs else {
        return false;
    };
    let fetch = match src.oidc_fetch.get().map_or_else(oidc_fetch, Ok) {
        Ok(f) => f,
        Err(e) => {
            error!("OIDC providers can't be applied: {e}");
            return false;
        }
    };
    match auth.reload_oidc(settings, skipped, fetch).await {
        // The ones whose discovery failed (the ones that lack `public_url` or a secret change
        // only when the configuration or a secret does, which wakes the applier).
        Reloaded::Applied(status) => status.iter().any(|s| s.retry),
        // A newer pass overtook this one and applies the newer settings itself.
        Reloaded::Discarded => false,
    }
}

/// REQ: API-016 (T23.10) — the task that applies OIDC providers: once at start-up (the service
/// was built lazily, so this reads what changed since, say a node-managed blob), then whenever
/// `oidc_changed` fires, and again after a minute (then every ten) while a provider can't be
/// read. It never blocks DNS, the API or a reload.
pub(crate) fn run(src: Arc<crate::http::Sources>, mut stop: tokio::sync::watch::Receiver<bool>) {
    tokio::spawn(async move {
        let mut retry: Option<Duration> = None;
        loop {
            let wait = async {
                match retry {
                    Some(d) => {
                        tokio::select! {
                            () = src.oidc_changed.notified() => {}
                            () = tokio::time::sleep(d) => {}
                        }
                    }
                    None => src.oidc_changed.notified().await,
                }
            };
            tokio::select! {
                _ = stop.changed() => return,
                () = wait => {}
            }
            tokio::time::sleep(SETTLE).await;
            retry = if reapply(&src).await {
                Some(retry.map_or(RETRY_MIN, |d| (d * 2).min(RETRY_MAX)))
            } else {
                None
            };
        }
    });
}

fn open_state(cfg: &Config) -> io::Result<State> {
    let dir = data_dir(cfg);
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("state.db");
    State::open(&path).map_err(|e| io::Error::other(format!("{}: {e}", path.display())))
}

/// Writes `token` readable by the owner only.
fn write_secret(path: &Path, token: &str) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(token.as_bytes())?;
    f.write_all(b"\n")
}

/// What start-up says about the break-glass password path: `(is_warning, text)`, or nothing when
/// local login is on. REQ: API-004 (ADR-944, ADR-987).
fn break_glass_notice(
    disable_local_login: bool,
    nets: Option<&[wrendns_config::Cidr]>,
) -> Option<(bool, String)> {
    if !disable_local_login {
        return None;
    }
    Some(match nets {
        None => (
            true,
            "[auth.oidc] disable_local_login is on and allowed_admin_networks is not set: password sign-in is allowed only from loopback (127.0.0.1, ::1). A reverse proxy on this host must be listed in [api] trusted_proxies, a Docker port publish arrives from the bridge gateway (sign in with docker exec, or set allowed_admin_networks), and an explicit list replaces this default.".into(),
        ),
        Some([]) => (
            true,
            "[auth.oidc] disable_local_login is on and allowed_admin_networks is empty: nobody can sign in with a password, so only OIDC works.".into(),
        ),
        Some(list) => (
            false,
            format!(
                "[auth.oidc] disable_local_login is on: password sign-in is allowed only from {} listed network(s) in allowed_admin_networks.",
                list.len()
            ),
        ),
    })
}

/// Opens the auth service for the server. Blocking (Argon2 for a bootstrap password).
pub(crate) fn open(cfg: &Config, store: &crate::secrets::SecretStore) -> io::Result<Arc<Auth>> {
    let auth = Arc::new(Auth::new(Arc::new(open_state(cfg)?), settings(cfg)));
    // REQ: API-004 (ADR-944) — the break-glass default is loopback only; say so at startup.
    let o = &cfg.auth.oidc;
    match break_glass_notice(o.disable_local_login, o.allowed_admin_networks.as_deref()) {
        Some((true, msg)) => warn!("{msg}"),
        Some((false, msg)) => info!("{msg}"),
        None => {}
    }
    // A broken provider setup (say, a missing secret file) leaves password sign-in working.
    // REQ: API-016 (T23.10) — each provider on its own: one whose secret can't be read is left
    // out with the reason; discovery is read at the first sign-in (starting never waits on a
    // provider), and a later change is applied by `reapply`.
    let (settings, skipped) = oidc_inputs(cfg, store);
    if !settings.providers.is_empty() {
        info!(providers = settings.providers.len(), "OIDC sign-in enabled");
    }
    match oidc_fetch() {
        Ok(fetch) => auth.start_oidc(settings, skipped, fetch),
        Err(e) => error!("OIDC sign-in disabled: {e}"),
    }
    bootstrap_from_env(&auth);
    let setup = auth
        .setup_required()
        .map_err(|p| io::Error::other(p.detail))?;
    // REQ: API-003, CLU-003 (review 06 q1) — a cluster member that isn't the primary takes its
    // users from the primary (T9.1) and refuses identity changes, so it has no setup to do
    // (resolver pods used to log a working setup token each).
    let member_not_primary = wrendns_cluster::node::Identity::load(&data_dir(cfg))
        .ok()
        .flatten()
        .is_some_and(|id| !id.is_primary());
    if setup && member_not_primary {
        info!("no users yet: they come from the cluster's primary once this node syncs");
    } else if setup {
        // Reuse a token from an earlier start so the one already copied keeps working.
        let file = data_dir(cfg).join(SETUP_TOKEN_FILE);
        let token = std::fs::read_to_string(&file)
            .ok()
            .map(|t| t.trim().to_owned())
            .filter(|t| t.len() >= 32)
            .unwrap_or_else(crypto::random_secret);
        if let Err(e) = write_secret(&file, &token) {
            warn!(file = %file.display(), "could not save the setup token: {e}");
        }
        auth.set_setup_token(token.clone());
        // REQ: API-003 (review 06 q1) — the token itself stays out of the log: on Kubernetes
        // logs go wherever the cluster's collector sends them.
        warn!(
            file = %file.display(),
            "no users yet: create the first admin in the web UI with the setup token; `wrendns auth setup-token` prints it (or read the file)"
        );
    }
    Ok(auth)
}

/// `WRENDNS_BOOTSTRAP_ADMIN_USER` + `..._PASSWORD` or `..._PASSWORD_HASH`: the first admin
/// from a Kubernetes Secret. Ignored once any user exists.
fn bootstrap_from_env(auth: &Auth) {
    let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    let Some(user) = var("WRENDNS_BOOTSTRAP_ADMIN_USER") else {
        return;
    };
    let password = var("WRENDNS_BOOTSTRAP_ADMIN_PASSWORD");
    let hash = var("WRENDNS_BOOTSTRAP_ADMIN_PASSWORD_HASH");
    match auth.bootstrap_admin(user.trim(), password.as_deref(), hash.as_deref(), now()) {
        Ok(Some(u)) => info!(user = %u.username, "created the bootstrap admin"),
        Ok(None) => {}
        Err(p) => error!("bootstrap admin `{user}` not created: {}", p.detail),
    }
}

/// Removes audit entries older than `days`, and records the trim with its checkpoint.
fn trim_audit(auth: &Auth, days: u32) {
    let before = now().saturating_sub(u64::from(days) * 86_400);
    match auth.state().audit_trim(before) {
        Ok((0, _)) => {}
        Ok((removed, checkpoint)) => {
            let (seq, hash) = checkpoint.unwrap_or_default();
            let hex = crypto::hex(&hash);
            auth.record(
                &wrendns_api::auth::Actor::system("audit retention"),
                "audit.trim",
                "audit",
                &serde_json::json!({ "removed": removed, "days": days, "checkpointSeq": seq, "checkpointHash": hex }),
            );
            info!(removed, days, "audit log: removed entries past retention");
        }
        Err(e) => warn!("audit log retention: {e}"),
    }
}

/// Ends expired and idle sessions every hour.
pub(crate) fn spawn_purge(auth: Arc<Auth>, audit_days: u32) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tick.tick().await;
            let a = Arc::clone(&auth);
            if let Ok(Err(p)) = tokio::task::spawn_blocking(move || a.purge_sessions(now())).await {
                warn!("purging sessions: {}", p.detail);
            }
            // REQ: API-006 (review 06 q2) — audit retention.
            if audit_days > 0 {
                let a = Arc::clone(&auth);
                let _ = tokio::task::spawn_blocking(move || trim_audit(&a, audit_days)).await;
            }
        }
    })
}

/// `wrendns auth setup-token`: prints the first-run token, or says setup is done.
pub(crate) fn print_setup_token(cfg: &Config) -> io::Result<bool> {
    let state = open_state(cfg)?;
    if state
        .user_count()
        .map_err(|e| io::Error::other(e.to_string()))?
        > 0
    {
        eprintln!("setup is done: sign in with an admin account");
        return Ok(false);
    }
    let file = data_dir(cfg).join(SETUP_TOKEN_FILE);
    match std::fs::read_to_string(&file) {
        Ok(t) => {
            writeln!(io::stdout().lock(), "{}", t.trim())?;
            Ok(true)
        }
        Err(e) => {
            eprintln!(
                "no setup token yet ({}: {e}); start the server first",
                file.display()
            );
            Ok(false)
        }
    }
}

/// `wrendns audit verify`: checks the hash chain (REQ: API-006). `Ok(false)` if broken.
pub(crate) fn verify_audit(cfg: &Config) -> io::Result<bool> {
    let v = open_state(cfg)?
        .audit_verify()
        .map_err(|e| io::Error::other(e.to_string()))?;
    let mut out = io::stdout().lock();
    match v.first_bad {
        None => writeln!(
            out,
            "ok: {} entries, head {}",
            v.entries,
            crypto::hex(&v.head)
        )?,
        Some(seq) => writeln!(
            out,
            "BROKEN at entry {seq} of {}: the audit log was changed outside WrenDNS",
            v.entries
        )?,
    }
    Ok(v.first_bad.is_none())
}

/// `wrendns audit list`: newest first.
pub(crate) fn list_audit(cfg: &Config, limit: usize, action: Option<&str>) -> io::Result<bool> {
    let rows = open_state(cfg)?
        .audit_page(None, limit, action, None)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let mut out = io::stdout().lock();
    for e in rows {
        let when = wrendns_api::time::format_us(e.ts.saturating_mul(1_000_000));
        let reason = e
            .reason
            .map(|r| format!("  reason: {r}"))
            .unwrap_or_default();
        writeln!(
            out,
            "{:>6}  {when}  {} ({})  {}  {}  {}{reason}",
            e.seq, e.actor, e.actor_kind, e.action, e.target, e.detail
        )?;
    }
    Ok(true)
}
/// `wrendns auth hash-password`: reads a password from stdin, prints an Argon2id PHC hash
/// for `WRENDNS_BOOTSTRAP_ADMIN_PASSWORD_HASH`.
pub(crate) fn hash_password() -> io::Result<bool> {
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let pw = line.trim_end_matches(['\r', '\n']);
    if let Err(p) = wrendns_api::auth::valid_password(pw) {
        eprintln!("error: {}", p.detail);
        return Ok(false);
    }
    match crypto::hash_password(pw) {
        Ok(h) => {
            writeln!(io::stdout().lock(), "{h}")?;
            Ok(true)
        }
        Err(e) => {
            eprintln!("error: {e}");
            Ok(false)
        }
    }
}

/// REQ: API-003 (ADR-972) — `wrendns auth reset-password <user>`: sets a local user's password
/// on the node itself, for when nobody can sign in. Needs the node stopped: it refuses while
/// `wrendns run` holds the data directory's lock, and on a cluster replica (its users come from
/// the primary). The new password comes from stdin (a pipe or a file, one line), or from a
/// terminal typed twice with echo off. The user's UI sessions end, and the reset is audited.
pub(crate) fn reset_password(cfg: &Config, username: &str) -> io::Result<bool> {
    let dir = data_dir(cfg);
    // A directory without a `state.db` is the wrong one (a mistyped `-c`), not an empty node:
    // refuse, and create nothing.
    if !dir.join("state.db").is_file() {
        eprintln!(
            "error: no WrenDNS state in {}: check the data directory in the config (-c)",
            dir.display()
        );
        return Ok(false);
    }
    // REQ: CLU-008 (ADR-068) — the same one-process rule as the server: a running node holds it.
    let _lock = match crate::datadir::lock(&dir, Duration::ZERO) {
        Ok(lock) => lock,
        Err(crate::datadir::LockError::Held(holder)) => {
            eprintln!(
                "error: WrenDNS is running on this data directory ({holder}). Stop it first: a password is reset with the node stopped"
            );
            return Ok(false);
        }
        Err(crate::datadir::LockError::Io(e)) => return Err(e),
    };
    // An identity that can't be read is refused, not taken for a primary: a replica's users are
    // overwritten by the next sync, so a reset there would be lost.
    let member_not_primary = match wrendns_cluster::node::Identity::load(&dir) {
        Ok(id) => id.is_some_and(|id| !id.is_primary()),
        Err(e) => {
            eprintln!(
                "error: this node's cluster identity can't be read ({e}); the reset is refused until it can"
            );
            return Ok(false);
        }
    };
    if member_not_primary {
        eprintln!(
            "error: this node takes its users from the cluster's primary; reset the password there"
        );
        return Ok(false);
    }
    let Some(password) = read_new_password()? else {
        eprintln!(
            "error: this terminal can't hide what you type (no `stty`). Pipe the password on stdin instead: printf '%s\\n' \"$NEW_PASSWORD\" | wrendns auth reset-password {username}"
        );
        return Ok(false);
    };
    if let Err(p) = wrendns_api::auth::valid_password(&password) {
        eprintln!("error: {}", p.detail);
        return Ok(false);
    }
    let state = Arc::new(open_state(cfg)?);
    match reset_in(state, settings(cfg), username, &password, now()) {
        Ok(ended) => {
            writeln!(
                io::stdout().lock(),
                "password reset for {username}; {ended} sign-in session(s) ended"
            )?;
            Ok(true)
        }
        Err(e) => {
            eprintln!("error: {e}");
            Ok(false)
        }
    }
}

/// The offline reset itself: hashes `password`, stores it for `username`, ends that user's UI
/// sessions, and records the reset in the audit log. Returns how many sessions ended.
pub(crate) fn reset_in(
    state: Arc<State>,
    settings: Settings,
    username: &str,
    password: &str,
    now: u64,
) -> Result<u64, String> {
    let auth = Auth::new(state, settings);
    let user = auth
        .state()
        .user_by_name(username)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("no user named `{username}`"))?;
    let hash = crypto::hash_password(password)?;
    let ended = auth
        .state()
        .change_password(user.id, None, &hash, now, None)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("no user named `{username}`"))?
        .ended
        .len() as u64;
    // REQ: API-003 (ADR-972) — the entry is written before the command returns. A failed write
    // is an error (the command exits non-zero), not a silent gap: the password has changed, and
    // the message says so.
    let who = wrendns_api::auth::Actor::system("auth reset-password");
    let detail = serde_json::json!({ "by": "offline reset", "sessionsEnded": ended }).to_string();
    auth.state()
        .audit_append(&wrendns_store::state::NewAudit {
            ts: now,
            actor: &who.name,
            actor_kind: who.kind,
            remote: who.remote.as_deref(),
            action: "user.password",
            target: &user.username,
            detail: &detail,
            reason: who.reason.as_deref(),
        })
        .map_err(|e| {
            format!("the password was changed, but its audit entry could not be written: {e}")
        })?;
    Ok(ended)
}

/// Reads the new password: one line from a pipe or file, or from a terminal typed twice with
/// echo off. `None` when a terminal's echo can't be turned off (nothing is shown then).
fn read_new_password() -> io::Result<Option<zeroize::Zeroizing<String>>> {
    use std::io::IsTerminal as _;
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        let mut line = zeroize::Zeroizing::new(String::new());
        stdin.read_line(&mut line)?;
        return Ok(Some(zeroize::Zeroizing::new(
            line.trim_end_matches(['\r', '\n']).to_owned(),
        )));
    }
    let Some(first) = read_hidden("New password: ")? else {
        return Ok(None);
    };
    let Some(second) = read_hidden("Repeat it: ")? else {
        return Ok(None);
    };
    if first.as_str() != second.as_str() {
        return Err(io::Error::other("the two passwords differ"));
    }
    Ok(Some(first))
}

/// One hidden line from the terminal. `None` when echo can't be turned off here.
fn read_hidden(prompt: &str) -> io::Result<Option<zeroize::Zeroizing<String>>> {
    eprint!("{prompt}");
    let _ = io::stderr().flush();
    if !set_terminal(false) {
        eprintln!();
        return Ok(None);
    }
    // Echo and the interrupt keys come back on every exit from here, an error included.
    let _restore = TerminalRestore;
    let mut line = zeroize::Zeroizing::new(String::new());
    let read = io::stdin().read_line(&mut line);
    eprintln!();
    read?;
    // With the interrupt key off, Ctrl-C arrives as a character: it cancels the reset.
    if line.contains('\u{3}') {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "cancelled; no password was changed",
        ));
    }
    Ok(Some(zeroize::Zeroizing::new(
        line.trim_end_matches(['\r', '\n']).to_owned(),
    )))
}

/// Turns the terminal back to echo and the interrupt keys when dropped.
struct TerminalRestore;

impl Drop for TerminalRestore {
    fn drop(&mut self) {
        set_terminal(true);
    }
}

/// Turns the terminal's echo and interrupt keys (Ctrl-C) on or off through `stty` (the image has
/// none: then `false`). Off, Ctrl-C reaches the prompt as a character, so a cancelled reset
/// can't leave the terminal with echo off.
fn set_terminal(on: bool) -> bool {
    let mode: &[&str] = if on {
        &["echo", "isig"]
    } else {
        &["-echo", "-isig"]
    };
    std::process::Command::new("stty")
        .args(mode)
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(test)]
#[path = "auth_setup_tests.rs"]
mod tests;
