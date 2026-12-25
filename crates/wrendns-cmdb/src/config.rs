// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.11a; ADR-1118 note (e) of 2026-11-30) - the companion's settings, read from
//! the command line and the environment, and the one rule about the development-only sign-in:
//! release builds refuse it.

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Serialize;

use crate::store::DEFAULT_MAX_DISK_MIB;
use crate::transport::{Net, Transport};

/// The listener when neither `--listen` nor `WRENDNS_CMDB_LISTEN` names one: the loopback
/// address. The image sets `WRENDNS_CMDB_LISTEN=0.0.0.0:8090` (T31.11c), so a container is
/// reachable through its published port; a native install stays on loopback.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:8090";

/// REQ: DSC-918 (T31.11c) - how the node token stands, for the status and the settings page: a
/// first start has no token yet (the companion is paired and given one afterwards), and that is
/// not an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenState {
    /// No token file and no `WRENDNS_CMDB_NODE_TOKEN`.
    #[default]
    None,
    /// A token was read.
    Set,
    /// The token file is named but does not exist (yet).
    Missing,
    /// The token file exists but cannot be read (its owner or mode), or is empty.
    Unreadable,
}

/// REQ: DSC-918 (T31.11c) - what the companion runs with, as `GET /api/v1/status` shows it under
/// `settings` (the settings page reads it). Secrets are never in it: only whether a token is set.
#[derive(Debug, Clone, Default, Serialize)]
#[allow(clippy::struct_excessive_bools)] // a view for the status, not a state machine
pub struct Settings {
    pub listen: String,
    pub data_dir: String,
    pub node_url: Option<String>,
    pub peer: String,
    pub node_ca: bool,
    pub node_token: TokenState,
    pub node_token_file: Option<String>,
    /// Why the token file was not used, in words (no secret in it).
    pub node_token_problem: Option<String>,
    /// The token file can be read by others than its owner (a mode other than 0400 or 0600).
    pub node_token_file_open: bool,
    /// The pull runs: a node address and a token.
    pub pull: bool,
    /// REQ: DSC-920 (fix/cmdb-pull-with-paired-token) - which credential the pull uses:
    /// `paired` (the companion's own paired token), `token_file` (the file or
    /// `WRENDNS_CMDB_NODE_TOKEN`, for an unpaired companion) or `none`. Never the value.
    pub pull_credential: crate::client::PullCredential,
    /// Why a paired companion does not pull, in words (no secret in it).
    pub pull_problem: Option<String>,
    /// The companion is paired with a node.
    pub paired: bool,
    pub max_disk_mib: u64,
    pub skip_node_import: bool,
    /// REQ: DSC-918 (T31.24, owner decision 2026-12-18) - the served certificate's files (paths
    /// only; no secret), how requests arrive (`tls`, `behind_tls_proxy` or `none`) and the proxy
    /// addresses trusted for `X-Forwarded-Proto`.
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    /// Shown as `https`: `tls`, `behind_tls_proxy` or `none`.
    #[serde(rename = "https", serialize_with = "crate::transport::serialize_mode")]
    pub transport: Transport,
    pub trusted_proxies: Vec<String>,
    /// The served certificate, for its end date in the status and the health.
    #[serde(skip)]
    pub tls: Option<std::sync::Arc<crate::tls::CertStore>>,
}

/// Whether this build may run with the development-only sign-in: a build made with the cargo
/// feature `dev-signin` (off by default) and with debug assertions on. A release build, or a
/// debug build made without the feature, can never accept it. The real
/// sign-in through the node follows ADR-1121 (T31.11b); until then a release build has none and
/// answers every API call 401, which is the safe state.
pub const fn dev_signin_allowed(release_build: bool) -> bool {
    cfg!(feature = "dev-signin") && !release_build
}

/// The companion's settings.
#[derive(Clone)]
pub struct Config {
    pub data_dir: PathBuf,
    pub listen: SocketAddr,
    /// The node to pull from (`https://node-a.example.test:8443`); none: no pull loop.
    pub node_url: Option<String>,
    /// A node API token with the scope `cmdb:observe`.
    pub node_token: Option<String>,
    /// REQ: DSC-918 (T31.11c) - the token file, and how reading it went.
    pub node_token_file: Option<String>,
    pub node_token_state: TokenState,
    pub node_token_problem: Option<String>,
    pub node_token_file_open: bool,
    /// A PEM file with the CA the node's certificate chains to.
    pub node_ca: Option<PathBuf>,
    /// The name the node's records are kept under (their `origin`).
    pub peer: String,
    pub max_disk_mib: u64,
    /// The development-only sign-in: a bearer token that signs in as an admin. Debug builds only.
    pub dev_token: Option<String>,
    /// The development-only sign-in for Operator role testing (debug + `dev-signin` builds only).
    pub dev_operator_token: Option<String>,
    /// Override MACD learning period in seconds (debug + `dev-signin` builds only).
    pub dev_learning_secs: Option<i64>,
    /// REQ: DSC-920 (T31.11b review, item 1) - start pulling without the first start's import of
    /// the node's CMDB (`--skip-node-import`, `WRENDNS_CMDB_SKIP_NODE_IMPORT=1`); the choice is
    /// recorded, as `wrendns-cmdb skip-node-import` records it.
    pub skip_node_import: bool,
    /// REQ: DSC-918 (T31.24, owner decision 2026-12-18) - the served certificate (a PEM chain,
    /// leaf first) and its key: with both, the listener serves HTTPS only.
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// How requests arrive: TLS, plain HTTP, or plain HTTP behind a declared TLS proxy.
    pub transport: Transport,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Tokens are secrets: only whether they are set.
        f.debug_struct("Config")
            .field("data_dir", &self.data_dir)
            .field("listen", &self.listen)
            .field("node_url", &self.node_url)
            .field("node_token", &self.node_token.as_ref().map(|_| "set"))
            .field("node_token_state", &self.node_token_state)
            .field("dev_token", &self.dev_token.as_ref().map(|_| "set"))
            .field(
                "dev_operator_token",
                &self.dev_operator_token.as_ref().map(|_| "set"),
            )
            .field("dev_learning_secs", &self.dev_learning_secs)
            .field("skip_node_import", &self.skip_node_import)
            .field("tls_cert", &self.tls_cert)
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

impl Config {
    /// The settings from `args` (after the subcommand) and `env`. A flag wins over the
    /// environment. `release_build` is `!cfg!(debug_assertions)`.
    pub fn from_args(
        args: &[String],
        env: impl Fn(&str) -> Option<String>,
        release_build: bool,
    ) -> Result<Self, String> {
        let flag = |name: &str, var: &str| -> Option<String> {
            let mut it = args.iter();
            while let Some(a) = it.next() {
                if a == name {
                    return it.next().cloned();
                }
                if let Some(v) = a.strip_prefix(&format!("{name}=")) {
                    return Some(v.to_owned());
                }
            }
            env(var)
        };
        let data_dir = flag("--data-dir", "WRENDNS_CMDB_DATA_DIR")
            .unwrap_or_else(|| "/var/lib/wrendns-cmdb".into());
        let listen = flag("--listen", "WRENDNS_CMDB_LISTEN")
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_LISTEN.into());
        let listen: SocketAddr = listen
            .trim()
            .parse()
            .map_err(|e| format!("--listen `{listen}`: {e}"))?;
        // An empty value (a compose file's `${WRENDNS_CMDB_NODE_URL:-}`) is no node.
        let node_url = flag("--node-url", "WRENDNS_CMDB_NODE_URL")
            .map(|u| u.trim().to_owned())
            .filter(|u| !u.is_empty());
        // REQ: DSC-918 (T31.11c) - a token file that is named but missing or unreadable does not
        // stop the companion: a first start runs before the companion is paired and given its
        // token. It starts without the pull and says why (the status, the settings page, the
        // log); the token is read again at the next start.
        let token_file = flag("--node-token-file", "WRENDNS_CMDB_NODE_TOKEN_FILE")
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty());
        let token = Token::read(token_file.as_deref(), &env);
        let max_disk_mib = flag("--max-disk-mib", "WRENDNS_CMDB_MAX_DISK_MIB")
            .map(|v| {
                v.parse::<u64>()
                    .map_err(|e| format!("--max-disk-mib `{v}`: {e}"))
            })
            .transpose()?
            .unwrap_or(DEFAULT_MAX_DISK_MIB);
        let dev_token = flag("--dev-token", "WRENDNS_CMDB_DEV_TOKEN").filter(|t| !t.is_empty());
        let dev_operator_token = flag("--dev-operator-token", "WRENDNS_CMDB_DEV_OPERATOR_TOKEN")
            .filter(|t| !t.is_empty());
        let dev_learning_secs = flag("--dev-learning-secs", "WRENDNS_CMDB_DEV_LEARNING_SECS")
            .filter(|v| !v.trim().is_empty())
            .map(|v| {
                v.trim()
                    .parse::<i64>()
                    .map_err(|e| format!("--dev-learning-secs `{v}`: {e}"))
            })
            .transpose()?;
        if (dev_token.is_some() || dev_operator_token.is_some() || dev_learning_secs.is_some())
            && !dev_signin_allowed(release_build)
        {
            return Err(
                "the development-only sign-in is only in a debug build made with `--features dev-signin`; the sign-in through the node follows ADR-1121"
                    .into(),
            );
        }
        if let Some(t) = &dev_token
            && t.len() < 16
        {
            return Err("the development token is at least 16 characters".into());
        }
        if let Some(t) = &dev_operator_token
            && t.len() < 16
        {
            return Err("the development operator token is at least 16 characters".into());
        }
        if let Some(s) = dev_learning_secs
            && !(0..=86_400).contains(&s)
        {
            return Err("--dev-learning-secs must be between 0 and 86400".into());
        }
        let skip_node_import = switch(
            args,
            "--skip-node-import",
            "WRENDNS_CMDB_SKIP_NODE_IMPORT",
            &env,
        )?;
        let https = Https::read(args, &flag, &env)?;
        Ok(Self {
            data_dir: PathBuf::from(data_dir),
            listen,
            peer: flag("--peer", "WRENDNS_CMDB_PEER")
                .or_else(|| node_url.as_deref().map(peer_of))
                .unwrap_or_default(),
            node_url,
            node_token: token.value,
            node_token_file: token_file,
            node_token_state: token.state,
            node_token_problem: token.problem,
            node_token_file_open: token.open,
            node_ca: flag("--node-ca", "WRENDNS_CMDB_NODE_CA").map(PathBuf::from),
            max_disk_mib,
            dev_token,
            dev_operator_token,
            dev_learning_secs,
            skip_node_import,
            tls_cert: https.cert,
            tls_key: https.key,
            transport: https.transport,
        })
    }
}

impl Settings {
    /// REQ: DSC-920 (fix/cmdb-pull-with-paired-token) - the pull as it was set up at the start:
    /// whether the companion is paired, the credential the feed uses (`None`: no feed) and why a
    /// paired companion has none. The token file's reasons apply only to an unpaired companion.
    pub fn set_pull(
        &mut self,
        paired: bool,
        credential: Option<crate::client::PullCredential>,
        problem: Option<String>,
    ) {
        self.paired = paired;
        self.pull = credential.is_some();
        self.pull_credential = credential.unwrap_or(crate::client::PullCredential::None);
        self.pull_problem = problem;
        // A paired companion that pulls needs no token file, so the file's reasons go. One whose
        // pull is off (a node URL the pairing does not list) can only pull with the file, so its
        // reasons stay (review item 2).
        if paired && self.pull {
            self.node_token_problem = None;
        }
    }
}

impl Config {
    /// REQ: DSC-918 (T31.11c) - the settings as the status shows them.
    pub fn settings(&self) -> Settings {
        Settings {
            listen: self.listen.to_string(),
            data_dir: self.data_dir.display().to_string(),
            node_url: self.node_url.clone(),
            peer: self.peer.clone(),
            node_ca: self.node_ca.is_some(),
            node_token: self.node_token_state,
            node_token_file: self.node_token_file.clone(),
            node_token_problem: self.node_token_problem.clone(),
            node_token_file_open: self.node_token_file_open,
            pull: self.node_url.is_some() && self.node_token.is_some(),
            pull_credential: if self.node_url.is_some() && self.node_token.is_some() {
                crate::client::PullCredential::TokenFile
            } else {
                crate::client::PullCredential::None
            },
            pull_problem: None,
            paired: false,
            max_disk_mib: self.max_disk_mib,
            skip_node_import: self.skip_node_import,
            tls_cert: self.tls_cert.as_ref().map(|p| p.display().to_string()),
            tls_key: self.tls_key.as_ref().map(|p| p.display().to_string()),
            trusted_proxies: match &self.transport {
                Transport::Proxy(nets) => nets.iter().map(ToString::to_string).collect(),
                _ => Vec::new(),
            },
            transport: self.transport.clone(),
            tls: None,
        }
    }
}

/// A yes-or-no setting: the flag `name` (no value), else `var` in the environment (`1`, `true`,
/// `yes`; `0`, `false`, `no` or empty is no).
fn switch(
    args: &[String],
    name: &str,
    var: &str,
    env: &impl Fn(&str) -> Option<String>,
) -> Result<bool, String> {
    if args.iter().any(|a| a == name) {
        return Ok(true);
    }
    match env(var).as_deref().map(str::trim) {
        None | Some("" | "0" | "false" | "no") => Ok(false),
        Some("1" | "true" | "yes") => Ok(true),
        Some(v) => Err(format!("{var} `{v}`: 1, true or yes (or 0, false, no)")),
    }
}

/// REQ: DSC-918 (T31.24, owner decision 2026-12-18) - the HTTPS settings: `--tls-cert` and
/// `--tls-key` together or neither; `--behind-tls-proxy` only with `--trusted-proxies` and
/// without the companion's own TLS.
struct Https {
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    transport: Transport,
}

impl Https {
    fn read(
        args: &[String],
        flag: &impl Fn(&str, &str) -> Option<String>,
        env: &impl Fn(&str) -> Option<String>,
    ) -> Result<Self, String> {
        let path = |name: &str, var: &str| {
            flag(name, var)
                .map(|p| p.trim().to_owned())
                .filter(|p| !p.is_empty())
                .map(PathBuf::from)
        };
        let cert = path("--tls-cert", "WRENDNS_CMDB_TLS_CERT");
        let key = path("--tls-key", "WRENDNS_CMDB_TLS_KEY");
        if cert.is_some() != key.is_some() {
            return Err(
                "--tls-cert and --tls-key (WRENDNS_CMDB_TLS_CERT, WRENDNS_CMDB_TLS_KEY) go together: name both PEM files for HTTPS, or neither for plain HTTP"
                    .into(),
            );
        }
        let behind = switch(
            args,
            "--behind-tls-proxy",
            "WRENDNS_CMDB_BEHIND_TLS_PROXY",
            env,
        )?;
        let proxies: Vec<Net> = flag("--trusted-proxies", "WRENDNS_CMDB_TRUSTED_PROXIES")
            .map(|v| crate::transport::parse_list(&v))
            .transpose()
            .map_err(|e| format!("--trusted-proxies: {e}"))?
            .unwrap_or_default();
        let transport = match (cert.is_some(), behind, proxies.is_empty()) {
            (true, true, _) => {
                return Err(
                    "--behind-tls-proxy is for plain HTTP behind a TLS proxy: drop it, or drop --tls-cert and --tls-key"
                        .into(),
                );
            }
            (true, false, true) => Transport::Tls,
            (false, true, false) => Transport::Proxy(proxies),
            (false, true, true) => {
                return Err(
                    "--behind-tls-proxy needs --trusted-proxies (WRENDNS_CMDB_TRUSTED_PROXIES): the proxy addresses whose X-Forwarded-Proto: https is believed"
                        .into(),
                );
            }
            (_, false, false) => {
                return Err(
                    "--trusted-proxies is read only with --behind-tls-proxy (WRENDNS_CMDB_BEHIND_TLS_PROXY=1)"
                        .into(),
                );
            }
            (false, false, true) => Transport::Plain,
        };
        Ok(Self {
            cert,
            key,
            transport,
        })
    }
}

/// The node token and how reading it went.
struct Token {
    value: Option<String>,
    state: TokenState,
    problem: Option<String>,
    open: bool,
}

impl Token {
    /// The token from `file` (when named), else from `WRENDNS_CMDB_NODE_TOKEN`.
    fn read(file: Option<&str>, env: &impl Fn(&str) -> Option<String>) -> Self {
        let mut t = Self {
            value: None,
            state: TokenState::None,
            problem: None,
            open: false,
        };
        if let Some(p) = file {
            match read_token_file(p) {
                Ok((v, open)) => {
                    t.value = Some(v);
                    t.state = TokenState::Set;
                    t.open = open;
                }
                Err((state, why)) => {
                    t.state = state;
                    t.problem = Some(why);
                }
            }
        }
        if t.value.is_none()
            && let Some(v) = env("WRENDNS_CMDB_NODE_TOKEN")
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        {
            t.value = Some(v);
            t.state = TokenState::Set;
            t.problem = None;
        }
        t
    }
}

/// Reads the node token file: the token, and whether others than its owner may read the file.
/// A missing file is [`TokenState::Missing`]; any other failure, or an empty file, is
/// [`TokenState::Unreadable`].
fn read_token_file(p: &str) -> Result<(String, bool), (TokenState, String)> {
    match std::fs::read_to_string(p) {
        Ok(s) => {
            let t = s.trim().to_owned();
            if t.is_empty() {
                return Err((
                    TokenState::Unreadable,
                    format!("the node token file `{p}` is empty"),
                ));
            }
            Ok((t, file_is_open(p)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err((
            TokenState::Missing,
            format!(
                "the node token file `{p}` does not exist yet: the companion runs without the pull until it does (then restart it)"
            ),
        )),
        Err(e) => Err((
            TokenState::Unreadable,
            format!(
                "the node token file `{p}` cannot be read ({e}): it belongs to the companion's user (65532 in the image, wrendns-cmdb natively) with mode 0400"
            ),
        )),
    }
}

#[cfg(unix)]
fn file_is_open(p: &str) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(p).is_ok_and(|m| m.permissions().mode() & 0o077 != 0)
}

#[cfg(not(unix))]
fn file_is_open(_: &str) -> bool {
    false
}

/// The host of a node address, for the name its records are kept under: no scheme, no user
/// information, no port, and an IPv6 literal without its brackets.
fn peer_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if let Some(v6) = authority.strip_prefix('[') {
        return v6.split(']').next().unwrap_or_default().to_owned();
    }
    match authority.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            h.to_owned()
        }
        _ => authority.to_owned(),
    }
}
