// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.11a; ADR-1118 note (e) of 2026-11-30) - the companion's settings, read from
//! the command line and the environment, and the one rule about the development-only sign-in:
//! release builds refuse it.

use std::net::SocketAddr;
use std::path::PathBuf;

use crate::store::DEFAULT_MAX_DISK_MIB;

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
    /// A PEM file with the CA the node's certificate chains to.
    pub node_ca: Option<PathBuf>,
    /// The name the node's records are kept under (their `origin`).
    pub peer: String,
    pub max_disk_mib: u64,
    /// The development-only sign-in: a bearer token that signs in as an admin. Debug builds only.
    pub dev_token: Option<String>,
    /// REQ: DSC-920 (T31.11b review, item 1) - start pulling without the first start's import of
    /// the node's CMDB (`--skip-node-import`, `WRENDNS_CMDB_SKIP_NODE_IMPORT=1`); the choice is
    /// recorded, as `wrendns-cmdb skip-node-import` records it.
    pub skip_node_import: bool,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Tokens are secrets: only whether they are set.
        f.debug_struct("Config")
            .field("data_dir", &self.data_dir)
            .field("listen", &self.listen)
            .field("node_url", &self.node_url)
            .field("node_token", &self.node_token.as_ref().map(|_| "set"))
            .field("dev_token", &self.dev_token.as_ref().map(|_| "set"))
            .field("skip_node_import", &self.skip_node_import)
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
        let listen =
            flag("--listen", "WRENDNS_CMDB_LISTEN").unwrap_or_else(|| "127.0.0.1:8090".into());
        let listen: SocketAddr = listen
            .parse()
            .map_err(|e| format!("--listen `{listen}`: {e}"))?;
        let node_url = flag("--node-url", "WRENDNS_CMDB_NODE_URL");
        let node_token = flag("--node-token-file", "WRENDNS_CMDB_NODE_TOKEN_FILE")
            .map(|p| {
                std::fs::read_to_string(&p)
                    .map(|s| s.trim().to_owned())
                    .map_err(|e| format!("the node token file `{p}`: {e}"))
            })
            .transpose()?
            .or_else(|| env("WRENDNS_CMDB_NODE_TOKEN"));
        let max_disk_mib = flag("--max-disk-mib", "WRENDNS_CMDB_MAX_DISK_MIB")
            .map(|v| {
                v.parse::<u64>()
                    .map_err(|e| format!("--max-disk-mib `{v}`: {e}"))
            })
            .transpose()?
            .unwrap_or(DEFAULT_MAX_DISK_MIB);
        let dev_token = flag("--dev-token", "WRENDNS_CMDB_DEV_TOKEN").filter(|t| !t.is_empty());
        if dev_token.is_some() && !dev_signin_allowed(release_build) {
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
        let skip_node_import = if args.iter().any(|a| a == "--skip-node-import") {
            true
        } else {
            match env("WRENDNS_CMDB_SKIP_NODE_IMPORT")
                .as_deref()
                .map(str::trim)
            {
                None | Some("" | "0" | "false" | "no") => false,
                Some("1" | "true" | "yes") => true,
                Some(v) => {
                    return Err(format!(
                        "WRENDNS_CMDB_SKIP_NODE_IMPORT `{v}`: 1, true or yes (or 0, false, no)"
                    ));
                }
            }
        };
        Ok(Self {
            data_dir: PathBuf::from(data_dir),
            listen,
            peer: flag("--peer", "WRENDNS_CMDB_PEER")
                .or_else(|| node_url.as_deref().map(peer_of))
                .unwrap_or_default(),
            node_url,
            node_token,
            node_ca: flag("--node-ca", "WRENDNS_CMDB_NODE_CA").map(PathBuf::from),
            max_disk_mib,
            dev_token,
            skip_node_import,
        })
    }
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
